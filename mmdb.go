// Copyright 2026 Lee Hetherington <lee@edgenative.net>
// SPDX-License-Identifier: Apache-2.0

package traefik_geoblock

// A minimal MaxMind DB reader: only what a country lookup needs, standard
// library only, no unsafe. Traefik runs plugins under Yaegi, which refuses
// "unsafe", and every MaxMind reader for Go uses it.
// Format: https://maxmind.github.io/MaxMind-DB/
//
// The database is a local file the operator chose, but the decoder still
// treats it as untrusted input: every read is bounds-checked, nesting and
// pointer chains are depth-limited, and no allocation is sized from the file,
// so a corrupt or hostile file returns an error instead of crashing Traefik.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
)

var metadataMarker = []byte("\xAB\xCD\xEFMaxMind.com")

// maxDepth bounds map/array nesting plus pointer hops. Real databases nest a
// handful of levels; anything deeper is a corrupt or hostile file.
const maxDepth = 32

// maxValues bounds the values one decode may visit. Pointers let a small file
// describe exponential work (arrays of pointers to arrays of pointers); a real
// country record is a few dozen values.
const maxValues = 10000

var (
	errDepth  = errors.New("data nested too deeply")
	errBudget = errors.New("data expands too far")
)

type mmdb struct {
	buf        []byte
	nodeCount  uint
	recordSize uint
	ipVersion  uint
	data       []byte // the data section
	ipv4Start  uint   // node reached after the 96 zero bits of ::/96

	// iso caches country.iso_code per data-record offset. Many networks share
	// one record (GeoLite2-Country has a few hundred), so after warm-up a lookup
	// is a tree walk and a map read, with no decoding. Bounded by the number of
	// records in the file.
	mu  sync.RWMutex
	iso map[uint]string
}

func openMMDB(path string) (*mmdb, error) {
	buf, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseMMDB(buf)
}

func parseMMDB(buf []byte) (*mmdb, error) {
	i := bytes.LastIndex(buf, metadataMarker)
	if i < 0 {
		return nil, errors.New("not a MaxMind DB: no metadata marker")
	}
	budget := maxValues
	meta, _, err := decode(buf[i+len(metadataMarker):], 0, 0, &budget)
	if err != nil {
		return nil, fmt.Errorf("metadata: %w", err)
	}
	m, ok := meta.(map[string]interface{})
	if !ok {
		return nil, errors.New("metadata is not a map")
	}
	db := &mmdb{buf: buf, iso: map[uint]string{}}
	for key, dst := range map[string]*uint{"node_count": &db.nodeCount, "record_size": &db.recordSize, "ip_version": &db.ipVersion} {
		v, ok := m[key].(uint64)
		if !ok {
			return nil, fmt.Errorf("metadata: %s missing", key)
		}
		if v > uint64(len(buf))*8 { // no real value comes near; keeps the arithmetic below in range
			return nil, fmt.Errorf("metadata: %s %d is implausible", key, v)
		}
		*dst = uint(v)
	}
	if db.recordSize != 24 && db.recordSize != 28 && db.recordSize != 32 {
		return nil, fmt.Errorf("unsupported record size %d", db.recordSize)
	}
	if db.ipVersion != 4 && db.ipVersion != 6 {
		return nil, fmt.Errorf("unsupported ip_version %d", db.ipVersion)
	}
	treeSize := db.nodeCount * db.recordSize / 4
	if treeSize+16 > uint(i) {
		return nil, errors.New("search tree overruns the file")
	}
	db.data = buf[treeSize+16 : i]
	if db.ipVersion == 6 {
		node := uint(0)
		for n := 0; n < 96 && node < db.nodeCount; n++ {
			node = db.record(node, 0)
		}
		db.ipv4Start = node
	}
	return db, nil
}

// record returns the left (bit 0) or right (bit 1) record of node. node is
// always < nodeCount, and parseMMDB checked the tree fits in buf.
func (db *mmdb) record(node uint, bit uint) uint {
	b := db.buf
	switch db.recordSize {
	case 24:
		o := node*6 + bit*3
		return uint(b[o])<<16 | uint(b[o+1])<<8 | uint(b[o+2])
	case 28:
		o := node * 7
		if bit == 0 {
			return uint(b[o+3]>>4)<<24 | uint(b[o])<<16 | uint(b[o+1])<<8 | uint(b[o+2])
		}
		return uint(b[o+3]&0x0f)<<24 | uint(b[o+4])<<16 | uint(b[o+5])<<8 | uint(b[o+6])
	default:
		o := node*8 + bit*4
		return uint(binary.BigEndian.Uint32(b[o : o+4]))
	}
}

// walk follows the bits of an address down the tree from node. One loop per
// record size, with the record read inline: under Yaegi a call and a switch
// per bit cost more than the rest of the request.
func (db *mmdb) walk(node uint, bits []byte) uint {
	b, n, max := db.buf, db.nodeCount, uint(len(bits)*8)
	switch db.recordSize {
	case 24:
		for i := uint(0); i < max && node < n; i++ {
			o := node*6 + uint(bits[i>>3]>>(7-i&7)&1)*3
			node = uint(b[o])<<16 | uint(b[o+1])<<8 | uint(b[o+2])
		}
	case 28:
		for i := uint(0); i < max && node < n; i++ {
			o := node * 7
			if bits[i>>3]>>(7-i&7)&1 == 0 {
				node = uint(b[o+3]>>4)<<24 | uint(b[o])<<16 | uint(b[o+1])<<8 | uint(b[o+2])
			} else {
				node = uint(b[o+3]&0x0f)<<24 | uint(b[o+4])<<16 | uint(b[o+5])<<8 | uint(b[o+6])
			}
		}
	default:
		for i := uint(0); i < max && node < n; i++ {
			o := node*8 + uint(bits[i>>3]>>(7-i&7)&1)*4
			node = uint(b[o])<<24 | uint(b[o+1])<<16 | uint(b[o+2])<<8 | uint(b[o+3])
		}
	}
	return node
}

// lookup walks the tree and returns the data-section offset of ip's record.
func (db *mmdb) lookup(ip net.IP) (uint, bool) {
	node, bits := uint(0), net.IP(nil)
	if v4 := ip.To4(); v4 != nil {
		bits = v4
		if db.ipVersion == 6 {
			node = db.ipv4Start
		}
	} else if db.ipVersion == 6 {
		bits = ip.To16()
	} else {
		return 0, false
	}
	node = db.walk(node, bits)
	if node <= db.nodeCount { // == nodeCount: no data for this address
		return 0, false
	}
	off := node - db.nodeCount - 16
	if off >= uint(len(db.data)) {
		return 0, false
	}
	return off, true
}

// country returns country.iso_code for ip ("" if none), the field nginx's
// geoip2 `country iso_code` reads.
func (db *mmdb) country(ip net.IP) string {
	off, ok := db.lookup(ip)
	if !ok {
		return ""
	}
	db.mu.RLock()
	iso, hit := db.iso[off]
	db.mu.RUnlock()
	if hit {
		return iso
	}
	budget := maxValues
	if rec, _, err := decode(db.data, off, 0, &budget); err == nil {
		m, _ := rec.(map[string]interface{})
		c, _ := m["country"].(map[string]interface{})
		iso, _ = c["iso_code"].(string)
	}
	db.mu.Lock()
	db.iso[off] = iso
	db.mu.Unlock()
	return iso
}

// decode reads one value at off in a data section (or the metadata, which
// uses the same encoding) and returns it with the offset after it.
// Maps -> map[string]interface{}, arrays -> []interface{}, strings -> string,
// unsigned ints -> uint64, booleans -> bool; other types are skipped (nil).
func decode(d []byte, off uint, depth int, budget *int) (interface{}, uint, error) {
	if depth > maxDepth {
		return nil, 0, errDepth
	}
	*budget = *budget - 1
	if *budget < 0 {
		return nil, 0, errBudget
	}
	if off >= uint(len(d)) {
		return nil, 0, errors.New("offset out of range")
	}
	ctrl := d[off]
	off++
	typ := uint(ctrl >> 5)
	if typ == 1 { // pointer: follow it, but continue after the pointer itself
		ss := uint(ctrl>>3) & 3
		n := ss + 1
		if off+n > uint(len(d)) {
			return nil, 0, errors.New("pointer out of range")
		}
		var p uint
		switch ss {
		case 0:
			p = uint(ctrl&7)<<8 | uint(d[off])
		case 1:
			p = (uint(ctrl&7)<<16 | uint(d[off])<<8 | uint(d[off+1])) + 2048
		case 2:
			p = (uint(ctrl&7)<<24 | uint(d[off])<<16 | uint(d[off+1])<<8 | uint(d[off+2])) + 526336
		default:
			p = uint(binary.BigEndian.Uint32(d[off : off+4]))
		}
		v, _, err := decode(d, p, depth+1, budget)
		return v, off + n, err
	}
	if typ == 0 { // extended type
		if off >= uint(len(d)) {
			return nil, 0, errors.New("extended type out of range")
		}
		typ = 7 + uint(d[off])
		off++
	}
	size := uint(ctrl & 0x1f)
	if size >= 29 {
		n := size - 28
		if off+n > uint(len(d)) {
			return nil, 0, errors.New("size out of range")
		}
		ext := uint(0)
		for _, b := range d[off : off+n] {
			ext = ext<<8 | uint(b)
		}
		off += n
		size = [...]uint{29, 285, 65821}[n-1] + ext
	}
	switch typ {
	case 7: // map; no capacity from the file: a forged size must not allocate
		m := map[string]interface{}{}
		for i := uint(0); i < size; i++ {
			k, next, err := decode(d, off, depth+1, budget)
			if err != nil {
				return nil, 0, err
			}
			v, next2, err := decode(d, next, depth+1, budget)
			if err != nil {
				return nil, 0, err
			}
			ks, _ := k.(string)
			m[ks] = v
			off = next2
		}
		return m, off, nil
	case 11: // array
		var a []interface{}
		for i := uint(0); i < size; i++ {
			v, next, err := decode(d, off, depth+1, budget)
			if err != nil {
				return nil, 0, err
			}
			a = append(a, v)
			off = next
		}
		return a, off, nil
	case 14: // boolean: the value is the size, no payload
		// Not `return size != 0, ...`: Yaegi panics storing a comparison result
		// in an interface{} result ("reflect.Value.SetBool on interface Value").
		// GeoLite2 has a boolean (is_in_european_union) only in EU records.
		if size != 0 {
			return true, off, nil
		}
		return false, off, nil
	}
	if off+size > uint(len(d)) {
		return nil, 0, errors.New("value out of range")
	}
	payload := d[off : off+size]
	off += size
	switch typ {
	case 2: // utf-8 string
		return string(payload), off, nil
	case 5, 6, 9: // uint16, uint32, uint64
		if size > 8 {
			return nil, 0, fmt.Errorf("uint of %d bytes", size)
		}
		v := uint64(0)
		for _, b := range payload {
			v = v<<8 | uint64(b)
		}
		return v, off, nil
	}
	return nil, off, nil // double, bytes, int32, uint128, float, data cache: skipped
}
