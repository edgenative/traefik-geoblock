// Copyright 2026 Lee Hetherington <lee@edgenative.net>
// SPDX-License-Identifier: Apache-2.0

package traefik_geoblock

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// The record value under "ip" for an address, in MaxMind's MaxMind-DB-test-*
// databases (each network's record names its own first address).
func ipField(t *testing.T, db *mmdb, addr string) string {
	t.Helper()
	off, ok := db.lookup(net.ParseIP(addr))
	if !ok {
		return ""
	}
	budget := maxValues
	rec, _, err := decode(db.data, off, 0, &budget)
	if err != nil {
		t.Fatalf("%s: %v", addr, err)
	}
	m, _ := rec.(map[string]interface{})
	s, _ := m["ip"].(string)
	return s
}

func TestRecordSizes(t *testing.T) {
	v4 := map[string]string{"1.1.1.1": "1.1.1.1", "1.1.1.3": "1.1.1.2", "1.1.1.7": "1.1.1.4",
		"1.1.1.15": "1.1.1.8", "1.1.1.31": "1.1.1.16", "1.1.1.32": "1.1.1.32", "1.1.1.33": ""}
	v6 := map[string]string{"::1:ffff:ffff": "::1:ffff:ffff", "::2:0:1": "::2:0:0", "::2:0:41": "::2:0:40",
		"::2:0:52": "::2:0:50", "::2:0:59": "::2:0:58", "::3:0:0": ""}
	for _, size := range []string{"24", "28", "32"} {
		for name, want := range map[string]map[string]string{"ipv4": v4, "ipv6": v6} {
			db, err := openMMDB(filepath.Join("testdata", "MaxMind-DB-test-"+name+"-"+size+".mmdb"))
			if err != nil {
				t.Fatalf("%s-%s: %v", name, size, err)
			}
			if db.recordSize != map[string]uint{"24": 24, "28": 28, "32": 32}[size] {
				t.Fatalf("%s-%s: record size %d", name, size, db.recordSize)
			}
			for addr, w := range want {
				if got := ipField(t, db, addr); got != w {
					t.Errorf("%s-%s %s: got %q want %q", name, size, addr, got, w)
				}
			}
		}
	}
}

func TestCountryTestDatabases(t *testing.T) {
	want := map[string]string{"81.2.69.160": "GB", "2.125.160.216": "GB", "89.160.20.112": "SE",
		"2001:218::": "JP", "67.43.156.0": "BT", "127.0.0.1": ""}
	for _, f := range []string{"GeoIP2-Country-Test.mmdb", "GeoLite2-Country-Test.mmdb"} {
		db, err := openMMDB(filepath.Join("testdata", f))
		if err != nil {
			t.Fatal(err)
		}
		for addr, w := range want {
			for i := 0; i < 2; i++ { // second pass is served from the cache
				if got := db.country(net.ParseIP(addr)); got != w {
					t.Errorf("%s %s (pass %d): got %q want %q", f, addr, i, got, w)
				}
			}
		}
	}
}

func TestHostileData(t *testing.T) {
	// A pointer to itself: unbounded recursion without the depth limit.
	budget := maxValues
	if _, _, err := decode([]byte{0x20, 0x00}, 0, 0, &budget); !errors.Is(err, errDepth) {
		t.Errorf("self pointer: got %v, want errDepth", err)
	}
	// An array of 4 pointers back to itself: 4^depth values without the budget.
	budget = maxValues
	bomb := []byte{0x04, 0x04, 0x20, 0x00, 0x20, 0x00, 0x20, 0x00, 0x20, 0x00}
	if _, _, err := decode(bomb, 0, 0, &budget); err == nil {
		t.Error("pointer bomb: want an error")
	}
	// A map claiming 2^24 entries in a few bytes must fail, not allocate.
	budget = maxValues
	if _, _, err := decode([]byte{0xff, 0xff, 0xff, 0xff}, 0, 0, &budget); err == nil {
		t.Error("forged map size: want an error")
	}
}

// FuzzParse: no input may panic the parser or a lookup. Run with
// go test -fuzz FuzzParse -fuzztime 60s
func FuzzParse(f *testing.F) {
	files, _ := filepath.Glob(filepath.Join("testdata", "*.mmdb"))
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	ips := []net.IP{net.ParseIP("1.1.1.3"), net.ParseIP("81.2.69.160"), net.ParseIP("::2:0:41"), net.ParseIP("2001:218::")}
	f.Fuzz(func(t *testing.T, b []byte) {
		db, err := parseMMDB(b)
		if err != nil {
			return
		}
		for _, ip := range ips {
			db.country(ip)
		}
	})
}
