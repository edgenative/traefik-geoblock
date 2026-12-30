// Copyright 2026 Lee Hetherington <lee@edgenative.net>
// SPDX-License-Identifier: Apache-2.0

// Test-only module: compares the plugin's reader (mmdb.go, symlinked) with
// github.com/IncSW/geoip2, and runs the plugin under Yaegi as Traefik does.
// Never shipped in the plugin. Dependencies are vendored, so CI builds offline.
// Without GEOIP_DB it uses MaxMind's test databases in ../testdata; with it,
// a real database as well:
//
//	GEOIP_DB=/path/GeoLite2-Country.mmdb go test ./...
package traefik_geoblock

import (
	"math/rand"
	"net"
	"os"
	"testing"

	"github.com/IncSW/geoip2"
)

// databases: MaxMind's Country test databases, plus GEOIP_DB when set.
func databases() []string {
	dbs := []string{"../testdata/GeoIP2-Country-Test.mmdb", "../testdata/GeoLite2-Country-Test.mmdb"}
	if p := os.Getenv("GEOIP_DB"); p != "" {
		dbs = append(dbs, p)
	}
	return dbs
}

func TestMatchesIncSW(t *testing.T) {
	for _, path := range databases() {
		t.Run(path, func(t *testing.T) { matchIncSW(t, path) })
	}
}

func matchIncSW(t *testing.T, path string) {
	ours, err := openMMDB(path)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := geoip2.NewCountryReaderFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r := rand.New(rand.NewSource(1))
	fixed := []string{"8.8.8.8", "1.1.1.1", "77.88.8.8", "114.114.114.114", "81.2.69.142", "2001:4860:4860::8888", "2a02:6b8::feed:0ff", "10.0.0.1", "::1", "192.0.2.1", "2001:db8::1",
		"81.2.69.160", "2.125.160.216", "89.160.20.112", "2001:218::", "67.43.156.0"} // last five: in the test DBs
	n, mismatches, found := 0, 0, 0
	check := func(ip net.IP) {
		n++
		want := ""
		if rec, err := ref.Lookup(ip); err == nil && rec != nil {
			want = rec.Country.ISOCode
		}
		got := ours.country(ip)
		if got != "" {
			found++
		}
		if got != want {
			mismatches++
			if mismatches < 10 {
				t.Errorf("%s: ours %q, IncSW %q", ip, got, want)
			}
		}
	}
	for _, s := range fixed {
		check(net.ParseIP(s))
	}
	for i := 0; i < 200000; i++ {
		b := make([]byte, 4)
		r.Read(b)
		check(net.IP(b))
	}
	for i := 0; i < 100000; i++ {
		b := make([]byte, 16)
		r.Read(b)
		b[0] = 0x20 | b[0]&0x0f // 2000::/4, where allocations live
		check(net.IP(b))
	}
	t.Logf("%d lookups, %d with a country, %d mismatches", n, found, mismatches)
}
