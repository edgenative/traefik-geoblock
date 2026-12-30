// Copyright 2026 Lee Hetherington <lee@edgenative.net>
// SPDX-License-Identifier: Apache-2.0

package traefik_geoblock

// Runs the plugin as Traefik does: interpreted by Yaegi (the version Traefik
// v3.8 pins) with only the standard library symbols, no unsafe. Code can pass
// go test and still panic here (see the README), so CI runs this.
//
//	go test ./...                                                    # behaviour
//	GEOIP_DB=/path/GeoLite2-Country.mmdb go test -run '^$' -bench . ./...

import (
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/traefik/yaegi/interp"
	"github.com/traefik/yaegi/stdlib"
)

func yaegiHandler(b testing.TB, db, action string, blocked ...string) http.Handler {
	gopath := b.TempDir()
	dir := filepath.Join(gopath, "src", "github.com", "edgenative")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		b.Fatal(err)
	}
	root, _ := filepath.Abs("..")
	if err := os.Symlink(root, filepath.Join(dir, "traefik-geoblock")); err != nil {
		b.Fatal(err)
	}
	i := interp.New(interp.Options{GoPath: gopath})
	if err := i.Use(stdlib.Symbols); err != nil {
		b.Fatal(err)
	}
	if _, err := i.Eval(`import ("context"; "net/http"; gb "github.com/edgenative/traefik-geoblock")`); err != nil {
		b.Fatal(err)
	}
	if _, err := i.Eval(`func mk(path, action string, blocked []string, next http.Handler) (http.Handler, error) {
		c := gb.CreateConfig()
		c.DatabaseFilePath = path
		c.BlockedCountries = blocked
		c.Action = action
		return gb.New(context.Background(), next, c, "yaegi")
	}`); err != nil {
		b.Fatal(err)
	}
	v, err := i.Eval("mk")
	if err != nil {
		b.Fatal(err)
	}
	mk := v.Interface().(func(string, string, []string, http.Handler) (http.Handler, error))
	h, err := mk(db, action, blocked, http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))
	if err != nil {
		b.Fatal(err)
	}
	return h
}

func requests(n int) []*http.Request {
	r := rand.New(rand.NewSource(1))
	out := make([]*http.Request, n)
	for k := range out {
		ip := make(net.IP, 4)
		r.Read(ip)
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = net.JoinHostPort(ip.String(), "443")
		out[k] = req
	}
	return out
}

func benchServe(b *testing.B, h http.Handler) {
	reqs := requests(4096)
	rw := httptest.NewRecorder()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		h.ServeHTTP(rw, reqs[n%len(reqs)])
	}
}

var denylist = []string{"CN", "RU", "UA", "AF", "MO", "KZ", "KP", "KG", "PK", "SO", "UZ"}

func status(h http.Handler, remote string) int {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = remote
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	return rw.Code
}

// TestUnderYaegi: decisions are right when interpreted, including an EU record
// (the is_in_european_union boolean that once panicked only under Yaegi), and
// random addresses never panic.
func TestUnderYaegi(t *testing.T) {
	h := yaegiHandler(t, "../testdata/GeoIP2-Country-Test.mmdb", "status", "SE", "JP")
	for remote, want := range map[string]int{
		"89.160.20.112:1": 403, // SE, an EU record
		"[2001:218::]:1":  403, // JP over IPv6
		"81.2.69.160:1":   200, // GB
		"10.0.0.1:1":      200, // no country
	} {
		if got := status(h, remote); got != want {
			t.Errorf("%s: got %d want %d", remote, got, want)
		}
	}
	for _, req := range requests(2000) {
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
}

// TestDropUnderYaegi: "drop" hijacks and closes an HTTP/1.1 connection with
// nothing sent when the handler is interpreted, as in Traefik.
func TestDropUnderYaegi(t *testing.T) {
	h := yaegiHandler(t, "../testdata/GeoIP2-Country-Test.mmdb", "drop", "SE")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = "89.160.20.112:1" // as Traefik's PROXY-protocol listener would set it
		h.ServeHTTP(rw, r)
	}))
	srv.Start()
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if b, _ := io.ReadAll(conn); len(b) != 0 {
		t.Fatalf("got %d bytes, want none: %q", len(b), b)
	}
}

func BenchmarkYaegiGeoLite2(b *testing.B) {
	db := os.Getenv("GEOIP_DB")
	if db == "" {
		b.Skip("GEOIP_DB not set")
	}
	benchServe(b, yaegiHandler(b, db, "status", denylist...))
}

func BenchmarkNativeLookupGeoLite2(b *testing.B) {
	path := os.Getenv("GEOIP_DB")
	if path == "" {
		b.Skip("GEOIP_DB not set")
	}
	db, err := openMMDB(path)
	if err != nil {
		b.Fatal(err)
	}
	reqs := requests(4096)
	ips := make([]net.IP, len(reqs))
	for k, r := range reqs {
		h, _, _ := net.SplitHostPort(r.RemoteAddr)
		ips[k] = net.ParseIP(h)
	}
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		db.country(ips[n%len(ips)])
	}
}
