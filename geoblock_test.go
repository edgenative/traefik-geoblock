// Copyright 2026 Lee Hetherington <lee@edgenative.net>
// SPDX-License-Identifier: Apache-2.0

package traefik_geoblock

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

var fakeDB = map[string]string{
	"198.51.100.1": "RU",
	"198.51.100.2": "GB",
	"2001:db8::1":  "CN",
}

func newTest(t *testing.T, mutate func(*geoblock)) *geoblock {
	t.Helper()
	g := &geoblock{
		next: http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			rw.WriteHeader(http.StatusOK)
		}),
		blocked: countrySet([]string{"ru", " CN "}),
		allowed: map[string]bool{},
		drop:    true,
		status:  http.StatusForbidden,
		lookup:  func(ip net.IP) string { return fakeDB[ip.String()] },
	}
	if mutate != nil {
		mutate(g)
	}
	return g
}

// serve returns the status. A ResponseRecorder cannot be hijacked, so "drop"
// answers with the status code here, as it does on HTTP/2.
func serve(g *geoblock, remote string) int {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = remote
	req.Header.Set("X-Forwarded-For", "198.51.100.2") // must be ignored
	rw := httptest.NewRecorder()
	g.ServeHTTP(rw, req)
	return rw.Code
}

// On a real HTTP/1.1 connection "drop" closes it with nothing sent.
func TestDropClosesHTTP1Connection(t *testing.T) {
	g := newTest(t, func(g *geoblock) { g.lookup = func(net.IP) string { return "RU" } })
	srv := httptest.NewServer(g)
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if b, _ := io.ReadAll(bufio.NewReader(conn)); len(b) != 0 {
		t.Fatalf("got %d bytes, want none: %q", len(b), b)
	}
}

func TestDenylistDrops(t *testing.T) {
	g := newTest(t, nil)
	cases := map[string]int{
		"198.51.100.1:443":  403, // RU refused, X-Forwarded-For ignored
		"[2001:db8::1]:443": 403, // CN over v6, case/space-insensitive list
		"198.51.100.2:443":  200, // GB passes
		"10.0.0.1:443":      200, // no country (private) passes
		"garbage":           200, // unparseable peer passes, as nginx would
	}
	for remote, want := range cases {
		if got := serve(g, remote); got != want {
			t.Errorf("%s: got %d want %d", remote, got, want)
		}
	}
}

func TestStatusAction(t *testing.T) {
	g := newTest(t, func(g *geoblock) { g.drop = false; g.status = http.StatusForbidden })
	if got := serve(g, "198.51.100.1:1"); got != http.StatusForbidden {
		t.Fatalf("got %d want 403", got)
	}
}

func TestAllowlistMode(t *testing.T) {
	g := newTest(t, func(g *geoblock) { g.blocked = map[string]bool{}; g.allowed = countrySet([]string{"GB"}) })
	for remote, want := range map[string]int{"198.51.100.2:1": 200, "198.51.100.1:1": 403, "10.0.0.1:1": 200} {
		if got := serve(g, remote); got != want {
			t.Errorf("%s: got %d want %d", remote, got, want)
		}
	}
}

func TestAllowedCIDRBeatsCountry(t *testing.T) {
	g := newTest(t, func(g *geoblock) {
		_, n, _ := net.ParseCIDR("198.51.100.0/31")
		g.cidrs = []*net.IPNet{n}
	})
	if got := serve(g, "198.51.100.1:1"); got != 200 {
		t.Fatalf("got %d want 200", got)
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	next := http.NotFoundHandler()
	bad := []*Config{
		{},
		{DatabaseFilePath: "/nonexistent.mmdb"},
		{DatabaseFilePath: "x", BlockedCountries: []string{"RU"}, AllowedCountries: []string{"GB"}},
		{DatabaseFilePath: "x", Action: "teapot"},
		{DatabaseFilePath: "x", Action: "status", StatusCode: 7},
		{DatabaseFilePath: "x", StatusCode: 0},
		{DatabaseFilePath: "x", AllowedCIDRs: []string{"not-a-cidr"}},
	}
	for i, c := range bad {
		if _, err := New(nil, next, c, "t"); err == nil {
			t.Errorf("config %d: want error", i)
		}
	}
}
