// Copyright 2026 Lee Hetherington <lee@edgenative.net>
// SPDX-License-Identifier: Apache-2.0

// Package traefik_geoblock is a Traefik middleware that refuses requests by the
// country of the client address, looked up in a local MaxMind GeoLite2/GeoIP2
// Country database. It never calls out to a lookup service.
//
// The default action is "drop": the connection is closed with no response,
// like nginx's `return 444`. Addresses with no country (private, reserved,
// not in the database) are allowed, as an nginx `map ... { default yes; }`
// denylist does.
package traefik_geoblock

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Config is the middleware configuration.
type Config struct {
	// DatabaseFilePath is a GeoLite2-Country or GeoIP2-Country .mmdb file.
	DatabaseFilePath string `json:"databaseFilePath,omitempty"`
	// BlockedCountries are ISO 3166-1 alpha-2 codes to refuse (denylist mode).
	BlockedCountries []string `json:"blockedCountries,omitempty"`
	// AllowedCountries, when set, switches to allowlist mode: only these pass.
	// Addresses with no country still pass.
	AllowedCountries []string `json:"allowedCountries,omitempty"`
	// AllowedCIDRs always pass, whatever their country.
	AllowedCIDRs []string `json:"allowedCIDRs,omitempty"`
	// Action is "drop" (close the connection, nginx 444; HTTP/2 and HTTP/3
	// get StatusCode, since they cannot be hijacked) or "status".
	Action string `json:"action,omitempty"`
	// StatusCode is sent when Action is "status", and by "drop" on HTTP/2+.
	StatusCode int `json:"statusCode,omitempty"`
	// ReloadIntervalSeconds: how often to check the database file for a newer
	// copy (geoipupdate replaces it in place). 0 disables reloading.
	ReloadIntervalSeconds int `json:"reloadIntervalSeconds,omitempty"`
}

// CreateConfig returns the defaults.
func CreateConfig() *Config {
	return &Config{Action: "drop", StatusCode: http.StatusForbidden, ReloadIntervalSeconds: 300}
}

// lookupFunc returns the ISO country code of ip, or "" when it has none.
type lookupFunc func(ip net.IP) string

type geoblock struct {
	next    http.Handler
	name    string
	blocked map[string]bool
	allowed map[string]bool
	cidrs   []*net.IPNet
	drop    bool
	status  int

	path     string
	interval time.Duration
	mu       sync.RWMutex
	lookup   lookupFunc
	modTime  time.Time
	checked  time.Time
}

// New builds the middleware.
func New(_ context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	if config.DatabaseFilePath == "" {
		return nil, fmt.Errorf("geoblock %s: databaseFilePath is required", name)
	}
	if len(config.BlockedCountries) > 0 && len(config.AllowedCountries) > 0 {
		return nil, fmt.Errorf("geoblock %s: set blockedCountries or allowedCountries, not both", name)
	}
	g := &geoblock{
		next:     next,
		name:     name,
		blocked:  countrySet(config.BlockedCountries),
		allowed:  countrySet(config.AllowedCountries),
		status:   config.StatusCode,
		path:     config.DatabaseFilePath,
		interval: time.Duration(config.ReloadIntervalSeconds) * time.Second,
	}
	if g.status < 100 || g.status > 599 {
		return nil, fmt.Errorf("geoblock %s: statusCode %d is not an HTTP status", name, g.status)
	}
	switch config.Action {
	case "", "drop":
		g.drop = true
	case "status":
	default:
		return nil, fmt.Errorf("geoblock %s: action must be drop or status, not %q", name, config.Action)
	}
	for _, c := range config.AllowedCIDRs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("geoblock %s: allowedCIDRs: %w", name, err)
		}
		g.cidrs = append(g.cidrs, n)
	}
	// Fail at startup on a missing or unreadable database: a silent allow-all
	// is worse than a config error the operator sees.
	if err := g.load(); err != nil {
		return nil, fmt.Errorf("geoblock %s: %w", name, err)
	}
	return g, nil
}

func countrySet(codes []string) map[string]bool {
	set := make(map[string]bool, len(codes))
	for _, c := range codes {
		set[strings.ToUpper(strings.TrimSpace(c))] = true
	}
	return set
}

// load (re)reads the database file. The previous reader stays in use if the
// new file cannot be read (a half-written download, say).
func (g *geoblock) load() error {
	st, err := os.Stat(g.path)
	if err != nil {
		return err
	}
	db, err := openMMDB(g.path)
	if err != nil {
		return err
	}
	g.mu.Lock()
	g.lookup = db.country
	g.modTime = st.ModTime()
	g.checked = time.Now()
	g.mu.Unlock()
	return nil
}

// maybeReload checks the file at most once per interval, on the request path.
// ponytail: lazy stat under a lock, a watcher goroutine if this ever shows in profiles.
func (g *geoblock) maybeReload() {
	if g.interval <= 0 {
		return
	}
	g.mu.RLock()
	due := time.Since(g.checked) >= g.interval
	mod := g.modTime
	g.mu.RUnlock()
	if !due {
		return
	}
	g.mu.Lock()
	g.checked = time.Now()
	g.mu.Unlock()
	if st, err := os.Stat(g.path); err == nil && st.ModTime().After(mod) {
		_ = g.load()
	}
}

func (g *geoblock) refused(ip net.IP) bool {
	for _, n := range g.cidrs {
		if n.Contains(ip) {
			return false
		}
	}
	g.mu.RLock()
	country := g.lookup(ip)
	g.mu.RUnlock()
	if country == "" {
		return false
	}
	if len(g.allowed) > 0 {
		return !g.allowed[country]
	}
	return g.blocked[country]
}

func (g *geoblock) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	g.maybeReload()
	// The TCP peer, never X-Forwarded-For: this runs on the edge, where any
	// forwarded header is client-supplied.
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil || !g.refused(ip) {
		g.next.ServeHTTP(rw, req)
		return
	}
	if g.drop {
		// Close the connection with nothing sent, as nginx 444. Not a panic:
		// Traefik's recovery middleware answers 500 to one, and Yaegi wraps the
		// value so every refusal would log a stack trace. HTTP/2 and HTTP/3
		// cannot be hijacked; those get the status code instead.
		if conn, _, err := http.NewResponseController(rw).Hijack(); err == nil {
			_ = conn.Close()
			return
		}
	}
	rw.WriteHeader(g.status)
}
