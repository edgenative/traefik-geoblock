# traefik-geoblock

A Traefik middleware that refuses requests by client country, looked up in a
local MaxMind GeoLite2/GeoIP2 Country database. It makes no network lookups.

Built to replace nginx's `geoip2` + `map $country $allowed { default yes; XX no; }`
+ `return 444` with the same behaviour:

- **Denylist** (`blockedCountries`) or **allowlist** (`allowedCountries`) by ISO 3166-1 alpha-2 code.
- Addresses with **no country** (private, reserved, unknown) are **allowed**, as nginx's `default yes`.
- **`allowedCIDRs`** always pass: your own ranges, monitors.
- **`action: drop`** (the default) closes the connection with nothing sent, the equivalent of nginx 444.
  HTTP/2 and HTTP/3 connections cannot be hijacked, so those get `statusCode` (default 403).
  Use `action: status` to always answer with `statusCode`.
- The **client address** is the TCP peer (or the PROXY-protocol source), never `X-Forwarded-For`.
- The database **reloads** when its file changes. `geoipupdate` replaces it in place; checked every
  `reloadIntervalSeconds`, default 300. A broken new file is ignored and the last good one stays.
- **Startup fails** on a missing or unreadable database. A silent allow-all is worse than an error.

```yaml
experimental:
  localPlugins:
    geoblock:
      moduleName: github.com/edgenative/traefik-geoblock
---
http:
  middlewares:
    geo:
      plugin:
        geoblock:
          databaseFilePath: /usr/share/GeoIP/GeoLite2-Country.mmdb
          blockedCountries: [CN, RU]
          allowedCIDRs: ["192.0.2.0/24"]
```

## Why its own MaxMind reader

Traefik runs plugins in the Yaegi interpreter. It loads `unsafe` and `syscall` only when both the
plugin's manifest and the operator's static configuration opt in, and that opt-in then applies to
every plugin on that Traefik. Every MaxMind reader for Go uses `unsafe`, so `mmdb.go` is a minimal
reader written against the [MaxMind DB spec](https://maxmind.github.io/MaxMind-DB/), standard
library only. This plugin needs no opt-in.

The decoder treats the database as untrusted input. Every read is bounds-checked, nesting and
pointer chains are depth-limited, a work budget stops pointer amplification, and no allocation is
sized from the file. A corrupt or hostile file returns an error rather than crashing Traefik.

## Tests

```sh
go test ./...                                   # unit, record-size and hostile-data tests
go test -run '^$' -fuzz FuzzParse -fuzztime 60s # no input may panic the parser
cd oracle && go test -v ./...                   # under Yaegi, and against IncSW/geoip2
cd oracle && GEOIP_DB=/usr/share/GeoIP/GeoLite2-Country.mmdb go test -v ./...  # plus a real DB
cd oracle && GEOIP_DB=... go test -run '^$' -bench . -benchmem ./...
```

CI (`.github/workflows/ci.yml`) runs all of these except the real-DB runs. GeoLite2 can't be
redistributed, so CI uses MaxMind's test databases. `oracle/` vendors its dependencies, so CI
downloads nothing at job time.

- **Record sizes:** 24, 28 and 32 bits, IPv4 and IPv6, against MaxMind's own test databases
  (`testdata/`), plus their GeoIP2-Country and GeoLite2-Country test databases.
- **Oracle:** `oracle/` is a separate test-only module, never shipped. On a real GeoLite2-Country
  it agrees with `github.com/IncSW/geoip2` on 300,011 random IPv4 and IPv6 lookups. It also runs
  the plugin under Yaegi with an EU address, which is the case that once panicked there.
- **Fuzzing:** more than 6 million executions with no crash.
- **Under Yaegi:** the benchmark runs the plugin the way Traefik v3.8 does (Yaegi v0.16.3, standard
  library symbols only). It costs about 15 µs and about 530 allocations per request on an Apple M4 Pro
  core; natively, a cached lookup is about 55 ns. Results are cached per database record, so
  steady state never decodes.

## Things we learned the hard way

- **A plugin that fails to load disables every plugin** in that Traefik, not just itself. Their
  routers then fail with "middleware does not exist". Prove a plugin in a lab Traefik before
  deploying it next to others, such as the CrowdSec bouncer.
- **Code that passes `go test` can still panic under Yaegi.** `return size != 0, off, nil` into
  an `interface{}` result panics there ("reflect.Value.SetBool on interface Value"). GeoLite2
  stores a boolean only in EU records, so a lab that never sends an EU address never sees it.
  Run the Yaegi benchmark, with random addresses, before every release.
- **Do not `panic(http.ErrAbortHandler)` from a plugin.** Traefik's recovery middleware answers a
  500 when no headers were sent yet, and Yaegi wraps the panic value, so every request also logs a
  stack trace. Hijack and close the connection instead.
- **Under Yaegi, calls and switches in a hot loop dominate.** Inlining the tree walk per record
  size cut the cost per request from 37 µs to 15 µs.

## Licence

Apache-2.0, see `LICENSE`. GeoLite2 data is MaxMind's, under its own licence, and is not included. The test databases in `testdata/` are MaxMind's, used under the MIT License (`testdata/README.md`).
