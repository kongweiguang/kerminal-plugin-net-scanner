<!-- @author kongweiguang -->
# Kerminal Network Scanner & Diagnostics (`kongweiguang.net-scanner`)

A standalone Rust sidecar plugin for [Kerminal](https://github.com/kongweiguang/Kerminal) providing three daily network operations tools in a unified native panel and via MCP tools:

1. **Port Scan (`ports`)**
   - Presets (`common` 22 ops ports, `web`, `db`) or custom expressions (`22,80,443,8000-8080`, up to 2048 ports).
   - Bounded concurrent TCP scanning (max 64 concurrent), optional short-timeout service Banner probing (SSH/FTP/SMTP/Redis/HTTP `Server` header), and live throttled progress updates.
   - Click any discovered open port for latency, inferred service, banner details, inline copy, and safe external browser launch (HTTPS or loopback/RFC1918 HTTP only).

2. **LAN Discovery (`lan`)**
   - Auto-detects active private IPv4 interfaces and allows custom private CIDR input with strict safety gates: private (`10/8`, `172.16/12`, `192.168/16`) or link-local (`169.254/16`) subnets only, maximum 1024 addresses (`/22` or smaller).
   - Non-privileged fast multi-port TCP probing (`22, 80, 443, 445, 3389, 135, 53`) combined with OS ARP cache lookup (`arp -a` on Windows/macOS, `/proc/net/arp` on Linux).

3. **Network Diagnostics (`diag`)**
   - Accepts a hostname, IP address, or `http(s)://` URL.
   - Reports DNS resolution (IPv4/IPv6 + elapsed ms), 4x TCP RTT probes (min/avg/max + loss%), and X.509 TLS certificate inspection (CN, SAN, issuer, validity dates, days remaining, and status badge).

## MCP Tools

- `scan_ports`: `{ host, ports?, preset?, timeout_ms?, probe_banner? }`
- `scan_lan`: `{ cidr?, timeout_ms? }`
- `diagnose_host`: `{ target, port?, check_tls? }`

## Development & Verification

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
kerminal-plugin build
kerminal-plugin check
kerminal-plugin package
kerminal-plugin conformance .\.kerminal\build\bin\kerminal-plugin-sidecar.exe --id kongweiguang.net-scanner --version 0.1.0
```

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
