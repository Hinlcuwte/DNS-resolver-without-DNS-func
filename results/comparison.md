# Iterative DNS Resolver vs. `dig` Comparison Report

Generated on: `2026-12-29 01:18:37 +0700`

## Constraints Verified

- **Standard library only** in resolver modules (`src/dns_packet.py`, `src/resolver.py`): `socket`, `struct`, `sys`, `random`, `time`.
- **No external DNS libraries**: zero usage of `dnspython` or `socket.getaddrinfo()`.
- **UDP receive buffer**: `4096` bytes (`recvfrom(4096)`) with `3.0s` socket timeout.
- **Non-recursive iterative queries**: `RD=0` starting from `a.root-servers.net` (`198.41.0.4:53`).

## Summary Comparison Table (5 Required Domains)

| Domain | Custom RCODE | `dig` RCODE | Custom IPv4 (`A`) | `dig` IPv4 (`A`) | CNAME Chain | Queries | Timeouts | Custom Time (ms) | `dig` Query Time (ms) | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `hust.edu.vn` | `NOERROR` | `NOERROR` | `202.191.59.134` | `202.191.59.134` | — | 4 | 1 | 3452.5 | 51.0 | EXACT MATCH |
| `google.com` | `NOERROR` | `NOERROR` | `74.125.200.102`, `74.125.200.139`, `74.125.200.138`, `74.125.200.113`, `74.125.200.100`, `74.125.200.101` | `172.217.70.113`, `172.217.70.138`, `172.217.70.139`, `172.217.70.102`, `172.217.70.100`, `172.217.70.101` | — | 3 | 0 | 1130.0 | 48.0 | DIFF IP (check CDN/anycast) |
| `www.microsoft.com` | `NOERROR` | `NOERROR` | `23.53.210.103` | `23.53.210.103` | `www.microsoft.com-c-3.edgekey.net` → `e13678.dscb.akamaiedge.net` | 11 | 1 | 8843.3 | 64.0 | EXACT MATCH |
| `github.com` | `NOERROR` | `NOERROR` | `20.6.7.17` | `20.247.166.64` | — | 4 | 1 | 3340.6 | 55.0 | DIFF IP (check CDN/anycast) |
| `nonexistent-test-123.com` | `NXDOMAIN` | `NXDOMAIN` | — | — | — | 3 | 1 | 4030.7 | 100.0 | EXACT MATCH (NXDOMAIN) |

## Bonus Verification: Missing Glue Record Resolution

None of the 5 primary domains returned a glueless delegation from their TLD servers in this run. To verify recursive missing-glue handling against live DNS infrastructure, we also tested `mit.edu`:

| Domain | Custom RCODE | `dig` RCODE | Custom IPv4 (`A`) | `dig` IPv4 (`A`) | Glue Lookups | Queries | TCP Fallbacks | Custom Time (ms) | Status |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `mit.edu` | `NOERROR` | `NOERROR` | `184.84.55.146` | `23.15.150.186` | 2 | 9 | 5 | 4113.6 | DIFF IP (check CDN/anycast) |

## Technical Notes

- **Why `dig` Query Time is lower**: `dig` uses the OS/ISP recursive resolver (typically cached), whereas our iterative resolver always queries cold starting from `198.41.0.4` (Root → TLD → Authoritative) with `RD=0`.
- **Truncation / TCP fallback**: TCP fallback (`TC=1` -> RFC 1035 §4.2.2 TCP retry) was triggered for: `hust.edu.vn` (1), `google.com` (1), `www.microsoft.com` (4), `nonexistent-test-123.com` (1), `mit.edu` (5).
- **IP differences**: Non-identical IPv4 sets were returned for `google.com`, `github.com`, `mit.edu`; check whether those domains use CDN/anycast/round-robin DNS.
- **Trace files**: Full step-by-step traces and raw `dig` outputs are saved under `results/traces/`.

## Trace Index

- [hust.edu.vn.txt](traces/hust.edu.vn.txt)
- [google.com.txt](traces/google.com.txt)
- [www.microsoft.com.txt](traces/www.microsoft.com.txt)
- [github.com.txt](traces/github.com.txt)
- [nonexistent-test-123.com.txt](traces/nonexistent-test-123.com.txt)
- [bonus_glueless_mit.edu.txt](traces/bonus_glueless_mit.edu.txt)
