# Iterative DNS Resolver vs. `dig` Comparison Report

Generated on: `2026-12-23 16:31:24 +0700`

## Constraints Verified

- **Standard library only** in resolver modules (`src/dns_packet.py`, `src/resolver.py`): `socket`, `struct`, `sys`, `random`, `time`.
- **No external DNS libraries**: zero usage of `dnspython` or `socket.getaddrinfo()`.
- **UDP receive buffer**: `4096` bytes (`recvfrom(4096)`) with `3.0s` socket timeout.
- **Non-recursive iterative queries**: `RD=0` starting from `a.root-servers.net` (`198.41.0.4:53`).

## Summary Comparison Table (5 Required Domains)

| Domain | Custom RCODE | `dig` RCODE | Custom IPv4 (`A`) | `dig` IPv4 (`A`) | CNAME Chain | Queries | Timeouts | Custom Time (ms) | `dig` Query Time (ms) | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `hust.edu.vn` | `NOERROR` | `NOERROR` | `202.191.59.134` | `202.191.59.134` | — | 3 | 0 | 270.4 | 59.0 | EXACT MATCH |
| `google.com` | `NOERROR` | `NOERROR` | `74.125.200.102`, `74.125.200.139`, `74.125.200.138`, `74.125.200.100`, `74.125.200.113`, `74.125.200.101` | `74.125.24.102`, `74.125.24.101`, `74.125.24.139`, `74.125.24.113`, `74.125.24.138`, `74.125.24.100` | — | 3 | 0 | 531.3 | 60.0 | DIFF IP (check CDN/anycast) |
| `www.microsoft.com` | `NOERROR` | `NOERROR` | `23.53.210.103` | `23.53.210.103` | `www.microsoft.com-c-3.edgekey.net` → `e13678.dscb.akamaiedge.net` | 10 | 0 | 1535.2 | 62.0 | EXACT MATCH |
| `github.com` | `NOERROR` | `NOERROR` | `20.205.243.166` | `20.6.7.17` | — | 3 | 0 | 480.5 | 58.0 | DIFF IP (check CDN/anycast) |
| `nonexistent-test-123.com` | `NXDOMAIN` | `NXDOMAIN` | — | — | — | 2 | 0 | 477.3 | 93.0 | EXACT MATCH (NXDOMAIN) |

## Bonus Verification: Missing Glue Record Resolution

None of the 5 primary domains returned a glueless delegation from their TLD servers at runtime. To verify recursive missing-glue handling against live DNS infrastructure, we also tested `mit.edu` (cross-TLD delegation `.edu` → `.net` with `AR=0`):

| Domain | Custom RCODE | `dig` RCODE | Custom IPv4 (`A`) | `dig` IPv4 (`A`) | Glue Lookups | Queries | Custom Time (ms) | Status |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| `mit.edu` | `NOERROR` | `NOERROR` | `184.84.55.146` | `23.49.120.120` | 2 | 9 | 1490.1 | DIFF IP (check CDN/anycast) |

## Technical Notes

- **Why `dig` Query Time is lower**: `dig` uses the OS/ISP recursive resolver (typically cached), whereas our iterative resolver always queries cold starting from `198.41.0.4` (Root → TLD → Authoritative) with `RD=0`.
- **Root server `TC=1` flag**: Classic DNS queries without EDNS0 occasionally receive `TC=1` (truncated) from `198.41.0.4` when the full additional section exceeds 512 bytes (for example, `hust.edu.vn` returns 493 bytes with 8 `NS` records and 15 glue records, omitting the 16th `AAAA` record). Our parser still safely extracts the valid IPv4 glue records present in the packet.
- **CDN / Round-Robin differences**: Domains behind load balancers/CDNs (`google.com`, `www.microsoft.com`, `github.com`) may return different edge IPs depending on the querying resolver's source/EDNS subnet and round-robin rotation.
- **Trace files**: Full step-by-step traces and raw `dig` outputs are saved under `results/traces/`.

## Trace Index

- [hust.edu.vn.txt](traces/hust.edu.vn.txt)
- [google.com.txt](traces/google.com.txt)
- [www.microsoft.com.txt](traces/www.microsoft.com.txt)
- [github.com.txt](traces/github.com.txt)
- [nonexistent-test-123.com.txt](traces/nonexistent-test-123.com.txt)
- [bonus_glueless_mit.edu.txt](traces/bonus_glueless_mit.edu.txt)
