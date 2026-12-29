# Iterative DNS Resolver vs. `dig` Comparison Report

Generated on: `2026-12-29 01:18:37 +0700`

## Constraints Verified

- **Standard library only** in resolver modules (`src/dns_packet.py`, `src/resolver.py`): `socket`, `struct`, `sys`, `random`, `time`.
- **No external DNS libraries**: zero usage of `dnspython` or `socket.getaddrinfo()`.
- **UDP receive buffer**: `4096` bytes (`recvfrom(4096)`) with `3.0s` socket timeout.
- **Non-recursive iterative queries**: `RD=0` starting from `a.root-servers.net` (`198.41.0.4:53`).

## Summary Comparison Table (5 Required Domains)

| Domain                     | RCODE      | Custom IPv4           | `dig` IPv4            |  Hops |   TO  | Ours/`dig` ms  | Status     |
| :------------------------- | :--------- | :-------------------- | :-------------------- | :---: | :---: | :------------: | :--------- |
| `hust.edu.vn`              | `NOERROR`  | `202.191.59.134`      | `202.191.59.134`      |   4   |   1   | 3452.5 / 51.0  | EXACT      |
| `google.com`               | `NOERROR`  | `74.125.200.102` (+5) | `172.217.70.113` (+5) |   3   |   0   | 1130.0 / 48.0  | DIFF (CDN) |
| `www.microsoft.com`        | `NOERROR`  | `23.53.210.103`       | `23.53.210.103`       |   11  |   1   | 8843.3 / 64.0  | EXACT      |
| `github.com`               | `NOERROR`  | `20.6.7.17`           | `20.247.166.64`       |   4   |   1   | 3340.6 / 55.0  | DIFF (CDN) |
| `nonexistent-test-123.com` | `NXDOMAIN` | —                     | —                     |   3   |   1   | 4030.7 / 100.0 | EXACT (NX) |

### Multi-IP & CNAME Details

- **`google.com` IPs** — Custom: `74.125.200.102`, `74.125.200.139`, `74.125.200.138`, `74.125.200.113`, `74.125.200.100`, `74.125.200.101`; `dig`: `172.217.70.113`, `172.217.70.138`, `172.217.70.139`, `172.217.70.102`, `172.217.70.100`, `172.217.70.101`
- **`www.microsoft.com` CNAME chain**: `www.microsoft.com-c-3.edgekey.net` → `e13678.dscb.akamaiedge.net`

## Bonus Verification: Missing Glue Record Resolution

None of the 5 primary domains returned a glueless delegation from their TLD servers in this run. To verify recursive missing-glue handling against live DNS infrastructure, we also tested `mit.edu`:

| Domain    | RCODE     | Custom IPv4     | `dig` IPv4      |  Glue |  Hops |  TCP  | Time (ms) | Status     |
| :-------- | :-------- | :-------------- | :-------------- | :---: | :---: | :---: | :-------: | :--------- |
| `mit.edu` | `NOERROR` | `184.84.55.146` | `23.15.150.186` |   2   |   9   |   5   |   4113.6  | DIFF (CDN) |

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
