# Iterative DNS Resolver — How the Project Works

This document explains the architecture, wire-level packet format, resolution algorithm, verification harness, and observed test results for the iterative DNS resolver in this repository.

---

## 1. Project Overview & Strict Constraints

Instead of asking an OS or ISP recursive resolver (like `8.8.8.8`) to look up a domain on our behalf, this project builds an **iterative DNS resolver** from scratch over raw UDP sockets (RFC 1035). It sets the Recursion Desired flag to zero (`RD=0`) and walks the DNS hierarchy itself:

```text
Root server (.) -> TLD server (.vn / .com / .net / .edu) -> Authoritative server -> IPv4 A record
```

Key constraints enforced in the resolver modules (`src/dns_packet.py` and `src/resolver.py`):

| Constraint | How it is enforced |
| :--- | :--- |
| Standard library only | Only `socket`, `struct`, `sys`, `random`, and `time` are imported by the resolver modules. |
| No external DNS libraries | Zero usage of `dnspython` or `socket.getaddrinfo()` anywhere in the codebase. |
| Large UDP receive buffer | `sock.recvfrom(4096)` (`UDP_BUFFER_SIZE = 4096`) prevents dropping packets larger than 512 bytes. |
| Socket timeout | `DEFAULT_TIMEOUT = 3.0` seconds per query, enforced against a wall-clock deadline when discarding stray packets. |
| Non-recursive mode | Every query sets `RD=0`, starting from `a.root-servers.net` (`198.41.0.4:53`). |

> **Note:** Only the test harness [src/compare_dig.py](src/compare_dig.py) imports `os`, `re`, and `subprocess` so it can run the system `dig` binary side-by-side and write reports into `results/`.

---

## 2. Repository Structure

| Path | Purpose |
| :--- | :--- |
| [src/dns_packet.py](src/dns_packet.py) | **Steps 1 & 2:** RFC 1035 packet crafting, `QNAME` encoding, response parsing, `0xC0` name decompression with cycle protection, and offline unit tests. |
| [src/resolver.py](src/resolver.py) | **Step 3:** Iterative resolution loop, 13 ICANN root server hints, `CNAME` chain restarts, recursive missing-glue resolution, `NXDOMAIN`/`NODATA` handling, and timeout/error fallback. |
| [src/compare_dig.py](src/compare_dig.py) | **Step 4:** Verification script comparing our resolver against system `dig` and `dig +trace +nodnssec`, writing `results/comparison.md` and per-domain traces. |
| [captures/dig_trace_hust.txt](captures/dig_trace_hust.txt) | Reference `dig +trace hust.edu.vn` capture collected before coding. |
| [captures/trace_hust.pcapng](captures/trace_hust.pcapng) | Reference Wireshark packet capture for `hust.edu.vn`. |
| [results/comparison.md](results/comparison.md) | Generated Markdown comparison table and technical notes across all tested domains. |
| [results/traces/](results/traces/) | Saved step-by-step resolver traces and raw `dig` outputs for each tested domain (including the bonus missing-glue test `mit.edu`). |
| [docs/index.html](docs/index.html) | Single-file animated step-by-step explainer website built from the docs and traces. |

---

## 3. High-Level Architecture

```mermaid
flowchart TD
    Start["resolve(domain)"] --> Init["nameservers = 13 ROOT_SERVERS<br/>current_domain = normalized(domain)"]
    Init --> Validate["Validate domain via<br/>encode_domain_name()"]
    Validate -- "Invalid" --> RetInv["Return error (0 queries)"]
    Validate -- "Valid" --> NextNS{"More candidate<br/>nameservers?"}
    NextNS -- "Yes" --> Send["send_udp_query(current_domain, server_ip, RD=0)<br/>recvfrom(4096), timeout=3.0s; TCP fallback if TC=1"]
    Send --> NetErr{"Timeout / Socket Error /<br/>SERVFAIL / REFUSED / FORMERR?"}
    NetErr -- "Yes" --> NextNS
    NetErr -- "No" --> RcodeCheck{"RCODE == NXDOMAIN<br/>and AA == 1?"}
    RcodeCheck -- "Yes" --> RetNX["Return NXDOMAIN (stop)"]
    RcodeCheck -- "No (NOERROR)" --> AnsCheck{"ANSWER contains<br/>target record or CNAME?"}

    AnsCheck -- "Target record found" --> RetIP["Return record(s) (A, MX, AAAA, ...)"]
    AnsCheck -- "CNAME only" --> Restart["Append alias to canonical_chain<br/>current_domain = target<br/>nameservers = ROOT_SERVERS"]
    Restart --> NextNS

    AnsCheck -- "No usable ANSWER" --> AuthCheck{"AUTHORITY has<br/>in-zone NS records?"}
    AuthCheck -- "No (AA=1, NODATA)" --> RetND["Return NOERROR / NODATA"]
    AuthCheck -- "No (empty / out-of-zone)" --> NextNS
    AuthCheck -- "Yes" --> GlueCheck{"ADDITIONAL has<br/>IPv4 A glue?"}

    GlueCheck -- "Yes" --> UseGlue["nameservers = glue IP list<br/>save glueless NS in reserve_hosts"]
    UseGlue --> NextNS
    GlueCheck -- "No (missing glue)" --> RecGlue["Recursively call resolve(ns_host)<br/>with _seen_ns & depth guard"]
    RecGlue --> GlueOK{"Resolved any<br/>NS IPv4?"}
    GlueOK -- "Yes" --> UseRec["nameservers = resolved NS IPs"]
    UseRec --> NextNS
    GlueOK -- "No" --> NextNS

    NextNS -- "No" --> ReserveCheck{"reserve_hosts<br/>available?"}
    ReserveCheck -- "Yes" --> RecRes["Recursively resolve reserve_hosts"]
    RecRes --> NextNS
    ReserveCheck -- "No" --> RetFail["Return error (all NS failed)"]
```

---

## 4. Module-by-Module Explanation

### 4.1 Packet Crafting & Parsing — [src/dns_packet.py](src/dns_packet.py)

#### DNS Header (12 bytes, big-endian `!HHHHHH`)
Built by `build_header()` (`src/dns_packet.py:97`) and `build_query()` (`src/dns_packet.py:110`):

```text
 0  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                      ID                       |  16-bit random transaction ID
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|QR|   Opcode  |AA|TC|RD|RA|   Z    |   RCODE   |  0x0000 for iterative query (RD=0)
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    QDCOUNT                    |  1 (one question)
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    ANCOUNT                    |  0
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    NSCOUNT                    |  0
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    ARCOUNT                    |  0
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
```

#### `QNAME` Label Encoding
`encode_domain_name()` (`src/dns_packet.py:74`) strips any trailing dot, validates each label is 1–63 ASCII bytes and total wire length is ≤ 255 bytes, prefixes each label with its length byte, and ends with `0x00`.

For a real query captured in Step 1 (`hust.edu.vn`, `QTYPE=A (1)`, `QCLASS=IN (1)`):

```text
04 68 75 73 74   03 65 64 75   02 76 6e   00   00 01   00 01
│  h  u  s  t    │  e  d  u    │  v  n    │    │       └─ QCLASS = 1 (IN)
└─ len=4         └─ len=3      └─ len=2   │    └───────── QTYPE  = 1 (A)
                                          └────────────── terminator byte
```

Together with the 12-byte header, the full UDP query sent to `198.41.0.4:53` is **29 bytes**.

#### Response Parsing & `0xC0` Name Compression
`parse_response()` (`src/dns_packet.py:287`) reads:
1. **Header** (`parse_header()`, line 182): unpacks flags (`qr`, `opcode`, `aa`, `tc`, `rd`, `ra`, `z`, `rcode`) and section counts.
2. **Question section** (`parse_question()`, line 208): `qname`, `qtype`, `qclass`.
3. **Answer, Authority, and Additional sections** (`parse_record()`, line 260): each resource record contains `name`, `rtype`, `rclass`, `ttl`, `rdlength`, and decoded `data` (`_decode_rdata()`, line 223).

DNS packets avoid repeating domain suffixes by using **compression pointers**: when the top 2 bits of a label length byte are `11` (`(length & 0xC0) == 0xC0`), the remaining 14 bits give a byte offset back into the packet.

Example:
```text
Offset 12: 07 "example" 03 "com" 00        -> "example.com"
Offset 25: 03 "www" C0 0C                  -> "www" + jump to offset 12 -> "www.example.com"
```

`decode_domain_name()` (`src/dns_packet.py:125`) protects against malformed or malicious packets by:
- Recording every jumped target offset in a `visited` set (`ValueError` on cycle).
- Capping pointer hops at `max_jumps=20` (`ValueError` if exceeded).
- Checking pointer targets and label slices against `len(data)` (bounds checking).
- Rejecting reserved label prefixes (`0x40` and `0x80`).
- Returning `next_offset` right after the *first* 2-byte pointer so record parsing resumes at the correct position in the stream.

Supported RDATA decoders in `_decode_rdata()`:
- `A` (`1`): IPv4 via `socket.inet_ntop(AF_INET, ...)`
- `AAAA` (`28`): IPv6 via `socket.inet_ntop(AF_INET6, ...)`
- `NS` (`2`), `CNAME` (`5`), `PTR` (`12`): decompressed domain name (resolved against the full packet buffer)
- `MX` (`15`): 16-bit preference + decompressed exchange name
- `SOA` (`6`): `mname`, `rname`, `serial`, `refresh`, `retry`, `expire`, `minimum`
- `TXT` (`16`): length-prefixed character strings
- Other types (e.g., `DS`, `RRSIG`, `NSEC3`): raw hex string

---

### 4.2 Iterative Resolution Loop — [src/resolver.py](src/resolver.py)

#### Root Server Hints & Transport
- `ROOT_SERVERS` (`src/resolver.py:52`) stores all 13 ICANN root server IPv4 addresses, starting with `a.root-servers.net` (`198.41.0.4`).
- `send_udp_query()` (`src/resolver.py`) creates a UDP socket, sends the `RD=0` query to port `53`, and loops `recvfrom(4096)` until it receives a response (`QR=1`) matching both the **16-bit transaction ID** and **source IP address** (or the `3.0s` deadline expires). If the `TC=1` (truncated) flag is set, it retries automatically over TCP via `send_tcp_query()` (RFC 1035 §4.2.2).

#### Handling Every DNS Scenario
Inside `resolve()` (`src/resolver.py`):

0. **Early Domain Validation**: Validates the input domain (and every `CNAME` target) using `encode_domain_name()` before entering the network loop, rejecting empty labels (including double trailing dots), non-ASCII labels, and oversized names immediately with 0 queries.
1. **Direct Answer (`A`, `AAAA`, `MX`, `TXT`, `NS`, ...)**: `_extract_answer_chain()` maps all `CNAME` and target `qtype` records in the `ANSWER` section (case-insensitive), detects same-packet `CNAME` loops (including self-loops), and returns deduplicated records preserving order.
2. **`CNAME` Chains**: If the `ANSWER` section returns a `CNAME` alias without its target record, the resolver appends the alias to `canonical_chain`, guards against `CNAME` loops (`seen_cname_targets`) and depth (`max_cname_depth=10`), clears `reserve_hosts`, resets `nameservers = ROOT_SERVERS`, and restarts resolution from the root for the alias.
3. **Referrals with Glue & Out-of-Zone Filtering**: `_extract_referral()` filters `AUTHORITY` `NS` records individually so only records whose owner zone matches `current_domain` (or a parent zone) are kept, preventing out-of-zone referral poisoning. It matches kept `NS` hostnames against IPv4 `A` records in `ADDITIONAL` and saves glueless `NS` hostnames in `reserve_hosts`.
4. **Missing Glue Records (`NO-GLUE`)**: When an `AUTHORITY` section lists `NS` hostnames without any IPv4 `A` glue in `ADDITIONAL` (common in cross-TLD delegations like `.edu -> .net`), `_resolve_glueless_hosts()` recursively calls `resolve(ns_host, qtype=TYPE_A)` starting from root. It tracks `_seen_ns` and `max_glue_depth=4` to prevent infinite recursion, stops once it has at least 2 working IPv4 addresses, and preserves any remaining `NS` hosts in `reserve_hosts` for fallback.
5. **`NXDOMAIN` (`RCODE=3`)**: Accepted only when authoritative (`AA=1`); non-authoritative `NXDOMAIN` responses are ignored and the next nameserver is tried.
6. **`NODATA` (`NOERROR`, `AA=1`, no target records)**: Accepts authoritative `NODATA` (with `SOA` or empty `AUTHORITY`) and exits cleanly with code `0`; non-authoritative `NODATA`/`SOA` is ignored so the next nameserver is tried.
7. **Timeouts & Transient Errors**: On `socket.timeout`, `OSError`, parse errors, `SERVFAIL`, `REFUSED`, or `FORMERR`, the resolver logs the failure and tries the next nameserver (enforcing `max_hops` strictly inside the loop). If every glue IP fails and `reserve_hosts` exist, it attempts recursive resolution of the reserve `NS` hosts before giving up.
8. **Referral Loop Protection**: Tracks `(current_domain, zone, sorted(ns_hosts))` in `seen_referral_states` so a misconfigured server cannot bounce the resolver into an endless referral loop.

#### Note on `TC=1` (Truncated Responses) & TCP Fallback
Without EDNS0, classic UDP DNS responses are capped at 512 bytes. During live testing, `198.41.0.4` returned `TC=1` on several referrals (for example, `hust.edu.vn` returned **493 bytes** over UDP with 15 glue records, omitting the 16th `AAAA` record). When `response[2] & 0x02` (`TC=1`) is detected, `send_udp_query()` automatically retries over TCP port 53 (`send_tcp_query()` with a 2-byte length prefix per RFC 1035 §4.2.2) and retrieves the full untruncated response (e.g., **521 bytes** with `AR=16` for `hust.edu.vn`, **824 bytes** with `AR=26` for `google.com`).

---

### 4.3 Verification Harness — [src/compare_dig.py](src/compare_dig.py)

For each domain in `DOMAINS` (`hust.edu.vn`, `google.com`, `www.microsoft.com`, `github.com`, `nonexistent-test-123.com`) plus the bonus glueless test (`mit.edu`), `compare_dig.py`:

1. Calls `resolve(domain, verbose=False)` from `src/resolver.py`.
2. Runs `dig <domain> A` via `subprocess.run()` and parses `status`, `Query time`, `CNAME`, and `A` records.
3. Runs `dig +trace +nodnssec <domain> A` to capture the full reference delegation trace.
4. Classifies agreement via `classify_match()` (`EXACT MATCH`, `EXACT MATCH (NXDOMAIN)`, `PARTIAL OVERLAP`, `SAME /24 SUBNET`, `DIFF IP (check CDN/anycast)`, or `MISMATCH`).
5. Writes per-domain trace files to `results/traces/<domain>.txt` and a summary report to [results/comparison.md](results/comparison.md).

---

## 5. Real-World Trace Walkthroughs

### 5.1 Standard 3-Hop Delegation — `hust.edu.vn`
Full trace: [results/traces/hust.edu.vn.txt](results/traces/hust.edu.vn.txt)
1. `a.root-servers.net (198.41.0.4)` -> refers `vn` to `c.dns-servers.vn (203.119.38.105)` (+7 more)
2. `c.dns-servers.vn (203.119.38.105)` -> refers `hust.edu.vn` to `dns1.hust.edu.vn (202.191.56.194)` and `dns.hust.edu.vn (202.191.57.194)`
3. `dns1.hust.edu.vn (202.191.56.194)` -> returns authoritative `[AA=1]` `A 202.191.59.134`

### 5.2 Multi-Hop `CNAME` Chain — `www.microsoft.com`
Full trace: [results/traces/www.microsoft.com.txt](results/traces/www.microsoft.com.txt)
1. Queries #1–#3 resolve `www.microsoft.com` -> `ns1-39.azure-dns.com` returns **`CNAME www.microsoft.com-c-3.edgekey.net`**.
2. Resolver restarts from root (`[RESTART]`). Queries #4–#6 resolve `www.microsoft.com-c-3.edgekey.net` -> `a6-65.akam.net` returns **`CNAME e13678.dscb.akamaiedge.net`**.
3. Resolver restarts from root again. Queries #7–#10 follow `.net` -> `akamaiedge.net` -> `dscb.akamaiedge.net` -> `n0dscb.akamaiedge.net` returns **`A 23.53.210.103`** (`TTL=20s`).

### 5.3 Missing Glue Records — `mit.edu`
Full trace: [results/traces/bonus_glueless_mit.edu.txt](results/traces/bonus_glueless_mit.edu.txt)
1. Query #1: `a.root-servers.net` -> refers `.edu` to `d.edu-servers.net (192.31.80.30)`.
2. Query #2: `d.edu-servers.net` -> returns 8 `.akam.net` `NS` records with **`AR=0`** (no glue because `.net` is outside `.edu`).
3. Queries #3–#5: Recursive sub-lookup resolves `usw2.akam.net` -> `184.26.161.64`.
4. Queries #6–#8: Recursive sub-lookup resolves `asia1.akam.net` -> `95.100.175.64`.
5. Query #9: Original lookup resumes and queries `usw2.akam.net (184.26.161.64)` for `mit.edu` -> returns **`A 184.84.55.146`**.

### 5.4 Non-Existent Domain — `nonexistent-test-123.com`
Full trace: [results/traces/nonexistent-test-123.com.txt](results/traces/nonexistent-test-123.com.txt)
1. Query #1: `a.root-servers.net` -> refers `.com` to `l.gtld-servers.net (192.41.162.30)`.
2. Query #2: `l.gtld-servers.net` -> returns **`NXDOMAIN [AA=1]`** (`RCODE=3`). Resolver stops immediately.

---

## 6. How to Run Each Step

```powershell
# Step 1: Send a single non-recursive (RD=0) query to 198.41.0.4:53
python src/dns_packet.py hust.edu.vn --step1

# Step 2: Run offline compression/cycle unit tests + live root response parser
python src/dns_packet.py hust.edu.vn

# Step 3: Resolve any domain iteratively (full trace printed to terminal)
python src/resolver.py hust.edu.vn
python src/resolver.py www.microsoft.com
python src/resolver.py mit.edu
python src/resolver.py nonexistent-test-123.com

# Query other record types (AAAA, MX, TXT, NS, CNAME, ...)
python src/resolver.py google.com MX --quiet
python src/resolver.py hust.edu.vn AAAA --quiet

# Optional quiet summary only
python src/resolver.py hust.edu.vn --quiet

# Step 4: Run full comparison against system `dig` and regenerate results/
python src/compare_dig.py
```

---

## 7. Comparison Summary vs. `dig`

Latest recorded run from [results/comparison.md](results/comparison.md):

| Domain | Custom RCODE | `dig` RCODE | Custom IPv4 | `dig` IPv4 | Queries | Custom Time | `dig` Time | Result |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- |
| `hust.edu.vn` | `NOERROR` | `NOERROR` | `202.191.59.134` | `202.191.59.134` | 4 | 3452.5 ms | 51.0 ms | EXACT MATCH (1 timeout, 1 TCP) |
| `google.com` | `NOERROR` | `NOERROR` | 6 IPs (`74.125.200.x`) | 6 IPs (`172.217.70.x`) | 3 | 1130.0 ms | 48.0 ms | DIFF IP (round-robin/CDN, 1 TCP) |
| `www.microsoft.com` | `NOERROR` | `NOERROR` | `23.53.210.103` | `23.53.210.103` | 11 | 8843.3 ms | 64.0 ms | EXACT MATCH (2 CNAME hops, 1 timeout, 4 TCP) |
| `github.com` | `NOERROR` | `NOERROR` | `20.6.7.17` | `20.247.166.64` | 4 | 3340.6 ms | 55.0 ms | DIFF IP (anycast/GeoDNS, 1 timeout) |
| `nonexistent-test-123.com` | `NXDOMAIN` | `NXDOMAIN` | — | — | 3 | 4030.7 ms | 100.0 ms | EXACT MATCH (`NXDOMAIN`, 1 timeout, 1 TCP) |
| `mit.edu` *(bonus glueless)* | `NOERROR` | `NOERROR` | `184.84.55.146` | `23.15.150.186` | 9 (2 glue) | 4113.6 ms | 61.0 ms | DIFF IP (Akamai edge, 5 TCP) |

**Why `dig` is faster and sometimes returns different CDN IPs:**
- `dig` talks to the local/ISP recursive resolver, which keeps hot caches for root, TLD, and popular domains. Our resolver always starts cold at `198.41.0.4`.
- Providers like Google, GitHub, and Akamai return different edge/cluster IPs depending on the querying resolver's source IP, EDNS Client Subnet, and DNS round-robin rotation.

---

## 8. Limitations & Possible Extensions

- **No response caching**: Adding an in-memory TTL-based cache would drastically reduce latency for repeated TLD/NS lookups (especially during `CNAME` restarts and missing-glue recursion).
- **No EDNS0 (`OPT` record)**: Advertising a 1232- or 4096-byte UDP payload size would eliminate most `TC=1` flags and TCP fallback round trips from root/TLD servers.
- **No DNSSEC validation**: Records like `DS`, `RRSIG`, and `NSEC3` are parsed as raw hex and not cryptographically validated.
- **IPv4 transport only**: Although `AAAA` (IPv6) records can be queried and decoded, sockets themselves use `AF_INET` (IPv4) to talk to nameservers.
