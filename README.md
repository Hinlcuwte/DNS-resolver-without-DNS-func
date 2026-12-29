# Iterative DNS Resolver (Python Standard Library Only)

An iterative DNS resolver built from scratch in Python following **RFC 1035**, without using `dnspython`, `socket.getaddrinfo()`, or any external DNS libraries.

Instead of forwarding queries to a recursive resolver (like `8.8.8.8`), it sends non-recursive (`RD=0`) UDP queries starting from the root servers (`198.41.0.4:53`) and follows referrals across **Root → TLD → Authoritative** servers until it resolves an IPv4 `A` record.

For a deep-dive explanation of packet wire format, compression pointers, algorithms, and full trace walkthroughs, see [PROJECT_EXPLANATION.md](PROJECT_EXPLANATION.md).

---

## Features & Constraints

- **Standard library only** in the resolver modules (`src/dns_packet.py`, `src/resolver.py`): `socket`, `struct`, `sys`, `random`, and `time`.
- **No external DNS calls**: zero usage of `dnspython` or `socket.getaddrinfo()`.
- **Large UDP buffer & timeout**: `recvfrom(4096)` and a `3.0s` per-query timeout (with transaction ID and source IP validation).
- **RFC 1035 packet crafting & parsing**: Header, Question, Answer, Authority, and Additional sections.
- **DNS name compression (`0xC0`)**: Decodes compression pointers with cycle detection (`visited` set) and a `max_jumps=20` limit.
- **Full iterative resolution**:
  - Follows multi-hop `CNAME` chains (restarting from root when no `A` record is bundled).
  - Resolves **missing glue records** recursively when an `NS` referral lacks IPv4 `A` glue in the Additional section.
  - Handles `NXDOMAIN` (`RCODE=3`, requiring `AA=1`), authoritative `NODATA` (with or without `SOA`), out-of-zone referral filtering, referral/CNAME loop protection, early domain validation, and fallback across alternate nameservers on timeout or `SERVFAIL`/`REFUSED`/`FORMERR`.
  - Falls back to **TCP port 53** (RFC 1035 §4.2.2) whenever a UDP reply sets `TC=1` (truncated).
  - Supports additional record types beyond `A` (e.g., `AAAA`, `MX`, `TXT`, `NS`, `CNAME`, `SOA`).

---

## Requirements

- **Python 3.x** (tested on Python 3.12)
- **Outbound UDP port 53** access (some restrictive campus/corporate Wi-Fi networks block direct UDP 53 traffic to root servers)
- **System `dig` command** *(optional — only needed for `src/compare_dig.py`)*

---

## Project Structure

```text
.
├── src/
│   ├── dns_packet.py      # Steps 1 & 2: query builder, response parser, 0xC0 decompression & tests
│   ├── resolver.py        # Step 3: iterative resolution loop & CLI
│   └── compare_dig.py     # Step 4: side-by-side comparison harness against system `dig`
├── captures/
│   ├── dig_trace_hust.txt # Reference `dig +trace hust.edu.vn` output
│   └── trace_hust.pcapng  # Reference Wireshark capture
├── results/
│   ├── comparison.md      # Generated comparison report vs. `dig`
│   └── traces/            # Per-domain resolver traces and raw `dig` outputs
├── docs/
│   └── index.html         # Single-file animated step-by-step explainer website
├── PROJECT_EXPLANATION.md # Detailed technical walkthrough & diagrams
└── README.md
```

> **Note:** `src/compare_dig.py` uses `subprocess` solely to run the system `dig` CLI for comparison. The resolver itself (`src/dns_packet.py` and `src/resolver.py`) strictly uses only the 5 allowed stdlib modules.

---

## How to Run

### Step 1 — Craft & send a single non-recursive query to root (`198.41.0.4:53`)

```bash
python src/dns_packet.py hust.edu.vn --step1
```

### Step 2 — Run compression/cycle unit tests and parse a live root response

```bash
python src/dns_packet.py hust.edu.vn
```

### Step 3 — Run the full iterative DNS resolver

```bash
python src/resolver.py hust.edu.vn
python src/resolver.py google.com
python src/resolver.py www.microsoft.com
python src/resolver.py github.com
python src/resolver.py nonexistent-test-123.com

# Bonus: cross-TLD delegation without glue records (triggers recursive NS lookup)
python src/resolver.py mit.edu

# Query other record types (AAAA, MX, TXT, NS, CNAME, ...)
python src/resolver.py google.com MX --quiet
python src/resolver.py hust.edu.vn AAAA --quiet

# Show only the final summary without step-by-step trace
python src/resolver.py hust.edu.vn --quiet
```

### Step 4 — Compare against system `dig` and save reports

```bash
python src/compare_dig.py
```

This tests the 5 target domains plus `mit.edu` (missing glue), writes the summary table to [results/comparison.md](results/comparison.md), and saves detailed traces under `results/traces/`.

---

## Example Output

```text
$ python src/resolver.py hust.edu.vn
==> Resolving hust.edu.vn (starting from root servers)
  Query #1: hust.edu.vn -> a.root-servers.net (198.41.0.4) | 493B in 244.0ms | NOERROR [TC=1] (AN=0, NS=8, AR=15)
    [REFERRAL] zone=vn -> c.dns-servers.vn(203.119.38.105), a.dns-servers.vn(194.0.1.18), e.dns-servers.vn(203.119.60.105) (+5 more)
  Query #2: hust.edu.vn -> c.dns-servers.vn (203.119.38.105) | 98B in 26.4ms | NOERROR (AN=0, NS=2, AR=2)
    [REFERRAL] zone=hust.edu.vn -> dns1.hust.edu.vn(202.191.56.194), dns.hust.edu.vn(202.191.57.194)
  Query #3: hust.edu.vn -> dns1.hust.edu.vn (202.191.56.194) | 114B in 3.2ms | NOERROR [AA=1] (AN=1, NS=2, AR=2)
    [ANSWER] hust.edu.vn -> 202.191.59.134 (TTL=3600s)

=== Result for hust.edu.vn ===
RCODE          : NOERROR (0)
IPv4 A records : 202.191.59.134
Stats          : 3 queries, 0 glue lookups, 0 CNAME restarts, 0 timeouts, 274.5 ms
```

---

## Latest Comparison Results

See [results/comparison.md](results/comparison.md) for the full report and traces:

| Domain                     | RCODE      |  Hops | Result                                       |
| :------------------------- | :--------- | :---: | :------------------------------------------- |
| `hust.edu.vn`              | `NOERROR`  |   4   | EXACT (`202.191.59.134`, 1 TO, 1 TCP)        |
| `google.com`               | `NOERROR`  |   3   | `NOERROR` (6 round-robin IPs, 1 TCP)         |
| `www.microsoft.com`        | `NOERROR`  |   11  | EXACT (2 CNAME hops, `23.53.210.103`, 4 TCP) |
| `github.com`               | `NOERROR`  |   4   | `NOERROR` (anycast/GeoDNS IP, 1 TO)          |
| `nonexistent-test-123.com` | `NXDOMAIN` |   3   | EXACT (`NXDOMAIN`, 1 TO, 1 TCP)              |
| `mit.edu` *(bonus)*        | `NOERROR`  |   9   | `NOERROR` (2 glue lookups, 5 TCP)            |
