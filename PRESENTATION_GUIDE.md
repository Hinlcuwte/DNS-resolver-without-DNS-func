# Presentation Guide & Script — Iterative DNS Resolver

A complete guide for presenting this Computer Networks midterm project (10–12 minutes + Q&A). It includes the core idea, a plain-English explanation of how the project works, a **10-slide blueprint with word-for-word spoken scripts**, a live demo playbook, and a teacher Q&A defense bank.

---

## 1. The Core Idea (60-Second Pitch & Analogy)

### Elevator Pitch
Most applications just call `socket.getaddrinfo()` or ask a recursive resolver like `8.8.8.8` to look up a domain name. In this project, we replaced that black box and built an **iterative DNS resolver from scratch following RFC 1035**, packing and parsing every byte ourselves over raw UDP and TCP sockets on port `53`.

To prove we truly implemented DNS (not just wrapped an existing library), the resolver modules use **only 5 Python standard library modules** — `socket`, `struct`, `sys`, `random`, and `time` — with zero `dnspython` and zero `socket.getaddrinfo()`.

### The Postal / Parcel Delivery Analogy (Matches `docs/index.html`)
Think of resolving `hust.edu.vn` like mailing a parcel without hiring a courier to run the whole trip for you:

- **Recursive DNS (`RD=1`, e.g. `8.8.8.8`)**: You drop the parcel at one big courier office and wait while *they* drive to every post office and bring back the answer.
- **Iterative DNS (`RD=0`, *our project*)**: You drive the parcel yourself. Each post office replies: *"I don't know the final street address, go ask this next office."*
  1. **Packing Factory (`src/dns_packet.py`)** packs your domain name into raw RFC 1035 bytes with `RD=0`.
  2. **Dispatch Hub (`src/resolver.py`)** sends the parcel to **Station 1: Root Post Office (`.`)**, then **Station 2: TLD Sorting Center (`.vn` / `.com` / `.net` / `.edu`)**, then **Station 3: Authoritative Office**.
  3. If an office puts a **forwarding sticker (`CNAME`)** on the parcel, you re-address it and restart from Root.
  4. If an office gives a server **name without a street address (missing glue)**, you pause the main trip and run a quick sub-trip to look up that server's IP first.
  5. If a reply is **cut off (`TC=1`)**, you automatically switch to a bigger truck (**TCP port 53**).
  6. When the Authoritative Office stamps **`AA=1`**, you deliver the final IP address to the **Destination Inbox**.

---

## 2. How the Whole Project Works (Technical Summary)

### Module Map

| File / Folder                                              | Role               | Summary                                     |
| :--------------------------------------------------------- | :----------------- | :------------------------------------------ |
| [src/dns_packet.py](src/dns_packet.py)                     | Steps 1–2 (Packet) | Header/QNAME, 5-section parse, `0xC0`.      |
| [src/resolver.py](src/resolver.py)                         | Step 3 (Engine)    | Iterative loop, TCP, CNAME, glue, `AA=1`.   |
| [src/compare_dig.py](src/compare_dig.py)                   | Step 4 (Harness)   | Compares vs. `dig`; writes report & traces. |
| [captures/dig_trace_hust.txt](captures/dig_trace_hust.txt) | `dig +trace` ref   | Baseline `hust.edu.vn` (`202.191.59.134`).  |
| [captures/trace_hust.pcapng](captures/trace_hust.pcapng)   | Wireshark capture  | Filtered 73-packet DNS/TCP-53 trace.        |
| [results/](results/)                                       | Outputs & traces   | `comparison.md` + 6 domain traces.          |
| [docs/index.html](docs/index.html)                         | Visual explainer   | Animated parcel map, hex & `0xC0` steppers. |

### Resolution Flowchart (`src/resolver.py`)

```mermaid
flowchart TD
    Start["resolve(domain, qtype)"] --> Val["Validate domain via encode_domain_name()"]
    Val -- "Invalid (empty label, non-ASCII, >63/255B)" --> Err["Return error immediately (0 queries)"]
    Val -- "Valid" --> Loop{"More candidate<br/>nameservers?"}
    Loop -- "Yes" --> UDP["send_udp_query(RD=0, buf=4096B, timeout=3.0s)<br/>Verify ID, source IP, and QR=1"]
    UDP -- "TC=1 (truncated)" --> TCP["send_tcp_query() on TCP port 53<br/>(2-byte length prefix, RFC 1035 §4.2.2)"]
    TCP --> Check
    UDP -- "TC=0" --> Check{"Timeout / OSError /<br/>SERVFAIL / REFUSED / FORMERR?"}
    Check -- "Yes" --> Loop
    Check -- "No" --> NX{"RCODE == NXDOMAIN<br/>and AA == 1?"}
    NX -- "Yes" --> RetNX["Return NXDOMAIN (stop)"]
    NX -- "No (NOERROR)" --> Ans{"ANSWER has target<br/>record or CNAME?"}

    Ans -- "Target record found" --> RetOK["Return records (A / AAAA / MX / TXT / NS)"]
    Ans -- "CNAME loop in packet" --> RetLoop["Stop & report CNAME loop"]
    Ans -- "CNAME only" --> Restart["Record alias, validate target,<br/>restart from 13 ROOT_SERVERS"]
    Restart --> Loop

    Ans -- "No usable ANSWER" --> Auth["Filter AUTHORITY NS records<br/>(reject out-of-zone referrals)"]
    Auth --> HasNS{"In-zone NS<br/>records left?"}
    HasNS -- "No (AA=1, NODATA)" --> RetND["Return NOERROR / NODATA (exit 0)"]
    HasNS -- "No (empty / out-of-zone)" --> Loop
    HasNS -- "Yes" --> Glue{"IPv4 A glue in<br/>ADDITIONAL?"}
    Glue -- "Yes" --> NextGlue["Set nameservers = glue IPs<br/>Save glueless NS in reserve_hosts"]
    NextGlue --> Loop
    Glue -- "No (AR=0)" --> Sub["Recursively resolve NS hostname(s)<br/>(_seen_ns + max_glue_depth=4)"]
    Sub -- "Found >= 1 IP" --> NextSub["Set nameservers = resolved IPs<br/>Keep remaining NS in reserve_hosts"]
    NextSub --> Loop
    Sub -- "Failed" --> Loop

    Loop -- "No" --> Res{"reserve_hosts<br/>available?"}
    Res -- "Yes" --> SubRes["Recursively resolve reserve_hosts"]
    SubRes --> Loop
    Res -- "No" --> Fail["Return error (all NS failed)"]
```

### Wire-Format Example (`hust.edu.vn`, 29 bytes)
- **Header (12 bytes, `struct.pack("!HHHHHH", ...)`)**: random 16-bit `ID`, `FLAGS = 0x0000` (`QR=0`, `RD=0`), `QDCOUNT=1`, `AN=NS=AR=0`.
- **Question (17 bytes)**:
  ```text
  04 hust  03 edu  02 vn  00   00 01   00 01
  (len+ASCII labels)      end  QTYPE=A QCLASS=IN
  ```
- **DNS Name Compression (`0xC0`)**: when the top 2 bits of a label length byte are `11` (`byte & 0xC0 == 0xC0`), the remaining 14 bits are a packet byte offset. `decode_domain_name()` tracks `visited` offsets and caps jumps at `20` to stop cyclic packets.

---

## 3. 10-Slide Deck Blueprint & Spoken Script (10–12 Minutes)

> **Tip:** Keep each slide clean and visual — put the *On-Slide Content* bullets on your slides, and speak the *Presenter Script* naturally in your own words.

---

### Slide 1 — Title Slide *(0.5 min)*
- **On-Slide Content**
  - Title: **Iterative DNS Resolver from Scratch (RFC 1035)**
  - Subtitle: *Pure Python Standard Library — No `dnspython`, No `getaddrinfo()`*
  - Course: Computer Networks — Midterm Project (Topic #3)
  - Student Name / Group · Instructor · Date
  - Repo link: `github.com/Hinlcuwte/DNS-resolver-without-DNS-func`
- **Visual**: Screenshot of the `docs/index.html` Postal Delivery Map hero.
- **Presenter Script**
  > "Good morning/afternoon Professor. Today I'm presenting my Computer Networks midterm project: building an iterative DNS resolver from scratch following RFC 1035. The main idea is to demystify how a domain name like `hust.edu.vn` turns into an IP address by crafting and parsing raw DNS packets ourselves over sockets — without using `dnspython`, `socket.getaddrinfo()`, or any external DNS library."

---

### Slide 2 — Problem Statement, Constraints & Goals *(0.5 min)*
- **On-Slide Content**
  - Why? Normal code treats DNS as a one-line black box (`getaddrinfo()` / `8.8.8.8`).
  - **Strict constraints**:
    - Only 5 stdlib modules: `socket`, `struct`, `sys`, `random`, `time`
    - Zero external DNS libraries (`dnspython` / `getaddrinfo()` forbidden)
    - UDP receive buffer `4096` bytes + `3.0s` timeout
  - **4-step incremental plan**: (1) Craft & send `RD=0` query → (2) Parse all 5 sections & `0xC0` compression → (3) Full iterative resolver → (4) Benchmark against system `dig`.
- **Visual**: 4-step horizontal progress bar.
- **Presenter Script**
  > "Normally, when a browser or Python program resolves a domain, it asks an ISP or public resolver like `8.8.8.8` to do everything. Our goal is to replace that black box under strict rules: only five standard-library modules — `socket`, `struct`, `sys`, `random`, and `time` — with a 4096-byte UDP buffer and a 3-second timeout. I built and tested the project in four stages: packet crafting, response parsing, the full iterative resolution loop, and side-by-side verification against `dig`."

---

### Slide 3 — DNS Fundamentals: Hierarchy & Iterative vs. Recursive *(1.0 min)*
- **On-Slide Content**
  - **DNS hierarchy**: Root (`.`, 13 server clusters) → TLD (`.vn`, `.com`, `.net`, `.edu`) → Authoritative (`dns.hust.edu.vn`).
  - **Recursive (`RD=1`) vs. Iterative (`RD=0`)**:
    | Mode      | `RD` Flag | Who travels to each server?   | Used by                          |
    | :-------- | :-------: | :---------------------------- | :------------------------------- |
    | Recursive |    `1`    | Upstream resolver (`8.8.8.8`) | End-user devices, `dig`          |
    | Iterative |    `0`    | **Our resolver itself**       | Recursive resolvers, our project |
  - Postal analogy: *"Ask the next post office"* instead of *"Deliver the whole letter for me."*
- **Visual**: Side-by-side diagram comparing Recursive (one hop to `8.8.8.8`) vs. Iterative (all hops returning to our resolver).
- **Presenter Script**
  > "DNS is structured like a tree: Root servers at the top, Top-Level Domain servers like `.vn` or `.com` in the middle, and Authoritative servers holding the actual records at the bottom. In a recursive query, we set `RD=1` and ask `8.8.8.8` to do all the traveling. In our iterative resolver, we set `RD=0` — meaning each server simply refers us to the next level, and our resolver makes every trip itself, just like driving a parcel from post office to post office."

---

### Slide 4 — Real-World Baseline: `dig +trace` & Wireshark Capture *(1.5 min)*
- **On-Slide Content**
  - Filtered capture: `captures/trace_hust.pcapng` (**73 packets**, `10,840` bytes — zero background traffic).
  - Exact frame breakdown of `dig +trace hust.edu.vn`:
    | Frames  | What happens on the wire                                                             |
    | :------ | :----------------------------------------------------------------------------------- |
    | `1–2`   | Query `8.8.8.8` for root `NS` list (`525B` DNS message)                              |
    | `3–28`  | Query `8.8.8.8` for IPv4 addresses of all 13 root servers                            |
    | `29–30` | Query `f.root-servers.net` (`192.5.5.241`) → `.vn` referral (`959B`, **3 ms**)       |
    | `31–46` | Resolve IPs of the 8 `.vn` TLD servers                                               |
    | `47–50` | Query `b.dns-servers.vn` (`203.119.73.105`) → `BADCOOKIE` (`RCODE 23`) twice         |
    | `51–56` | `dig` switches to **TCP** → receives `hust.edu.vn` NS referral                       |
    | `57–61` | Resolve IPs of `dns.hust.edu.vn` & `dns1.hust.edu.vn`                                |
    | `62–73` | TCP query to `dns.hust.edu.vn` (`202.191.57.194`) → **Frame 70: `A 202.191.59.134`** |
  - Key insight: TCP in frames `51–56` was caused by **DNS Cookie (`BADCOOKIE`, RCODE 23)**, *not* truncation (`TC=1`).
- **Visual**: Screenshot of Wireshark showing frames `29–30`, `47–56`, and `68–70` alongside `captures/dig_trace_hust.txt`.
- **Presenter Script**
  > "Before writing code, I captured a real `dig +trace hust.edu.vn` run in Wireshark and filtered it down to the exact 73 DNS packets in `captures/trace_hust.pcapng`. Frames 1 to 28 bootstrap the 13 root servers via `8.8.8.8`. In frames 29–30, `dig` asks `f.root-servers.net` and gets the `.vn` referral in just 3 milliseconds. An interesting detail showed up in frames 47–56: `b.dns-servers.vn` rejected two UDP queries with `BADCOOKIE` (RCODE 23), so `dig` automatically switched to TCP — not because of packet truncation, which is a great distinction to notice. Finally, in frame 70, `dns.hust.edu.vn` returns the authoritative answer `202.191.59.134`."

---

### Slide 5 — RFC 1035 Packet Structure (`src/dns_packet.py`, Step 1) *(1.0 min)*
- **On-Slide Content**
  - **12-byte Header** (`struct.pack("!HHHHHH", ...)`):
    - `ID` (16-bit random) · `FLAGS = 0x0000` (`QR=0, OPCODE=0, RD=0`)
    - `QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0`
  - **`QNAME` label encoding** (no ASCII dots sent on the wire):
    - `hust.edu.vn` → `\x04hust\x03edu\x02vn\x00`
  - `QTYPE = 1 (A)` · `QCLASS = 1 (IN)`
  - Total query size for `hust.edu.vn`: **29 bytes** (12 header + 13 `QNAME` + 4 `QTYPE`/`QCLASS`).
- **Visual**: Screenshot of the interactive hex packet builder from `docs/index.html` (`#factory`) for `hust.edu.vn`, highlighting `FLAGS = 0x0000` vs. truncated root reply `0x8200` (`TC=1`).
- **Presenter Script**
  > "In Step 1, `src/dns_packet.py` packs a valid RFC 1035 query. The header is exactly 12 bytes in network byte order: a random 16-bit transaction ID, flags set to `0x0000` so `RD=0`, one question, and zero answer/authority/additional counts. The domain name replaces dots with length bytes: 4 for `hust`, 3 for `edu`, 2 for `vn`, ending with a zero byte. With `QTYPE=1` for IPv4 `A` and `QCLASS=1` for Internet, the whole query sent to `198.41.0.4:53` is just 29 bytes."

---

### Slide 6 — Iterative Resolver Architecture (`src/resolver.py`) *(1.5 min)*
- **On-Slide Content**
  - **Clean separation**:
    1. `src/dns_packet.py` — wire encoding/decoding & compression tests (Steps 1–2)
    2. `src/resolver.py` — iterative loop, TCP fallback, error handling, CLI (Step 3)
    3. `src/compare_dig.py` — automated benchmark vs. `dig` (Step 4)
  - **Core loop**:
    - Validate domain early (0 queries on bad input)
    - Start from 13 hardcoded ICANN root hints (`a.root-servers.net` `198.41.0.4` first)
    - Send `RD=0` UDP query (`recvfrom(4096)`, verify `ID`, source IP, and `QR=1`)
    - Retry over **TCP port 53** if `TC=1` (2-byte length prefix)
    - Follow referrals, restart on `CNAME`, resolve missing glue, stop on authoritative `NXDOMAIN`/`NODATA`
- **Visual**: The Mermaid flowchart from Section 2 (or clean simplified boxes).
- **Presenter Script**
  > "The codebase is split into three focused Python files. First, `dns_packet.py` handles all binary packing and parsing. Second, `resolver.py` drives the iterative loop: it validates the domain up front, starts at the 13 root server hints, sends `RD=0` UDP queries with a 4096-byte buffer, checks the transaction ID, source IP, and `QR=1` response bit, and upgrades to TCP if `TC=1` is set. Third, `compare_dig.py` is a separate test harness that runs `dig` via `subprocess` strictly for comparison."

---

### Slide 7 — Hard Problems & Security Hardening *(1.5 min)*
- **On-Slide Content**
  - **`0xC0` Name Compression + Loop Guard**: top 2 bits `11` → 14-bit offset; `visited` set + `max_jumps=20` + strict `rdlength` bounds (blocks crafted self-loops & RDATA overruns).
  - **`CNAME` Chains**: detects in-packet self-loops; restarts from Root for external aliases (`www.microsoft.com` → `edgekey.net` → `akamaiedge.net`).
  - **Missing Glue (`AR=0`)**: recursively resolves glueless `NS` hostnames (`mit.edu` → `usw2.akam.net`, `asia1.akam.net`), with `_seen_ns` & depth limit + `reserve_hosts` fallback.
  - **TCP Fallback on `TC=1`**: RFC 1035 §4.2.2 retry fetches complete `.com`/`.net`/`.vn` referrals (`521B–844B`).
  - **Security & Validation**:
    - Filters `AUTHORITY` `NS` records individually (blocks out-of-zone referral poisoning like `.com` → `bank.org`).
    - Requires `AA=1` on `NXDOMAIN` and `NODATA`.
    - Rejects malformed `A`/`AAAA` lengths, double trailing dots (`hust.edu.vn..`), non-ASCII labels.
    - Supports multiple record types: `A`, `AAAA`, `MX`, `TXT`, `NS`, `CNAME`.
- **Visual**: Screenshot of the `0xC0` compression stepper (`docs/index.html` `#sorter`) showing a self-loop caught by `visited`.
- **Presenter Script**
  > "This slide covers the trickiest parts of RFC 1035 and the bugs I caught during testing. First, DNS name compression uses `0xC0` pointers, which can form infinite loops in malicious packets — so I track visited offsets, cap jumps at 20, and enforce strict `rdlength` bounds. Second, when a domain returns a `CNAME` without its IP, the resolver restarts from root. Third, on cross-TLD delegations like `mit.edu`, where the `.edu` server returns Akamai nameservers with zero glue records, the resolver recursively looks up the nameserver IPs first. Finally, I added TCP fallback on `TC=1`, out-of-zone referral filtering so a rogue server can't hijack another domain, `AA=1` verification for `NXDOMAIN`/`NODATA`, early domain validation, and multi-`QTYPE` support like `MX` and `AAAA`."

---

### Slide 8 — Live Demo *(2.0 min)*
- **On-Slide Content**
  - Visual walkthrough using **`docs/index.html`** (Postal Delivery Map: `hust.edu.vn`, `www.microsoft.com`, `mit.edu`, `nonexistent-test-123.com`, `google.com MX`).
  - Live terminal demos:
    - `python src/dns_packet.py --step1`
    - `python src/resolver.py hust.edu.vn`
    - `python src/resolver.py www.microsoft.com`
    - `python src/resolver.py mit.edu`
    - `python src/resolver.py nonexistent-test-123.com`
    - `python src/resolver.py google.com MX --quiet`
- **Visual**: Live browser (`docs/index.html`) + terminal window. *(Have `results/traces/*.txt` open as backup if venue Wi-Fi blocks port 53.)*
- **Presenter Script**
  > "Let me show this visually first using the interactive delivery map I built in `docs/index.html`. Here you can watch the parcel leave the Packing Factory as a 29-byte `RD=0` packet, travel iteratively to Root, upgrade to TCP on `TC=1`, follow the referral to `.vn`, and get the authoritative answer from HUST. Now let's run the actual Python resolver live on the terminal for `hust.edu.vn`, `www.microsoft.com` to show the 2-hop CNAME restart, `mit.edu` to show missing-glue recursion, `nonexistent-test-123.com` for `NXDOMAIN`, and `google.com MX`."

---

### Slide 9 — Verification & Comparison vs. `dig` *(1.0 min)*
- **On-Slide Content**
  - Latest recorded run from [results/comparison.md](results/comparison.md) (all RCODEs matched; **0 hard mismatches**):
    | Domain                     |   RCODE    |  Hops |  TCP  | Notes / Status                        |
    | :------------------------- | :--------: | :---: | :---: | :------------------------------------ |
    | `hust.edu.vn`              | `NOERROR`  |   4   |   1   | EXACT (`202.191.59.134`, 1 failover)  |
    | `google.com`               | `NOERROR`  |   3   |   1   | 6 `A` IPs (CDN round-robin)           |
    | `www.microsoft.com`        | `NOERROR`  |   11  |   4   | EXACT (2 CNAME hops, `23.53.210.103`) |
    | `github.com`               | `NOERROR`  |   4   |   0   | `NOERROR` (GeoDNS / anycast IP)       |
    | `nonexistent-test-123.com` | `NXDOMAIN` |   3   |   1   | EXACT (`NXDOMAIN`, `AA=1`)            |
    | `mit.edu` *(bonus)*        | `NOERROR`  |   9   |   5   | 2 glue lookups (Akamai edge IP)       |
  - *Why is `dig` faster?* `dig` hits the cached ISP/OS resolver (`8.8.8.8`); our resolver queries cold from root (plus `3.0s` timeouts only when a packet drops — 0 timeouts on a clean link).
  - *Why do some IPs differ?* Google, GitHub, and Akamai return different edge servers based on client IP, location, and DNS round-robin.
  - All 5/5 compression tests + 14/14 edge-case unit tests pass.
- **Visual**: Table + bar chart comparing query counts (`2–11` hops).
- **Presenter Script**
  > "To verify correctness, `compare_dig.py` tested the 5 required domains plus `mit.edu` for missing glue. Every single RCODE matched `dig` with zero hard mismatches. `hust.edu.vn`, `www.microsoft.com`, and `nonexistent-test-123.com` were exact matches. For `google.com`, `github.com`, and `mit.edu`, the IPs differ only because CDNs and round-robin load balancers return different edge servers depending on the querying resolver's IP and timing. And `dig` is faster because it uses `8.8.8.8`'s hot cache, whereas we start cold from the root every time."

---

### Slide 10 — Conclusion & Future Extensions *(0.5 min)*
- **On-Slide Content**
  - **What we accomplished**:
    - Complete RFC 1035 iterative DNS resolver using only 5 stdlib modules
    - Handles compression loops, `CNAME` chains, missing glue, `TC=1` TCP fallback, `NXDOMAIN`/`NODATA`, timeouts, out-of-zone filtering, and multiple `QTYPE`s
    - Clean Wireshark capture + automated `dig` comparison + animated visual explainer
  - **Future extensions**:
    - In-memory **TTL-based cache** (cuts repeated root/TLD trips dramatically)
    - **EDNS0 (`OPT` record)** advertising a 1232–4096B UDP buffer (reduces `TC=1` TCP fallbacks)
    - **DNSSEC validation** (`RRSIG`, `DS`, `DNSKEY`, `NSEC3`)
    - **IPv6 (`AF_INET6`) socket transport** to talk to IPv6 nameservers directly
- **Visual**: Clean 2-column summary card.
- **Presenter Script**
  > "In summary, we built a working, standards-compliant iterative DNS resolver purely on Python's standard library, verified it against real DNS infrastructure and `dig`, and hardened it against malformed packets and spoofing. If we extended this further, the biggest upgrades would be TTL-based caching, EDNS0 to avoid most TCP fallbacks, DNSSEC signature validation, and IPv6 socket transport. Thank you for listening — I'm happy to answer any questions!"

---

## 4. Live Demo Playbook & Emergency Backup

### Pre-Demo Checklist (5 minutes before presenting)
1. Switch to a clean connection (4G/5G hotspot recommended — campus Wi-Fi sometimes blocks outbound UDP port 53).
2. Run `ipconfig /flushdns`.
3. Open [docs/index.html](docs/index.html) in a browser tab (set Speed to **Slow** or **Normal** for visibility).
4. Open a terminal in `d:\dns-resolver-midterm` with font size enlarged.

### Exact Demo Sequence (~2 minutes)
```powershell
python src/dns_packet.py --step1            # 29B raw query -> 493B root reply (TC=1)
python src/dns_packet.py hust.edu.vn        # 5/5 compression tests + live root parse
python src/resolver.py hust.edu.vn          # 3 hops (+ TCP fallback / failover if needed)
python src/resolver.py www.microsoft.com    # 2-hop CNAME restart
python src/resolver.py mit.edu              # Missing glue recursion (2 sub-lookups)
python src/resolver.py nonexistent-test-123.com  # Authoritative NXDOMAIN (AA=1)
python src/resolver.py google.com MX --quiet     # Multi-QTYPE demo
```

### Backup Plan (If Classroom Wi-Fi Blocks Port 53)
- `docs/index.html` works **100% offline** — double-click it to animate all 6 clean scenarios + the `Failover demo` tab.
- Open the pre-recorded real traces in [results/traces/](results/traces/) and [results/comparison.md](results/comparison.md).
- Run the offline compression tests directly:
  ```powershell
  python -c "import sys; sys.path.insert(0, 'src'); import dns_packet; dns_packet._run_compression_tests()"
  ```

---

## 5. Teacher Q&A Defense Bank (8 Likely Questions)

1. **Why do you set `RD = 0` in the query header?**
   - `RD` (*Recursion Desired*) tells the nameserver whether we want it to resolve the whole name for us (`1`) or just return a referral to a lower-level server (`0`). Root and TLD servers expect iterative queries and return referrals when `RD=0`.

2. **How does `0xC0` DNS name compression work, and how do you avoid infinite loops?**
   - When the top two bits of a length byte are `11` (`byte & 0xC0 == 0xC0`), the remaining 14 bits represent a byte offset earlier in the packet where the rest of the domain name is stored. In `decode_domain_name()`, we record every jumped offset in a `visited` set (raising `ValueError` on any repeat), cap total jumps at `20`, and bounds-check both the pointer target and label lengths against `len(data)`.

3. **Why does DNS use UDP port 53 instead of TCP, and when does it switch to TCP?**
   - Standard DNS queries and answers are small and latency-sensitive, so UDP avoids TCP's 3-way handshake overhead. Classic UDP DNS is capped at 512 bytes (without EDNS0); when a response exceeds that limit, the server sets `TC=1` (*Truncated*). Our `send_udp_query()` detects `response[2] & 0x02` and retries via `send_tcp_query()` on TCP port 53 with a 2-byte length prefix (RFC 1035 §4.2.2).

4. **In your Wireshark capture (`captures/trace_hust.pcapng`), why did `dig` switch to TCP in frames 51–56?**
   - Not because of `TC=1`! Frames `47–50` show `b.dns-servers.vn` rejecting two UDP queries with **`BADCOOKIE` (`RCODE 23`)** because of DNS Cookie protection. `dig` then retried over TCP (which proves the client's IP via the 3-way handshake) and received the referral in frame `56`. By contrast, our Python resolver has no EDNS0 Cookie extension and switches to TCP specifically on `TC=1`.

5. **What is a Glue Record, and what happens when it is missing?**
   - When a parent zone delegates `example.com` to `ns1.example.com`, the client would face a chicken-and-egg problem finding `ns1.example.com`'s IP. So the parent puts `ns1`'s IPv4 `A` record in the `ADDITIONAL` section — that's a *glue record*. When delegation crosses TLDs (like `mit.edu` → `usw2.akam.net`), the `.edu` server omits glue (`AR=0`). Our `_resolve_glueless_hosts()` pauses the main lookup, recursively calls `resolve(ns_host, qtype=TYPE_A)` from root (guarded by `_seen_ns` and `max_glue_depth=4`), and keeps unused NS hosts in `reserve_hosts`.

6. **Why is `dig` faster, and why do some IPs (`google.com`, `github.com`, `mit.edu`) differ from `dig`?**
   - `dig` queries a local/ISP recursive resolver (`8.8.8.8`) with warm caches, whereas our resolver starts cold at root on every lookup. Large sites using CDNs or GeoDNS return different edge/cluster IPs depending on the querying resolver's source IP, network location, and round-robin rotation. What matters for correctness is matching `RCODE` and valid authoritative answers from the same zone/CNAME chain.

7. **What security and edge-case bugs did you test and harden against?**
   - **Out-of-zone referral poisoning**: `_extract_referral()` filters each `NS` record individually so a `.com` server cannot inject an `NS` record for `bank.org`.
   - **Non-authoritative `NXDOMAIN`/`NODATA`**: we require `AA=1` before accepting them.
   - **Spoofed/echoed packets**: both UDP and TCP verify transaction `ID`, source IP (UDP), and `QR=1`.
   - **Malformed RDATA**: strict checks on `A` (4B), `AAAA` (16B), name end boundaries inside `rdlength`, and truncated `TXT`.
   - **Same-packet `CNAME` self-loops** and **invalid domains** (double trailing dot `hust.edu.vn..`, non-ASCII labels, >63B labels) rejected immediately with 0 queries.

8. **Why did `dns1.hust.edu.vn` (`202.191.56.194`) time out in some runs?**
   - That server was genuinely unresponsive at the time — even official `dig +trace` sent 3 unanswered retries to `202.191.56.194` and failed. Meanwhile `dns.hust.edu.vn` (`202.191.57.194`) replied in ~4 ms. Because our resolver rotates through alternate nameservers on timeout, it recovered automatically and still returned `202.191.59.134`.
