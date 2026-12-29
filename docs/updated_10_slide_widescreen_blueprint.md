# Slides Content & Visual Layout Guide (10 Slides · 16:9 Widescreen)

An upgraded, spacious **10-slide** blueprint (**1 Cover + 8 Content + 1 Goodbye**, ~5.5 minutes) designed to eliminate clutter and keep visual focus locked on one core idea per slide.

## Global Visual Style Guide (De-cluttered)

| Element          | Specification                                                            |
| :--------------- | :----------------------------------------------------------------------- |
| Aspect ratio     | `16:9` Widescreen (`13.333 × 7.5 in`)                                    |
| Primary color    | HUST Crimson `#B91C2E` (accent bars, headers, key highlight ONLY)        |
| Secondary color  | HUST Gold `#D98C00` (subtle dividers, CNAME / `0xC0` jump arrows)        |
| Neutral surfaces | White `#FFFFFF`, Soft Gray `#F8FAFC`, Light Border `#E2E8F0`             |
| Text colors      | Dark Charcoal `#1F2937` (primary), Slate `#475569` (secondary/captions)  |
| Typography       | `Calibri` / `Segoe UI` (sans-serif), `Consolas` (hex, packets, CLI)      |
| **Golden Rule**  | **1 idea per slide · Leave ≥35% whitespace · Avoid colored border spam** |

---

## Slide 1 — Cover

**Layout:** Clean white `16:9` cover with a bold crimson + gold accent stripe on the left.

* **Title:** `ITERATIVE DNS RESOLVER`
* **Subtitle:** `RFC 1035 from Scratch · Pure Python Stdlib`
* **Meta line:** `Computer Networks Midterm | HUST`
* **3 Subtle Pills:** `RD = 0` · `UDP 4096B + TCP` · `Zero DNS Libs`

---

## Slide 2 — `1. Goal & Strict Constraints` *(Split from old Slide 2)*

**Layout:** Clean centered **4-column KPI layout** with generous whitespace above and below. No extra diagrams on this slide.

* **1. `5 Stdlib Modules`**
  `socket · struct · sys · random · time`
* **2. `Zero DNS Libs`**
  No `dnspython` or `socket.getaddrinfo()`
* **3. `UDP 4096B + TCP`**
  `3.0s` timeout · `TC=1` fallback to TCP `:53`
* **4. `13 Root Hints`**
  Always starts cold from `198.41.0.4` (`RD=0`)

---

## Slide 3 — `2. Recursive (RD=1) vs. Iterative (RD=0)` *(Split from old Slide 2)*

**Layout:** Two large side-by-side comparison columns. Left column uses **neutral gray**; right column uses **HUST Crimson border** to immediately signal "this is what we built."

* **Left Column (Gray) — `Recursive · RD = 1` (e.g. `8.8.8.8`)**
  * Flow: `Client` → `ISP / 8.8.8.8` *(handles Root → TLD → Auth)* → `Final IP`
  * Key traits: `1 request; cached & fast` · `Black box to the client`
* **Right Column (Crimson Highlight) — `Iterative · RD = 0` (Our Resolver)**
  * Flow (3 clean numbered steps):
    1. `Root (198.41.0.4)` → `.vn` NS referral
    2. `TLD (.vn server)` → `hust.edu.vn` NS
    3. `Auth (HUST NS)` → **`202.191.59.134`**
  * Key traits: `Client drives every hop (RD=0)` · `Full visibility; cold resolution`

*Animation tip:* Show Left Column first, then click to reveal Right Column.

---

## Slide 4 — `3. RFC 1035 Query Wire Format` *(Split from old Slide 3)*

**Layout:** Large, centered **3-segment wire bar** spanning ~80% of the slide width. Clean labels underneath each segment.

* **Top Caption:** `Query for hust.edu.vn — 29 bytes total`
* **Segment 1 — `HEADER · 12 Bytes` *(Crimson)***
  * `ID (2B)` | `Flags = 0x0000 (RD = 0)`
  * `QDCOUNT = 1` | `AN / NS / AR = 0`
* **Segment 2 — `QNAME · 13 Bytes` *(Gold)***
  * `04 hust  03 edu  02 vn  00`
  * Length-prefixed ASCII labels
* **Segment 3 — `TAIL · 4 Bytes` *(Slate Blue)***
  * `QTYPE = 1 (A)` | `QCLASS = 1 (IN)`

---

## Slide 5 — `4. Name Compression (0xC0) & Parser Guards` *(Split from old Slide 3)*

**Layout:** Clean 60/40 split. Large jump-pointer diagram on the left; **borderless bullet list** on the right (reduces box clutter).

* **Left Side — `0xC0` Jump Pointer Diagram:**
  * Row 1 (`Offset 12`): `[07] [example] [03] [com] [00]`
  * Upward Gold Arrow: `jump back to byte 12`
  * Row 2 (`Offset 42`): `[03] [www] [C0 0C]`
  * Bit breakdown (`Consolas`): `1100 0000 = pointer flag  |  0x0C = offset 12`
  * Result pill: `Decoded → www.example.com`
* **Right Side — `Parser Safety Guards` (Clean text + bold lead-ins):**
  * **`visited` offset set:** blocks infinite pointer loops
  * **`max_jumps = 20`:** caps chained pointers
  * **Strict `RDATA` bounds:** `A = 4B` | `AAAA = 16B`

*Animation tip:* Reveal Row 1 first, click to show Row 2 + jump arrow, click to reveal Right Side.

---

## Slide 6 — `5. Iterative Resolution Loop` *(Old Slide 4, simplified)*

**Layout:** Minimalist **5-box gray spine** across the top (only `Inspect Reply` highlighted in crimson), leading into a **2×2 grid of clean, short branch cards** (max 7 words per line), with a single dark rule strip at the bottom.

* **Top Spine:**
  `Validate QNAME` → `Root 198.41.0.4` → `UDP 4096B (RD=0)` → **`Inspect Reply`** → `Return A Record`
* **2×2 Decision Branches (Short & Punchy):**
  * **`TC = 1` (Truncated):** Retry same server via TCP `:53`
  * **`CNAME` (Alias):** Save target & restart from Root
  * **`NS + Glue` (`AR > 0`):** Filter out-of-zone NS & hop deeper
  * **`NS, No Glue` (`AR = 0`):** Recursively resolve NS IP (`depth ≤ 4`)
* **Bottom Rule Strip (`#1E293B`):**
  `AA=1 Stop (NXDOMAIN / NODATA)   |   3.0s Timeout → Next NS   |   Max 20 Hops`

*Animation tip:* Reveal the top spine first, then fade in the 4 branch cards.

---

## Slide 7 — `6. Real-World Edge Cases & Security` *(Old Slide 5, new vertical layout)*

**Layout:** Changed from 2×2 grid (to avoid repeating Slide 6) to **4 clean vertical columns** separated by subtle vertical hairlines.

| `CNAME Chains` | `Missing Glue (AR=0)` | `TC=1 TCP Fallback` | `Security Guards` |
| :--- | :--- | :--- | :--- |
| `www.microsoft.com` | `mit.edu` *(bonus)* | `RFC 1035 §4.2.2` | Response Checks |
| `edgekey` → `akamaiedge` | `.edu` returns no IPv4 glue | Seamless TCP `:53` retry | Match Tx ID, IP, `QR=1` |
| **`23.53.210.103`** (`11 hops`) | **`2 glue lookups`** (`9 hops`) | **`5 TCP retries`** on `mit.edu` | Require `AA=1` for NX |

---

## Slide 8 — `7. Verification: Wireshark & System dig` *(Old Slide 6, polished)*

**Layout:** Clean **5-column table** spanning ~85% width (highlight `hust.edu.vn` and `Status` column), with 2 compact takeaway lines underneath (no heavy bordered boxes).

| Domain                   | RCODE    | Resolver IPv4       | Hops | Status     |
| :----------------------- | :------- | :------------------ | :--: | :--------: |
| **hust.edu.vn**          | NOERROR  | `202.191.59.134`    |  4   | **EXACT**  |
| google.com               | NOERROR  | `74.125.200.102 (+5)` | 3  | DIFF (CDN) |
| www.microsoft.com        | NOERROR  | `23.53.210.103`     |  11  | **EXACT**  |
| github.com               | NOERROR  | `20.6.7.174`        |  4   | DIFF (CDN) |
| nonexistent-test-123.com | NXDOMAIN | —                   |  3   | **EXACT (NX)** |
| mit.edu *(bonus)*        | NOERROR  | `184.84.55.146`     |  9   | DIFF (CDN) |

* **Wireshark (`trace_hust.pcapng`, 73 pkts):** `f.root` (3 ms) → `b.dns-servers.vn` (`BADCOOKIE ≠ TC=1`) → Frame 70: `202.191.59.134`
* **Key Takeaway:** `6/6` RCODEs match `dig` · CDN IPs rotate by geo-IP · `dig` uses cache (~50 ms); ours runs cold

---

## Slide 9 — `8. Code Map & Live Demo` *(Old Slide 7, command fixed)*

**Layout:** Left 30% crimson brand panel (`HUST`), right 70% with **3 clean module rows** and a dark terminal block.

* **`src/dns_packet.py`** — RFC 1035 crafting · `0xC0` parser · offline unit tests
* **`src/resolver.py`** — Iterative loop · CNAME · missing glue · TCP fallback
* **`src/compare_dig.py`** — Automated check vs. `dig` + saved trace logs

**Quick Live Demo Commands** *(fixed `--step1` bug)*:
```bash
$ python src/dns_packet.py hust.edu.vn
$ python src/resolver.py hust.edu.vn
$ python src/resolver.py www.microsoft.com
$ python src/resolver.py mit.edu
$ python src/compare_dig.py
```

*Footer pill:* `Visual Animation Map: docs/index.html (works offline)`

---

## Slide 10 — `THANK YOU !`

**Layout:** Matching split screen — left 30% solid crimson branding panel (`HUST`), right 70% centered clean white text.

* **Title:** `THANK YOU !` *(Crimson, large bold)*
* **Subtitle:** `Questions & Live Demo`
* **Repo URL:** `github.com/Hinlcuwte/DNS-resolver-without-DNS-func`
* **Future Work:** `TTL Cache  ·  EDNS0  ·  DNSSEC`