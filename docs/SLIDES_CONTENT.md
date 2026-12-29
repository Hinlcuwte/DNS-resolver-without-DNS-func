# Slides Content & Visual Layout Guide (6 Content Slides + Start & Goodbye)

A compact, portable **8-slide** blueprint (**1 Cover + 6 Content + 1 Goodbye**, ~5–5.5 minutes) to rebuild the **Iterative DNS Resolver** deck in PowerPoint, Google Slides, or Canva on any computer. Synced with [Iterative_DNS_Resolver_Presentation.pptx](Iterative_DNS_Resolver_Presentation.pptx) and [generate_slides.py](generate_slides.py).

## Global Visual Style Guide

| Element          | Specification                                                            |
| :--------------- | :----------------------------------------------------------------------- |
| Aspect ratio     | `4:3` (`10 × 7.5 in`) or adapt horizontally for `16:9`                   |
| Primary color    | HUST Crimson `#B91C2E` (top header bar, key borders, title highlights)   |
| Secondary color  | HUST Gold `#D98C00` (accent underline, arrows, CNAME & pointer callouts) |
| Semantic accents | Blue `#1D4ED8` (UDP/TCP), Green `#047857` (`EXACT` / final IP)           |
| Neutral surfaces | White `#FFFFFF`, Card `#F8FAFC`, Border `#CBD5E1`, Terminal `#1E293B`    |
| Text colors      | Dark Charcoal `#1F2937` (primary), Slate `#4B5563` (captions/sublabels)  |
| Typography       | `Calibri` / `Segoe UI` (sans-serif), `Consolas` (hex, packets, CLI)      |
| Compactness rule | Short phrases only — diagrams, cards, and tables over prose paragraphs   |

---

## Slide 1 — Cover

**Layout:** Clean white cover with a crimson/gold accent (either HUST dotted semicircle on the right, or a bold crimson + gold left stripe).

```text
+--------------------------------------------------+
| [HUST Logo]                          . . . . .   |
|                                        . . . . . |
|  ITERATIVE DNS RESOLVER                  . . . . |
|  RFC 1035 from Scratch · Pure Python     . . . . |
|  Computer Networks Midterm | HUST      . . . . . |
|                                      . . . . .   |
|  (RD = 0)  (UDP 4096B + TCP)  (Zero DNS Libs)    |
+--------------------------------------------------+
```

**On-Slide Content:**
- **Title:** `ITERATIVE DNS RESOLVER`
- **Subtitle:** `RFC 1035 from Scratch · Pure Python Stdlib`
- **Meta line:** `Computer Networks Midterm | HUST`
- **3 Pills:** `RD = 0` (Crimson) | `UDP 4096B + TCP` (Gold) | `Zero DNS Libs` (Dark Charcoal)

---

## Slide 2 — `1. Goal, Constraints & Iterative (RD=0)`

**Layout:** Top row of **4 compact KPI cards**, followed by two equal **side-by-side comparison cards** (Slate header left, Crimson header & border right).

```text
+--------------------------------------------------+
| 1. Goal, Constraints & Iterative (RD=0)          |
|--------------------------------------------------|
| [KPI 1]   [KPI 2]   [KPI 3]   [KPI 4]            |
|                                                  |
| +----------------------+ +---------------------+ |
| | Recursive · RD = 1   | | Iterative · RD = 0  | |
| | [Client] -> [8.8.8.8]| | (1) [Root] -> .vn   | |
| |   v handles hops v   | | (2) [TLD]  -> hust  | |
| | [Returns final IP]   | | (3) [Auth] -> IP    | |
| | • 2 short bullets    | | • 2 short bullets   | |
| +----------------------+ +---------------------+ |
+--------------------------------------------------+
```

**On-Slide Content:**
- **Top KPI Cards (4):**
  1. `5 Stdlib Modules` — `socket · struct · sys · random · time` *(Crimson tint)*
  2. `Zero DNS Libs` — `No dnspython / getaddrinfo()` *(Gold tint)*
  3. `UDP 4096B + TCP` — `3.0s timeout · TC=1 → TCP` *(Blue tint)*
  4. `13 Root Hints` — `Starts at 198.41.0.4 (RD=0)` *(Green tint)*
- **Left Card — `Recursive · RD = 1 (e.g. 8.8.8.8)`:**
  - Mini flow: `[Client]` → `[ISP / 8.8.8.8 (all hops)]` → `▼ Root → TLD → Auth internally ▼` → `[Returns final IP]`
  - Bullets: `1 request; cached & fast` · `Black box to the client`
- **Right Card — `Iterative · RD = 0 (Our Resolver)`:**
  - 3 numbered hop rows:
    1. `[Root 198.41.0.4]` → `.vn NS referral` *(Gold)*
    2. `[TLD .vn server]` → `hust.edu.vn NS` *(Blue)*
    3. `[Auth HUST NS]` → `202.191.59.134` *(Green)*
  - Bullets: `Client drives every hop (RD=0)` · `Full visibility; cold resolution`

---

## Slide 3 — `2. RFC 1035 Packet & 0xC0 Compression`

**Layout:** Top half shows a 3-segment color-coded wire-format bar (`29 bytes`). Bottom half splits ~65/35 between a visual `0xC0` jump-pointer diagram (left) and a crimson-tinted safety card (right).

```text
+--------------------------------------------------+
| 2. RFC 1035 Packet & 0xC0 Compression            |
|--------------------------------------------------|
| Wire Format: hust.edu.vn (29 bytes total)        |
| [ HEADER 12B ] [ QNAME 13B ] [ TAIL 4B ]         |
|                                                  |
| Name Compression (0xC0)         Parser Guards    |
| [Off 12] [07][example][03][com] [• visited set]  |
|                   ^ jump back   [• max_jumps=20] |
| [Off 42] [03][www][C0 0C]       [• RDATA bounds] |
|   ( Result -> www.example.com )                  |
+--------------------------------------------------+
```

**On-Slide Content:**
- **Top Wire Format Bar (`Wire Format: Query for hust.edu.vn (29 bytes total)`):**
  - **HEADER · 12 Bytes** *(Crimson)*: `ID (2B) | Flags = 0x0000 (RD=0)` / `QDCOUNT = 1   AN/NS/AR = 0`
  - **QNAME · 13 Bytes** *(Gold)*: `04 hust  03 edu  02 vn  00` / `length-prefixed ASCII labels`
  - **TAIL · 4 Bytes** *(Blue)*: `QTYPE = 1 (A)` / `QCLASS = 1 (IN)`
- **Bottom Left — `Name Compression Pointer (0xC0)`:**
  - Row 1: Pill `Offset 12` (Blue) + boxes `[07] [example] [03] [com] [00]`
  - Arrow pointing up from `C0 0C` toward Row 1, label: `jump back to byte 12` *(Gold)*
  - Row 2: Pill `Offset 42` (Crimson) + boxes `[03] [www] [C0 0C]` *(Gold border)*
  - Caption (`Consolas`): `1100 0000 = pointer flag  |  0x0C = offset 12`
  - Green result pill: `Decoded Result → www.example.com`
- **Bottom Right — `Parser Safety Guards`:**
  - `visited offset set` — `blocks infinite loops`
  - `max_jumps = 20` — `caps pointer chains`
  - `Strict RDATA bounds` — `A = 4B | AAAA = 16B`

---

## Slide 4 — `3. Iterative Resolution Loop`

**Layout:** Top **5-box horizontal spine** with arrows; down arrow from box 4 (`Inspect Reply`) into a **2×2 grid of color-coded decision cards**; dark slate summary bar across the bottom.

```text
+--------------------------------------------------+
| 3. Iterative Resolution Loop                     |
|--------------------------------------------------|
| [Validate]->[Root]->[UDP 4096B]->[Inspect]->[IP] |
|                                      v           |
| [| TC=1 Truncated Reply ] [| CNAME Alias       ] |
| [| NS + Glue (AR > 0)   ] [| NS, No Glue (AR=0)] |
|                                                  |
| [ Stop: AA=1 | 3.0s Timeout->Next | Max 20 Hops] |
+--------------------------------------------------+
```

**On-Slide Content:**
- **Top 5-Box Spine:** `Validate QNAME` → `Root 198.41.0.4` → `UDP 4096B (RD=0)` → `Inspect Reply` → `Return A Record`
- **2×2 Decision Branch Cards** *(colored left accent bar on each)*:
  - **Blue — `TC = 1  Truncated Reply`:** `Retry same server on TCP :53 (2-byte length prefix, RFC 1035 §4.2.2)`
  - **Gold — `CNAME  Canonical Alias`:** `Save alias target & restart from Root (visited set stops CNAME loops)`
  - **Green — `NS + Glue  (AR > 0)`:** `Filter out-of-zone NS records; pick glue IPv4 & hop deeper`
  - **Crimson — `NS, No Glue  (AR = 0)`:** `Recursively resolve NS hostname first (max_glue_depth = 4)`
- **Bottom Dark Rule Strip (`#1E293B`, yellow bold text):**
  `Stop on AA=1 NXDOMAIN / NODATA   |   3.0s Timeout → Next NS IP   |   Max 20 Hops`

---

## Slide 5 — `4. Edge Cases from Our Traces`

**Layout:** Clean **2×2 card grid**. Each card has a tinted header bar with title left, monospace badge pill right, and 3 ultra-short bullets pulled strictly from `results/traces/*.txt`.

```text
+--------------------------------------------------+
| 4. Edge Cases from Our Traces                    |
|--------------------------------------------------|
| +----------------------+ +---------------------+ |
| | CNAME Chains   [tag] | | Missing Glue  [tag] | |
| | • 3 trace bullets    | | • 3 trace bullets   | |
| +----------------------+ +---------------------+ |
| +----------------------+ +---------------------+ |
| | Timeout & TCP  [tag] | | NXDOMAIN      [tag] | |
| | • 3 trace bullets    | | • 3 trace bullets   | |
| +----------------------+ +---------------------+ |
+--------------------------------------------------+
```

**On-Slide Content:**
- **Card 1 — `CNAME Chains`** *(Gold, pill: `www.microsoft.com`)*:
  - `→ ...edgekey.net → ...akamaiedge.net`
  - `2 CNAME restarts → 23.53.210.103`
  - `11 hops total · exact match with dig`
- **Card 2 — `Missing Glue (AR=0)`** *(Crimson, pill: `mit.edu`)*:
  - `.edu returns Akamai NS with AR = 0`
  - `2 recursive lookups: usw2 & asia1`
  - `→ 184.84.55.146 (9 hops, 5 TCP)`
- **Card 3 — `Timeout & TC=1 TCP`** *(Blue, pill: `hust / github`)*:
  - `a.root timed out (3.0s) → b.root`
  - `TC=1 on Root/TLD → TCP :53 retry`
  - `hust (521B TCP), google (824B TCP)`
- **Card 4 — `Authoritative NXDOMAIN`** *(Green, pill: `nonexistent-123`)*:
  - `l.gtld timed out → j.gtld (.com)`
  - `AA = 1, RCODE = 3, NS = 1 SOA`
  - `Stops in 3 hops (exact match vs dig)`

---

## Slide 6 — `5. Verification: Wireshark & System dig`

**Layout:** Clean **5-column native table** on top (6 data rows synced verbatim to [comparison.md](../results/comparison.md)), followed by two side-by-side summary cards (Gold Wireshark card left, Green takeaways card right).

```text
+--------------------------------------------------+
| 5. Verification: Wireshark & System dig          |
|--------------------------------------------------|
| [ Domain | RCODE | Resolver IPv4 | Hops | Status]|
|   ... 5 required rows + 1 bonus row (mit.edu)    |
|                                                  |
| +----------------------+ +---------------------+ |
| | Wireshark Baseline   | | Key Takeaways       | |
| | trace_hust.pcapng    | | 6/6 RCODEs match    | |
| | Frame 70: .59.134    | | CDN & cache notes   | |
| +----------------------+ +---------------------+ |
+--------------------------------------------------+
```

**On-Slide Table:**

| Domain                   | RCODE    | Resolver IPv4       | Hops | Status     |
| :----------------------- | :------- | :------------------ | :--: | :--------: |
| hust.edu.vn              | NOERROR  | 202.191.59.134      |  4   | EXACT      |
| google.com               | NOERROR  | 74.125.200.102 (+5) |  3   | DIFF (CDN) |
| www.microsoft.com        | NOERROR  | 23.53.210.103       |  11  | EXACT      |
| github.com               | NOERROR  | 20.6.7.17           |  4   | DIFF (CDN) |
| nonexistent-test-123.com | NXDOMAIN | —                   |  3   | EXACT (NX) |
| mit.edu (bonus glueless) | NOERROR  | 184.84.55.146       |  9   | DIFF (CDN) |

**Bottom 2 Cards:**
- **Left Card — Gold (`Wireshark: trace_hust.pcapng, 73 pkts`):**
  `f.root (3 ms) → b.dns-servers.vn (BADCOOKIE ≠ TC=1) → Frame 70: 202.191.59.134`
- **Right Card — Green (`Key Takeaways`):**
  `6/6 RCODEs match dig (0 mismatches) · CDN IPs rotate by geo-IP · dig uses cache (~50 ms); ours runs cold`

---

## Slide 7 — `6. Code Map & Live Demo`

**Layout:** Split screen — left ~30–35% solid crimson branding panel (`HUST` or `DNS` + thin gold divider), right side contains **3 stacked module cards**, a **dark terminal command block**, and an **offline HTML explainer pill**.

```text
+---------------+----------------------------------+
|               | 6. Code Map & Live Demo          |
|               | -------------------------------- |
|               | [| src/dns_packet.py           ] |
|     HUST      | [| src/resolver.py             ] |
|   (Crimson)   | [| src/compare_dig.py          ] |
|               |                                  |
|               | Quick Live Demo Commands         |
|               | [ $ python src/... (dark box)  ] |
|               | ( Visual Map: docs/index.html  ) |
+---------------+----------------------------------+
```

**On-Slide Content:**
- **3 Module Cards:**
  - `src/dns_packet.py` *(Crimson bar)* — `RFC 1035 packet craft · 0xC0 parser · offline tests`
  - `src/resolver.py` *(Gold bar)* — `Iterative loop · CNAME · missing glue · TCP fallback`
  - `src/compare_dig.py` *(Blue bar)* — `Automated verification vs dig + trace logs`
- **Dark Terminal Block (`#1E293B`, `Consolas`):**
  ```bash
  $ python src/dns_packet.py --step1 hust.edu.vn
  $ python src/resolver.py hust.edu.vn
  $ python src/resolver.py www.microsoft.com
  $ python src/resolver.py mit.edu
  $ python src/compare_dig.py
  ```
- **Bottom Gold Pill:** `Visual Animation Map: docs/index.html (works offline)`

---

## Slide 8 — `THANK YOU !`

**Layout:** Matching split crimson branding panel on the left; clean white right panel with centered bold `THANK YOU !`, gold divider, Q&A line, repo URL, and future work pill.

```text
+---------------+----------------------------------+
|               |                                  |
|     HUST      |           THANK YOU !            |
|   (Crimson)   |       Questions & Live Demo      |
|               |  github.com/Hinlcuwte/DNS-...    |
|               |                                  |
|               | ( Future: TTL · EDNS0 · DNSSEC ) |
+---------------+----------------------------------+
```

**On-Slide Content:**
- **Title:** `THANK YOU !` *(Crimson, large bold)*
- **Subtitle:** `Questions & Live Demo`
- **Repo URL (`Consolas`):** `github.com/Hinlcuwte/DNS-resolver-without-DNS-func`
- **Bottom Gold Pill:** `Future Work:  TTL Cache  ·  EDNS0  ·  DNSSEC`
