# Live Class Demo Guide — Iterative DNS Resolver

Step-by-step playbook for demonstrating the **Iterative DNS Resolver** live in class (~3–4 minutes). Every command below is verified against `src/dns_packet.py`, `src/resolver.py`, and `src/compare_dig.py`.

## Quick Demo Summary

| Step | Action / Command                             | What It Proves                                  | Time  |
| :--: | :------------------------------------------- | :---------------------------------------------- | :---: |
|  1   | Open [index.html](index.html) (`hust.edu.vn`)| Visual Root → TLD → Auth flow for the class     | ~30s  |
|  2   | Show top imports of `dns_packet` & `resolver`| Strictly 5 stdlib modules, zero DNS libraries   | ~15s  |
|  3   | `python src/dns_packet.py --step1` & Step 2  | Raw `RD=0` wire bytes + `5/5` `0xC0` tests      | ~35s  |
|  4   | `python src/resolver.py <domain>` (4 cases)  | Cold trace, `CNAME`, missing glue, `NXDOMAIN`   | ~75s  |
|  5   | `results/comparison.md` / `trace_hust.pcapng`| 6/6 RCODEs match `dig` + Wireshark Frame 70     | ~40s  |

---

## Pre-Demo Setup (2 Minutes Before Class)

Prepare **3 clean windows** so switching takes 1 second:

1. **PowerPoint**: Open [Iterative_DNS_Resolver_Presentation.pptx](Iterative_DNS_Resolver_Presentation.pptx) (8 slides: Start + 6 Content + Goodbye).
2. **Browser**: Open [index.html](index.html) offline (`file://`), zoomed comfortably to `100%–110%`.
3. **Terminal**: Open PowerShell / terminal at the project root (`d:\dns-resolver-midterm`), bump font size to **16–18 pt** so the back row can read it, and run `clear` before starting.
4. **Quick network check**: Run `python src/dns_packet.py --step1 hust.edu.vn` once before presenting to confirm classroom Wi-Fi allows outbound UDP port `53`. If it times out, jump straight to **Plan B (Offline Fallback)** below.

*(Tip: Keep [comparison.md](../results/comparison.md) and [hust.edu.vn.txt](../results/traces/hust.edu.vn.txt) open in editor tabs as instant backup.)*

---

## Step 1 — Visual Animation Warm-Up (~30s)

1. Switch to your browser showing [index.html](index.html).
2. Select the **`hust.edu.vn`** scenario and click **Play**.
3. Optionally point briefly to the **hex packet builder** or **`0xC0` pointer stepper** if the class looks curious.

> **What to say:** *"Before running raw code, here's the big picture: our packet leaves the client with `RD=0`, visits Root for a `.vn` referral, visits `.vn` for HUST's nameserver, and finally gets the IP from HUST."*

---

## Step 2 — Prove the Strict Constraints (~15s)

Show the top 15 lines of [dns_packet.py](../src/dns_packet.py#L1-L10) and [resolver.py](../src/resolver.py#L1-L12) (in your editor or terminal):

```powershell
Get-Content src/dns_packet.py -TotalCount 10
Get-Content src/resolver.py -TotalCount 12
```

- Point out: **only** `random`, `socket`, `struct`, `sys`, and `time`.
- Emphasize: zero `dnspython`, zero `socket.getaddrinfo()`.

> **What to say:** *"To prove we followed the rules, both resolver modules import only five Python standard library modules—no DNS libraries and no `getaddrinfo()` anywhere."*

---

## Step 3 — Packet Crafting & `0xC0` Parser (~35s)

### 3A. Step 1 — Raw `RD=0` UDP query to Root
```bash
python src/dns_packet.py --step1 hust.edu.vn
```
Point to:
- `Request packet (29 bytes)` — raw RFC 1035 hex sent to `198.41.0.4:53` with `RD=0`.
- `ID=0x.... (match=True)` — random transaction ID matched in the reply header.
- `QD=1, AN=0, NS=..., AR=...` — Root does **not** return an answer; it returns referrals.

> **What to say:** *"Here's our hand-packed 29-byte query going straight to `a.root-servers.net` with `RD=0`. The reply header matches our transaction ID, and `AN=0` because Root only gives us a referral."*

### 3B. Step 2 — Offline `0xC0` compression tests + live parse
```bash
python src/dns_packet.py hust.edu.vn
```
Point to:
- `[Step 2] Compression pointer & cycle-protection unit tests: ALL PASSED (5/5)`
  *(Covers `www.example.com` pointer jump, self-loop, 2-node cycle, `max_jumps=20`, and out-of-bounds pointer.)*
- Parsed `QUESTION`, `AUTHORITY`, and `ADDITIONAL` sections from `198.41.0.4`.

> **What to say:** *"Before parsing live bytes, all five offline tests pass—including self-loops and deep pointer chains—then it parses Root's live response into readable sections."*

---

## Step 4 — Live Iterative Resolution Showcase (~75s)

Run these **4 short commands** in order. Each takes ~1–9 seconds depending on network latency and prints hop-by-hop logs.

### 4A. Baseline domain (`hust.edu.vn`)
```bash
python src/resolver.py hust.edu.vn
```
- **Look for:** `198.41.0.4` → `.vn` referral → `hust.edu.vn` NS → **`202.191.59.134`**.

> **What to say:** *"Starting cold from `198.41.0.4`, you can watch it hop from Root to `.vn` to HUST's authoritative server and return `202.191.59.134`."*

### 4B. `CNAME` chain (`www.microsoft.com`)
```bash
python src/resolver.py www.microsoft.com
```
- **Look for:** `[CNAME]` → `[RESTART]` from Root through `edgekey.net` and `akamaiedge.net` → **`23.53.210.103`** (`11` hops in our saved run).

> **What to say:** *"Microsoft returns two Akamai `CNAME` aliases instead of an IP. Every time it sees a `CNAME`, our resolver guards against loops and restarts cleanly from Root."*

### 4C. Missing glue (`AR=0`) + `TC=1` TCP fallback (`mit.edu`)
```bash
python src/resolver.py mit.edu
```
- **Look for:** `[NO-GLUE]` (recursive NS hostname lookups), TCP port `53` fallback lines (`TC=1`), and final IPv4 answer (`184.84.55.146` in our saved run; CDN IP may vary live).

> **What to say:** *"`mit.edu` is the hardest case: the `.edu` servers omit IPv4 glue, so our resolver calls itself recursively to look up the nameserver's IP first—and seamlessly switches to TCP port 53 whenever UDP replies are truncated."*

### 4D. Non-existent domain (`NXDOMAIN`)
```bash
python src/resolver.py nonexistent-test-123.com
```
- **Look for:** `RCODE: NXDOMAIN (3)` with `AA=1` required before accepting.

> **What to say:** *"And for a fake domain, it waits for an authoritative `AA=1` `NXDOMAIN` reply instead of guessing."*

### 4E. Optional bonus (if the teacher asks)
```bash
python src/resolver.py google.com MX
```
*(Also supports `A`, `AAAA`, `TXT`, `NS`, `CNAME`, `SOA`.)*

---

## Step 5 — Verification vs. `dig` & Wireshark (~40s)

- **Fast option (recommended during class)**: Open [comparison.md](../results/comparison.md) to show the pre-run table (`6/6` RCODEs match, `0` mismatches) and explain why `dig` (~50 ms) is faster (local cache vs. cold start from `198.41.0.4`) and why `google.com` / `github.com` / `mit.edu` rotate CDN IPs.
- **Live option (if you have 25–30 seconds)**:
  ```bash
  python src/compare_dig.py
  ```
  *(Re-runs all 5 required domains + `mit.edu` against `dig`, rewriting `results/comparison.md` and `results/traces/*.txt`.)*
- **Optional Wireshark check**: Open [trace_hust.pcapng](../captures/trace_hust.pcapng) (`73` packets, port `53` only) and point to:
  - **Frames 29–30**: `f.root` (`192.5.5.241`) `.vn` referral (`3 ms`)
  - **Frames 47–50**: `b.dns-servers.vn` `BADCOOKIE` (`RCODE 23`) — EDNS0 cookie challenge, **not** `TC=1`
  - **Frame 70**: `dns.hust.edu.vn` → `A 202.191.59.134`

> **What to say:** *"To verify correctness, `compare_dig.py` checks our output against `dig` on all five required domains plus `mit.edu`—6 out of 6 RCODEs match with zero mismatches. And our 73-packet Wireshark capture confirms the exact same final IP in Frame 70."*

---

## Plan B — Offline Fallback (If Classroom Wi-Fi Blocks Port 53)

If outbound UDP/TCP port `53` is blocked in the lecture hall, skip live queries and run this 100% offline flow:

1. **Visual walkthrough**: Play `hust.edu.vn`, `www.microsoft.com`, and `mit.edu` in [index.html](index.html).
2. **Offline parser unit tests** (verified zero network access):
   ```bash
   python -c "import sys; sys.path.insert(0,'src'); import dns_packet; dns_packet._run_compression_tests()"
   ```
   Expected output: `[Step 2] Compression pointer & cycle-protection unit tests: ALL PASSED (5/5)`
3. **Saved traces & comparison table**: Open [comparison.md](../results/comparison.md), [hust.edu.vn.txt](../results/traces/hust.edu.vn.txt), and [bonus_glueless_mit.edu.txt](../results/traces/bonus_glueless_mit.edu.txt).
4. **Wireshark capture**: Show Frames `29–30`, `47–50`, and `70` in [trace_hust.pcapng](../captures/trace_hust.pcapng).

> **Note:** Don't apologize for campus firewalls—simply state *"Port 53 outbound is restricted on this Wi-Fi, so I'll show the offline unit tests, saved live traces, and our Wireshark capture."*
