# Speaking Script — Iterative DNS Resolver (6 Content Slides + Start & Goodbye)

Companion presenter script for [SLIDES_CONTENT.md](SLIDES_CONTENT.md) and [Iterative_DNS_Resolver_Presentation.pptx](Iterative_DNS_Resolver_Presentation.pptx).
**Target length:** ~5 to 5.5 minutes (plus Q&A / live demo). Speak naturally — walk through the diagrams rather than reading bullets verbatim.

## Pacing Overview

| Slide | Role      | Title                                | Target | Key Focus                                 |
| :---: | :-------: | :----------------------------------- | :----: | :---------------------------------------- |
|   1   | Start     | Cover                                |  ~20s  | Topic, core constraint, hook              |
|   2   | Content 1 | Goal, Constraints & Iterative (RD=0) |  ~50s  | 5 stdlib rules + `RD=1` vs. `RD=0`        |
|   3   | Content 2 | RFC 1035 Packet & `0xC0` Compression |  ~50s  | 29-byte query & loop-safe pointer jumping |
|   4   | Content 3 | Iterative Resolution Loop            |  ~50s  | Spine flow & 4 decision branches          |
|   5   | Content 4 | Edge Cases from Our Traces           |  ~45s  | CNAME, glue, timeout/TCP, NXDOMAIN        |
|   6   | Content 5 | Verification: Wireshark & `dig`      |  ~50s  | 6/6 RCODEs match, `BADCOOKIE`, CDN/cache  |
|   7   | Content 6 | Code Map & Live Demo                 |  ~50s  | 3 modules + live CLI run / `index.html`   |
|   8   | Goodbye   | Thank You                            |  ~15s  | Wrap-up & invite questions                |

---

## Slide 1 — Cover (`~20s`)

> "Good morning/afternoon everyone, and thank you Professor. Today I'm presenting my Computer Networks midterm project: an **Iterative DNS Resolver built completely from scratch in pure Python** following RFC 1035.
>
> Instead of letting the OS handle DNS behind the scenes, my resolver sends raw non-recursive `RD=0` packets over UDP and TCP sockets and walks the entire hierarchy itself."

*Transition:* "Let's start with the project rules and what `RD=0` actually means."

---

## Slide 2 — Goal, Constraints & Iterative (`RD=0`) (`~50s`)

> `[Gesture across the top 4 KPI cards]`
>
> "Four strict constraints shaped the entire build: only five Python standard library modules (`socket`, `struct`, `sys`, `random`, `time`), zero DNS libraries like `dnspython` or `socket.getaddrinfo()`, a `4096`-byte UDP buffer with a `3`-second timeout plus TCP fallback, and every query starts cold from the 13 root hints—starting at `198.41.0.4`."
>
> `[Point left card, then right card]`
>
> "Normally, a device sends **`RD=1`** to `8.8.8.8` or an ISP, which does all the hopping and hands back the final IP—fast, but a black box. My resolver sends **`RD=0`** on every hop. Asking `198.41.0.4` for `hust.edu.vn` only gets a `.vn` referral; asking `.vn` gets HUST's nameserver; and asking HUST finally returns `202.191.59.134`."

*Transition:* "To talk directly to those servers over raw UDP, we have to pack and unpack bytes per RFC 1035."

---

## Slide 3 — RFC 1035 Packet & `0xC0` Compression (`~50s`)

> `[Point to the 3-part wire bar]`
>
> "A query for `hust.edu.vn` is just **29 bytes** packed with `struct`: a 12-byte header with a random transaction ID and flags `0x0000` (`RD=0`), a 13-byte `QNAME` using length-prefixed labels (`04 hust 03 edu 02 vn 00`), and 4 bytes for `QTYPE=1` (`A`) and `QCLASS=1` (`IN`)."
>
> `[Point to C0 0C and the gold up arrow]`
>
> "Responses compress repeated names using **pointers**. When the top two bits of a length byte are set—`0xC0`—the rest points to an earlier byte offset. So at offset 42, `03 www C0 0C` reads `www`, jumps back to byte 12, and finishes with `example.com`."
>
> `[Point to the right card]`
>
> "To keep malformed packets from crashing or looping the parser, I use a `visited` offset set, cap jumps at 20, and enforce strict `RDATA` lengths—4 bytes for `A`, 16 for `AAAA`."

*Transition:* "Now that packets are crafted and safely parsed, here is how the iterative loop drives every real-world case."

---

## Slide 4 — Iterative Resolution Loop (`~50s`)

> `[Trace the top 5 boxes left to right]`
>
> "The loop starts by validating the domain name—rejecting empty labels or double dots—then seeds the server list with the root server at `198.41.0.4`. On each hop it sends a `RD=0` query with a `4096`-byte buffer and inspects the reply."
>
> `[Point to the 2×2 branch cards]`
>
> "Four branches handle every possible server response:
> - **Blue (`TC=1` Truncated Reply):** Retry the exact same server over **TCP port 53** with a 2-byte length prefix.
> - **Gold (`CNAME` Alias):** Save the alias target, guard against loops, and restart resolution from Root.
> - **Green (`NS + Glue`, `AR>0`):** Filter out-of-zone NS referrals, pick a glue IPv4, and hop deeper.
> - **Crimson (`NS, No Glue`, `AR=0`):** Recursively resolve the nameserver's own hostname first, capped at depth 4."
>
> `[Point to the dark bottom bar]`
>
> "It stops cleanly when an authoritative server (`AA=1`) returns `NXDOMAIN` or `NODATA`. Timeouts fall back to the next NS after 3 seconds, up to a strict limit of 20 hops."

*Transition:* "Those branches aren't just theoretical—every single one got tested against real domains."

---

## Slide 5 — Edge Cases from Our Traces (`~45s`)

> `[Gesture across each of the 4 cards]`
>
> "Every edge case on this slide comes straight from our saved trace files in `results/traces/`.
>
> First, **`CNAME` chains**: `www.microsoft.com` bounces through two Akamai aliases—`edgekey.net` and `akamaiedge.net`—with 2 restarts from Root across 11 hops to match `dig` at `23.53.210.103`.
>
> Second, **missing glue**: `mit.edu`'s `.edu` servers return Akamai nameservers with `AR=0`, forcing 2 recursive lookups (`usw2` and `asia1.akam.net`) before landing on `184.84.55.146` in 9 hops and 5 TCP fallbacks.
>
> Third, **timeouts and `TC=1` TCP fallback**: `a.root` timed out after 3 seconds on `hust.edu.vn` and `github.com`, failing over cleanly to `b.root`; oversized replies on `hust.edu.vn` (`521B`) and `google.com` (`824B`) retried automatically over TCP port 53.
>
> Fourth, **authoritative `NXDOMAIN`**: for `nonexistent-test-123.com`, `l.gtld` timed out so we failed over to `j.gtld`, which returned `AA=1`, `RCODE=3`, and a `.com` SOA—stopping cleanly in 3 hops."

*Transition:* "Let's check the actual verification results against both Wireshark and `dig`."

---

## Slide 6 — Verification: Wireshark & System `dig` (`~50s`)

> `[Scan down the table]`
>
> "Across all 5 required domains plus our `mit.edu` glueless bonus test, **6 out of 6 RCODEs match `dig` with zero mismatches**. `hust.edu.vn` matches `202.191.59.134`, `www.microsoft.com` matches `23.53.210.103` after 11 hops, and `nonexistent-test-123.com` matches `NXDOMAIN`."
>
> `[Point to the gold Wireshark card]`
>
> "I also verified against a port-53-filtered Wireshark capture of `dig +trace hust.edu.vn`—just 73 packets. `f.root` replied in 3 milliseconds, `b.dns-servers.vn` returned `BADCOOKIE` (`RCODE 23`) twice—which is an EDNS0 cookie challenge, *not* `TC=1` truncation—and Frame 70 delivered `202.191.59.134`."
>
> `[Point to the green takeaways card]`
>
> "Finally, `google.com`, `github.com`, and `mit.edu` return `DIFF (CDN)` because anycast/CDN DNS rotates valid edge IPs by geo-IP. And `dig` is faster (~50 ms) because it hits local cache, while my resolver always runs cold from `198.41.0.4`."

*Transition:* "Here are the three modules behind this, and I can run a quick live demo."

---

## Slide 7 — Code Map & Live Demo (`~50s`)

> `[Point to the 3 module cards]`
>
> "The entire resolver lives in just three files inside `src/`:
> - `dns_packet.py` handles RFC 1035 crafting, `0xC0` decompression, and offline unit tests.
> - `resolver.py` implements the iterative loop, CNAME chains, missing glue, and TCP fallback.
> - `compare_dig.py` benchmarks our output against `dig` and saves full traces under `results/`."
>
> `[Switch to terminal if doing live demo]`
>
> "I can run `--step1 hust.edu.vn` to show the raw packet, or run `hust.edu.vn`, `www.microsoft.com`, and `mit.edu` live. I also built an offline visual animation map in `docs/index.html`."

*Transition:* "That wraps up the walkthrough."

---

## Slide 8 — Thank You (`~15s`)

> "Thank you for listening! Everything is on GitHub at the link shown here. Adding a TTL cache, EDNS0, and DNSSEC validation would be the natural next steps. I'm happy to take any questions or resolve any domain you'd like to test!"

---

## Quick Answers for Likely Teacher Questions

| Likely Question                          | Short, Crisp Answer                                                                                     |
| :--------------------------------------- | :------------------------------------------------------------------------------------------------------ |
| Why set `RD=0` instead of `RD=1`?        | `RD=1` asks the server to resolve for us; `RD=0` forces iterative referrals so our code does hops.      |
| Why do `google.com`/`github.com` differ? | Both use CDN/anycast DNS that rotates valid edge IPs per query and resolver location.                   |
| Why is `dig` (~50 ms) so much faster?    | `dig` uses a cached recursive resolver; ours resolves cold from `198.41.0.4` (plus any 3s timeout).     |
| What is `BADCOOKIE` vs. `TC=1`?          | `BADCOOKIE` (`RCODE 23`) is an EDNS0 cookie challenge; `TC=1` means the UDP answer was truncated.       |
| How does missing glue (`mit.edu`) work?  | When `AR=0`, `resolve()` calls itself recursively to get the NS hostname's IP (`max_glue_depth=4`).     |
| What stops malicious `0xC0` loops?       | A `visited` byte-offset set catches cycles immediately, plus a hard cap of `max_jumps = 20`.            |
| Did you use any DNS library?             | No — `src/dns_packet.py` and `src/resolver.py` use only `socket`, `struct`, `sys`, `random`, `time`.    |
