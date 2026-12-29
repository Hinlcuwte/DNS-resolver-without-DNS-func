# Speaking Script — Theoretical Background (Iterative DNS Resolver)

Goes **after the Cover and before "Goal, Constraints"** in `SPEAKING_SCRIPT.md`.
**Target length:** about 4 minutes (5 slides).

| Slide | Title | Target |
| :---: | :--- | :---: |
| T1 | DNS Hierarchy & Query Types | ~55s |
| T2 | DNS Message Format | ~45s |
| T3 | Resource Records, TTL & Caching | ~50s |
| T4 | Transport: UDP and TCP | ~40s |
| T5 | `dig +trace` in Wireshark | ~60s |

**Transition from the Cover:** "Before the code, let's go through how DNS works."

---

## Slide T1 — DNS Hierarchy & Query Types (`~55s`)

**On slide**
- Tree: `Root (.)` → `TLD (.vn)` → `Authoritative (hust.edu.vn)`
- Root: 13 named servers (a–m), many anycast copies
- **Recursive:** "give me the final answer"
- **Iterative:** "give me your best answer or the next server"

> "DNS translates names like `hust.edu.vn` into IP addresses. No single server holds every name, so the database is distributed as a hierarchy.
>
> At the top are the **root** servers: 13 named servers, each copied to many locations using anycast. They don't know HUST's address, but they know who manages `.vn`. Below them are the **TLD** servers, which know which nameservers are responsible for domains under `.vn`. At the bottom is the **authoritative** server, which holds the actual records.
>
> There are two ways to query. In a **recursive** query, the server takes on the whole job and returns the final answer or an error. In an **iterative** query, the server returns what it knows, often a referral to the next server, and the asker continues. Typically your device asks a local resolver recursively, and that resolver asks the hierarchy iteratively. Our program plays the role of that resolver."

*Transition:* "All of these queries and replies share one message format."

---

## Slide T2 — DNS Message Format (`~45s`)

**On slide**

| Section | Content |
| :--- | :--- |
| Header (12 bytes) | ID, flags, 4 section counts |
| Question | QNAME, QTYPE, QCLASS |
| Answer | Records that answer the question |
| Authority | Nameservers responsible (referral) or SOA |
| Additional | Extra helpful records, e.g. glue IPs |

Flags: `QR · Opcode · AA · TC · RD · RA · Z · RCODE`

> "A DNS query and a DNS response use the same structure with five parts.
>
> The **header** is 12 bytes: a transaction ID to match a reply to its query, the flags, and a count for each section. Four flags matter most for us: `QR` says query or response, `RD` asks for recursion, `AA` means the answer is authoritative, and `TC` means it was truncated. `RCODE` reports the result, for example `NOERROR` or `NXDOMAIN`.
>
> Then come the **question**, the **answer**, the **authority** section, which carries referrals, and the **additional** section, which often carries the IP addresses of those nameservers, called **glue records**."

*Transition:* "The last three sections are all made of resource records."

---

## Slide T3 — Resource Records, TTL & Caching (`~50s`)

**On slide**

Record fields: `NAME · TYPE · CLASS · TTL · RDLENGTH · RDATA`

| Type | Code | Meaning |
| :--- | :---: | :--- |
| A | 1 | IPv4 address |
| NS | 2 | Nameserver of a zone |
| CNAME | 5 | Alias to a canonical name |
| MX | 15 | Mail server, lower preference first |
| AAAA | 28 | IPv6 address |

TTL seen for HUST: `.vn NS` 172800s · `hust.edu.vn NS` 43200s · `A` 3600s

> "Every resource record has a name, type, class, TTL, data length and data. The type tells us how to read the data. **A** is an IPv4 address and **AAAA** an IPv6 address. **NS** names the nameserver for a zone. **CNAME** says this name is an alias, so look up another name. **MX** gives the mail server, and the lowest preference value is tried first.
>
> **TTL** is how many seconds a record may be cached. In our trace, the `.vn` delegation lasts two days, HUST's delegation 12 hours, and HUST's address one hour. Caching cuts delay and load on the root and TLD servers. The trade-off is that a changed record can stay stale until its TTL expires. Our resolver does not cache yet, so every lookup starts at the root."

*Transition:* "Next, how these messages travel."

---

## Slide T4 — Transport: UDP and TCP (`~40s`)

**On slide**
- **UDP :53** by default: no handshake, one query and one reply, no connection state
- Classic limit: **512 bytes** (EDNS0 allows more)
- **TCP :53** when `TC=1`, and for zone transfers
- Over TCP, each message has a **2-byte length prefix**

> "DNS mainly uses **UDP** on port 53 because it is light. There is no handshake, a lookup is usually one packet each way, and servers keep no connection state, which matters when they handle huge numbers of queries. If a packet is lost, the client simply retries.
>
> The limit is size. Classic DNS over UDP allows 512 bytes, and the EDNS0 extension lets a client advertise a larger buffer. When a reply doesn't fit, the server sets `TC=1`, and the client repeats the query over **TCP**, which adds a 2-byte length before each message. TCP is also used for zone transfers between servers."

*Transition:* "Now let's see all of this in a real capture."

---

## Slide T5 — `dig +trace hust.edu.vn` in Wireshark (`~60s`)

**On slide**

| Frames | Step | Result |
| :---: | :--- | :--- |
| 1–2 | `8.8.8.8`: who are the root servers? | 13 NS names |
| 29–30 | `f.root` (`RD=0`) | Referral to `.vn` + glue, 959 B |
| 47–50 | `b.dns-servers.vn`, UDP | `BADCOOKIE` twice |
| 51–56 | Same server, TCP | Referral to HUST NS + glue, 662 B |
| 68–70 | `dns.hust.edu.vn`, TCP | `AA=1`, `A 202.191.59.134` |

> "We captured `dig +trace` for `hust.edu.vn`, filtered to port 53.
>
> First, `dig` asks `8.8.8.8` for the list of root servers. In **frames 29 and 30** it queries `f.root` with `RD=0`. There is no answer section, only a referral to the `.vn` servers in the authority section, with their addresses in the additional section.
>
> In **frames 47 to 50**, the `.vn` server replies `BADCOOKIE` twice. This is a DNS cookie check, not truncation. `dig` then switches to TCP, and in **frames 51 to 56** receives the referral to HUST's nameservers.
>
> Finally, in **frames 68 to 70**, `dns.hust.edu.vn` answers with `AA=1`: the address is `202.191.59.134`. So the path is root, then TLD, then authoritative."

*Transition:* "That is the theory. Next, how we built a resolver that does this walk itself."

---

## Appendix — Full Annotation of the Capture (73 packets)

| Frames | What happens |
| :---: | :--- |
| 1–2 | `dig` asks `8.8.8.8` (`RD=1`) for the root NS records |
| 3–28 | `dig` asks `8.8.8.8` for the IPv4 address of each root server |
| 29–30 | Query to `f.root` 192.5.5.241 (`RD=0`); referral to `.vn` in about 3 ms |
| 31–46 | `dig` asks `8.8.8.8` for the addresses of the `.vn` servers |
| 47–50 | Two UDP queries to 203.119.73.105, both answered `BADCOOKIE` (RCODE 23) |
| 51–56 | TCP handshake, query, referral to `dns` and `dns1.hust.edu.vn` |
| 57–61 | `dig` asks `8.8.8.8` for the two HUST nameserver addresses |
| 62–67 | TCP handshake with 202.191.57.194, closing of the earlier connection |
| 68–70 | Query and authoritative answer: `A 202.191.59.134`, TTL 3600 |
| 71–73 | TCP connection closes |

The lookups sent to `8.8.8.8` are `dig` finding server addresses. They are not steps of the hierarchy walk.

---

## Quick Answers for Likely Questions

| Question | Answer |
| :--- | :--- |
| Why is there TCP if nothing was truncated? | The `.vn` server returned `BADCOOKIE` twice, so `dig` moved to TCP. |
| Why did `f.root` send 959 bytes over UDP? | `dig` uses EDNS0, which advertises a buffer larger than 512 bytes. |
| Does your 4096-byte buffer allow large replies? | No. Our queries carry no EDNS0, so servers still keep UDP replies within 512 bytes. |
| What is a glue record? | A nameserver's IP sent with the referral, so the resolver need not look it up first. |
| Do you validate DNSSEC? | No. The trace shows `DS` and `RRSIG` records, but we don't verify them. |
