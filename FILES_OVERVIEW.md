# Project Files Overview

A quick reference summarizing what every file in this repository does.

```text
dns-resolver-midterm/
├── src/
│   ├── dns_packet.py
│   ├── resolver.py
│   └── compare_dig.py
├── captures/
│   ├── dig_trace_hust.txt
│   ├── trace_hust.pcapng
│   └── trace_hust_port_53.pcapng
├── results/
│   ├── comparison.md
│   └── traces/
│       ├── hust.edu.vn.txt
│       ├── google.com.txt
│       ├── www.microsoft.com.txt
│       ├── github.com.txt
│       ├── nonexistent-test-123.com.txt
│       └── bonus_glueless_mit.edu.txt
├── docs/
│   └── index.html
├── README.md
├── PROJECT_EXPLANATION.md
├── PRESENTATION_GUIDE.md
├── FILES_OVERVIEW.md
└── .gitignore
```

---

## `src/` — Source Code

| File                                     | What it does                                               |
| :--------------------------------------- | :--------------------------------------------------------- |
| [src/dns_packet.py](src/dns_packet.py)   | **Steps 1–2:** Build/parse RFC 1035 packets, `0xC0` guard. |
| [src/resolver.py](src/resolver.py)       | **Step 3:** Iterative resolver, TCP fallback, CNAME, glue. |
| [src/compare_dig.py](src/compare_dig.py) | **Step 4:** Compares vs. `dig`; writes `results/` reports. |

---

## `captures/` — Reference Wireshark & `dig` Captures

| File                                                                     | What it does                                          |
| :----------------------------------------------------------------------- | :---------------------------------------------------- |
| [captures/dig_trace_hust.txt](captures/dig_trace_hust.txt)               | Baseline `dig +trace hust.edu.vn` (`202.191.59.134`). |
| [captures/trace_hust.pcapng](captures/trace_hust.pcapng)                 | Filtered 73-packet DNS/TCP-53 capture (10,840 B).     |
| [captures/trace_hust_port_53.pcapng](captures/trace_hust_port_53.pcapng) | Identical copy of filtered `trace_hust.pcapng`.       |

---

## `results/` — Verification Reports & Resolution Traces

| File                                                                        | What it does                                    |
| :-------------------------------------------------------------------------- | :---------------------------------------------- |
| [comparison.md](results/comparison.md)                                      | Generated resolver vs. `dig` comparison report. |
| [hust.edu.vn.txt](results/traces/hust.edu.vn.txt)                           | Trace & `dig` output for `.edu.vn` lookup.      |
| [google.com.txt](results/traces/google.com.txt)                             | Trace for 6 round-robin `A` records.            |
| [www.microsoft.com.txt](results/traces/www.microsoft.com.txt)               | Trace for 2-hop `CNAME` chain.                  |
| [github.com.txt](results/traces/github.com.txt)                             | Trace for anycast/GeoDNS IPv4 lookup.           |
| [nonexistent-test-123.com.txt](results/traces/nonexistent-test-123.com.txt) | Trace for `NXDOMAIN` (`AA=1`).                  |
| [bonus_glueless_mit.edu.txt](results/traces/bonus_glueless_mit.edu.txt)     | Trace for missing-glue recursion.               |

---

## `docs/` — Interactive Explainer Website

| File                               | What it does                                          |
| :--------------------------------- | :---------------------------------------------------- |
| [docs/index.html](docs/index.html) | Offline animated delivery map, hex builder & stepper. |

---

## Root Documentation & Config Files

| File                                             | What it does                                           |
| :----------------------------------------------- | :----------------------------------------------------- |
| [README.md](README.md)                           | Quick-start guide, constraints, commands, and results. |
| [PROJECT_EXPLANATION.md](PROJECT_EXPLANATION.md) | Deep-dive architecture, wire format, and walkthroughs. |
| [PRESENTATION_GUIDE.md](PRESENTATION_GUIDE.md)   | 10-slide blueprint, spoken script, demo, and Q&A bank. |
| [FILES_OVERVIEW.md](FILES_OVERVIEW.md)           | This file — concise index of every file in the repo.   |
| [.gitignore](.gitignore)                         | Ignores local `*.pdf` files and `__pycache__/` caches. |

---

## Local-Only Files (Not Tracked in Git)

| File / Pattern | What it is                                            |
| :------------- | :---------------------------------------------------- |
| `*.pdf`        | Local course checklist & plan PDFs (`.gitignore`).    |
| `fix.txt`      | Local review notes kept untracked (not pushed).       |
| `__pycache__/` | Auto-generated Python bytecode caches (`.gitignore`). |
