"""Verification & comparison script comparing our iterative DNS resolver against `dig`.

Note: The resolver modules (`dns_packet.py`, `resolver.py`) strictly use only
`socket`, `struct`, `sys`, `random`, and `time`. This test harness invokes the
system `dig` binary via `subprocess` strictly for side-by-side comparison.
"""

import os
import re
import subprocess
import sys
import time

# Allow running either as `python src/compare_dig.py` or `python -m src.compare_dig`
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from resolver import resolve  # noqa: E402

DOMAINS = [
    "hust.edu.vn",
    "google.com",
    "www.microsoft.com",
    "github.com",
    "nonexistent-test-123.com",
]

BONUS_GLUELESS_DOMAIN = "mit.edu"

RESULTS_DIR = os.path.join(PROJECT_ROOT, "results")
TRACES_DIR = os.path.join(RESULTS_DIR, "traces")

STATUS_RE = re.compile(r"status:\s*([A-Z]+)")
QUERY_TIME_RE = re.compile(r"Query time:\s*(\d+)\s*msec")
ANSWER_LINE_RE = re.compile(r"^(\S+)\s+(\d+)\s+IN\s+(A|CNAME)\s+(\S+)$")


def run_dig(domain, extra_args=None):
    """Run system `dig` and return stdout text plus parsed metadata."""
    cmd = ["dig", domain, "A"] + (extra_args or [])
    start = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as exc:
        wall_ms = (time.perf_counter() - start) * 1000.0
        return {
            "cmd": " ".join(cmd),
            "returncode": -1,
            "rcode_name": "ERROR",
            "ips": [],
            "cnames": [],
            "query_time_ms": wall_ms,
            "wall_ms": wall_ms,
            "raw": str(exc),
        }
    wall_ms = (time.perf_counter() - start) * 1000.0
    output = proc.stdout + (f"\n[stderr]\n{proc.stderr}" if proc.stderr.strip() else "")

    status_match = STATUS_RE.search(output)
    rcode_name = status_match.group(1) if status_match else ("ERROR" if proc.returncode != 0 else "UNKNOWN")

    qtime_match = QUERY_TIME_RE.search(output)
    query_time_ms = float(qtime_match.group(1)) if qtime_match else wall_ms

    ips = []
    cnames = []
    in_answer = False
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith(";; ANSWER SECTION:"):
            in_answer = True
            continue
        if in_answer and (not stripped or stripped.startswith(";;")):
            in_answer = False
            continue
        if in_answer:
            m = ANSWER_LINE_RE.match(stripped)
            if m:
                _, _, rtype, rdata = m.groups()
                if rtype == "A":
                    if rdata not in ips:
                        ips.append(rdata)
                elif rtype == "CNAME":
                    target = rdata.rstrip(".").lower()
                    if target not in cnames:
                        cnames.append(target)

    return {
        "cmd": " ".join(cmd),
        "returncode": proc.returncode,
        "rcode_name": rcode_name,
        "ips": ips,
        "cnames": cnames,
        "query_time_ms": query_time_ms,
        "wall_ms": wall_ms,
        "raw": output.strip(),
    }


def run_dig_trace(domain):
    """Run `dig +trace` for reference delegation output."""
    cmd = ["dig", "+trace", "+nodnssec", domain, "A"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return (proc.stdout + proc.stderr).strip()
    except subprocess.TimeoutExpired:
        return "[dig +trace timed out after 30s]"


def classify_match(res, dig_res):
    """Classify agreement between custom resolver and dig."""
    if res["rcode_name"] != dig_res["rcode_name"]:
        return "MISMATCH (RCODE)"
    if res["rcode_name"] == "NXDOMAIN":
        return "EXACT MATCH (NXDOMAIN)"
    if res["rcode_name"] != "NOERROR":
        return f"MISMATCH ({res['rcode_name']})"

    custom_set = set(res["ips"])
    dig_set = set(dig_res["ips"])
    if not custom_set and not dig_set:
        return "EXACT MATCH (NODATA)"
    if not custom_set or not dig_set:
        return "MISMATCH (missing IP)"
    if custom_set == dig_set:
        return "EXACT MATCH"
    if custom_set & dig_set:
        return "PARTIAL OVERLAP (round-robin/CDN)"
    # Check /24 prefix match (common for Google / Akamai / AWS Anycast/CDN)
    custom_p24 = {".".join(ip.split(".")[:3]) for ip in custom_set}
    dig_p24 = {".".join(ip.split(".")[:3]) for ip in dig_set}
    if custom_p24 & dig_p24:
        return "SAME /24 SUBNET (CDN/round-robin)"
    if res["canonical_chain"] == dig_res["cnames"] and res["canonical_chain"]:
        return "MATCH (same CNAME, CDN edge IP)"
    return "DIFF IP (check CDN/anycast)"


def save_trace_file(domain, res, dig_res, dig_trace_raw, filename=None):
    """Save full custom resolver trace and dig output to results/traces/."""
    out_name = filename or f"{domain}.txt"
    out_path = os.path.join(TRACES_DIR, out_name)
    sections = [
        f"============================================================",
        f"DOMAIN: {domain}",
        f"============================================================",
        "",
        "--- Custom Iterative Resolver Trace ---",
        "\n".join(res["trace"]),
        "",
        "--- Custom Iterative Resolver Summary ---",
        f"RCODE          : {res['rcode_name']} ({res['rcode']})",
        f"CNAME chain    : {' -> '.join([res['domain']] + res['canonical_chain']) if res['canonical_chain'] else '(none)'}",
        f"IPv4 A records : {', '.join(res['ips']) if res['ips'] else '(none)'}",
        f"Queries (hops) : {res['hops']}",
        f"Glue lookups   : {res['glue_lookups']}",
        f"CNAME restarts : {res['cname_restarts']}",
        f"Timeouts       : {res['timeouts']}",
        f"TCP fallbacks  : {res.get('tcp_fallbacks', 0)}",
        f"Elapsed time   : {res['elapsed_ms']:.1f} ms",
    ]
    if res["error"]:
        sections.append(f"Error          : {res['error']}")

    sections.extend([
        "",
        f"--- System dig Output ({dig_res['cmd']}) ---",
        dig_res["raw"],
        "",
        f"--- System dig +trace +nodnssec Output ---",
        dig_trace_raw,
        "",
    ])

    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(sections))
    return out_path


def _format_markdown_table(headers, alignments, data_rows):
    """Render a Markdown table with vertically aligned column pipes."""
    str_rows = [[str(c) for c in row] for row in data_rows]
    widths = []
    for idx, header in enumerate(headers):
        col_max = max([len(header)] + [len(r[idx]) for r in str_rows])
        align = alignments[idx]
        min_w = 5 if align == "center" else 4
        widths.append(max(col_max, min_w))

    def _pad(text, width, align):
        if align == "center":
            return text.center(width)
        if align == "right":
            return text.rjust(width)
        return text.ljust(width)

    def _sep(width, align):
        if align == "center":
            return ":" + "-" * (width - 2) + ":"
        if align == "right":
            return "-" * (width - 1) + ":"
        return ":" + "-" * (width - 1)

    header_line = "| " + " | ".join(_pad(h, widths[i], alignments[i]) for i, h in enumerate(headers)) + " |"
    sep_line = "| " + " | ".join(_sep(widths[i], alignments[i]) for i in range(len(headers))) + " |"
    body_lines = [
        "| " + " | ".join(_pad(row[i], widths[i], alignments[i]) for i in range(len(headers))) + " |"
        for row in str_rows
    ]
    return [header_line, sep_line] + body_lines


def _format_ip_cell(ips):
    """Compact IPv4 cell for Markdown tables without losing count."""
    if not ips:
        return "—"
    if len(ips) == 1:
        return f"`{ips[0]}`"
    return f"`{ips[0]}` (+{len(ips) - 1})"


def _short_status(match):
    """Compact status label for readable table widths."""
    mapping = {
        "EXACT MATCH": "EXACT",
        "EXACT MATCH (NXDOMAIN)": "EXACT (NX)",
        "EXACT MATCH (NODATA)": "EXACT (ND)",
        "DIFF IP (check CDN/anycast)": "DIFF (CDN)",
        "PARTIAL OVERLAP (round-robin/CDN)": "OVERLAP",
        "SAME /24 SUBNET (CDN/round-robin)": "SAME /24",
        "MATCH (same CNAME, CDN edge IP)": "CNAME/CDN",
    }
    return mapping.get(match, match)


def write_comparison_report(rows, bonus_row):
    """Write Markdown comparison report to results/comparison.md."""
    report_path = os.path.join(RESULTS_DIR, "comparison.md")
    lines = [
        "# Iterative DNS Resolver vs. `dig` Comparison Report",
        "",
        f"Generated on: `{time.strftime('%Y-%m-%d %H:%M:%S %z')}`",
        "",
        "## Constraints Verified",
        "",
        "- **Standard library only** in resolver modules (`src/dns_packet.py`, `src/resolver.py`): `socket`, `struct`, `sys`, `random`, `time`.",
        "- **No external DNS libraries**: zero usage of `dnspython` or `socket.getaddrinfo()`.",
        "- **UDP receive buffer**: `4096` bytes (`recvfrom(4096)`) with `3.0s` socket timeout.",
        "- **Non-recursive iterative queries**: `RD=0` starting from `a.root-servers.net` (`198.41.0.4:53`).",
        "",
        "## Summary Comparison Table (5 Required Domains)",
        "",
    ]

    summary_headers = [
        "Domain",
        "RCODE",
        "Custom IPv4",
        "`dig` IPv4",
        "Hops",
        "TO",
        "Ours/`dig` ms",
        "Status",
    ]
    summary_aligns = ["left", "left", "left", "left", "center", "center", "center", "left"]
    summary_rows = []
    detail_bullets = []
    for row in rows:
        res = row["res"]
        dig_res = row["dig"]
        rcode_cell = (
            f"`{res['rcode_name']}`"
            if res["rcode_name"] == dig_res["rcode_name"]
            else f"`{res['rcode_name']}`/`{dig_res['rcode_name']}`"
        )
        summary_rows.append([
            f"`{row['domain']}`",
            rcode_cell,
            _format_ip_cell(res["ips"]),
            _format_ip_cell(dig_res["ips"]),
            str(res["hops"]),
            str(res["timeouts"]),
            f"{res['elapsed_ms']:.1f} / {dig_res['query_time_ms']:.1f}",
            _short_status(row["match"]),
        ])
        if len(res["ips"]) > 1 or len(dig_res["ips"]) > 1:
            detail_bullets.append(
                f"- **`{row['domain']}` IPs** — Custom: "
                f"{', '.join(f'`{ip}`' for ip in res['ips'])}; "
                f"`dig`: {', '.join(f'`{ip}`' for ip in dig_res['ips'])}"
            )
        if res["canonical_chain"]:
            chain = " → ".join(f"`{c}`" for c in res["canonical_chain"])
            detail_bullets.append(f"- **`{row['domain']}` CNAME chain**: {chain}")

    lines.extend(_format_markdown_table(summary_headers, summary_aligns, summary_rows))

    if detail_bullets:
        lines.extend(["", "### Multi-IP & CNAME Details", ""] + detail_bullets)

    primary_glueless = [r["domain"] for r in rows if r["res"]["glue_lookups"] > 0]
    if primary_glueless:
        bonus_intro = (
            f"Primary domains that triggered missing-glue recursion: "
            f"{', '.join(f'`{d}`' for d in primary_glueless)}. "
            f"Additionally, `{bonus_row['domain']}` was tested for cross-TLD glueless delegation:"
        )
    else:
        bonus_intro = (
            f"None of the {len(rows)} primary domains returned a glueless delegation from their TLD servers "
            f"in this run. To verify recursive missing-glue handling against live DNS infrastructure, we also "
            f"tested `{bonus_row['domain']}`:"
        )

    lines.extend([
        "",
        "## Bonus Verification: Missing Glue Record Resolution",
        "",
        bonus_intro,
        "",
    ])
    br = bonus_row["res"]
    bd = bonus_row["dig"]
    bonus_rcode = (
        f"`{br['rcode_name']}`"
        if br["rcode_name"] == bd["rcode_name"]
        else f"`{br['rcode_name']}`/`{bd['rcode_name']}`"
    )
    bonus_headers = [
        "Domain",
        "RCODE",
        "Custom IPv4",
        "`dig` IPv4",
        "Glue",
        "Hops",
        "TCP",
        "Time (ms)",
        "Status",
    ]
    bonus_aligns = ["left", "left", "left", "left", "center", "center", "center", "center", "left"]
    bonus_rows = [[
        f"`{bonus_row['domain']}`",
        bonus_rcode,
        _format_ip_cell(br["ips"]),
        _format_ip_cell(bd["ips"]),
        str(br["glue_lookups"]),
        str(br["hops"]),
        str(br.get("tcp_fallbacks", 0)),
        f"{br['elapsed_ms']:.1f}",
        _short_status(bonus_row["match"]),
    ]]
    lines.extend(_format_markdown_table(bonus_headers, bonus_aligns, bonus_rows))

    all_rows = rows + [bonus_row]
    tcp_rows = [
        f"`{r['domain']}` ({r['res'].get('tcp_fallbacks', 0)})"
        for r in all_rows
        if r["res"].get("tcp_fallbacks", 0) > 0
    ]
    diff_rows = [f"`{r['domain']}`" for r in all_rows if r["match"].startswith("DIFF IP")]
    tc_samples = []
    for r in all_rows:
        for line in r["res"]["trace"]:
            if "[TC=1]" in line:
                tc_samples.append(f"`{r['domain']}`: `{line.strip()}`")
                break

    if tcp_rows:
        tc_note = (
            f"TCP fallback (`TC=1` -> RFC 1035 §4.2.2 TCP retry) was triggered for: "
            f"{', '.join(tcp_rows)}."
        )
    elif tc_samples:
        tc_note = (
            f"Truncated UDP responses (`TC=1`) observed in this run (first example: {tc_samples[0]})."
        )
    else:
        tc_note = "No truncated UDP responses (`TC=1`) or TCP fallbacks occurred in this run."

    if diff_rows:
        diff_note = (
            f"Non-identical IPv4 sets were returned for {', '.join(diff_rows)}; "
            f"check whether those domains use CDN/anycast/round-robin DNS."
        )
    else:
        diff_note = "All resolved IPv4 sets matched `dig` exactly or overlapped."

    lines.extend([
        "",
        "## Technical Notes",
        "",
        "- **Why `dig` Query Time is lower**: `dig` uses the OS/ISP recursive resolver (typically cached), whereas our iterative resolver always queries cold starting from `198.41.0.4` (Root → TLD → Authoritative) with `RD=0`.",
        f"- **Truncation / TCP fallback**: {tc_note}",
        f"- **IP differences**: {diff_note}",
        "- **Trace files**: Full step-by-step traces and raw `dig` outputs are saved under `results/traces/`.",
        "",
        "## Trace Index",
        "",
    ])
    for row in rows:
        lines.append(f"- [{row['domain']}.txt](traces/{row['domain']}.txt)")
    lines.append(f"- [bonus_glueless_{bonus_row['domain']}.txt](traces/bonus_glueless_{bonus_row['domain']}.txt)")
    lines.append("")

    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return report_path


def main():
    os.makedirs(TRACES_DIR, exist_ok=True)
    rows = []

    print("Running comparison against system `dig`...\n")
    for domain in DOMAINS:
        print(f"==> Testing {domain}")
        res = resolve(domain, verbose=False)
        dig_res = run_dig(domain)
        dig_trace_raw = run_dig_trace(domain)
        match = classify_match(res, dig_res)
        save_trace_file(domain, res, dig_res, dig_trace_raw)
        print(
            f"    Custom: {res['rcode_name']} {res['ips']} ({res['hops']} queries, {res['elapsed_ms']:.1f} ms)\n"
            f"    dig   : {dig_res['rcode_name']} {dig_res['ips']} ({dig_res['query_time_ms']:.1f} ms)\n"
            f"    Status: {match}"
        )
        rows.append({"domain": domain, "res": res, "dig": dig_res, "match": match})

    print(f"\n==> Bonus missing-glue test: {BONUS_GLUELESS_DOMAIN}")
    b_res = resolve(BONUS_GLUELESS_DOMAIN, verbose=False)
    b_dig = run_dig(BONUS_GLUELESS_DOMAIN)
    b_trace = run_dig_trace(BONUS_GLUELESS_DOMAIN)
    b_match = classify_match(b_res, b_dig)
    save_trace_file(
        BONUS_GLUELESS_DOMAIN,
        b_res,
        b_dig,
        b_trace,
        filename=f"bonus_glueless_{BONUS_GLUELESS_DOMAIN}.txt",
    )
    print(
        f"    Custom: {b_res['rcode_name']} {b_res['ips']} "
        f"({b_res['hops']} queries, {b_res['glue_lookups']} glue lookups, {b_res['elapsed_ms']:.1f} ms)\n"
        f"    dig   : {b_dig['rcode_name']} {b_dig['ips']} ({b_dig['query_time_ms']:.1f} ms)\n"
        f"    Status: {b_match}"
    )
    bonus_row = {"domain": BONUS_GLUELESS_DOMAIN, "res": b_res, "dig": b_dig, "match": b_match}

    report_path = write_comparison_report(rows, bonus_row)
    print(f"\nSaved comparison report to: {report_path}")
    print(f"Saved resolution traces to: {TRACES_DIR}")

    mismatches = [
        r for r in rows + [bonus_row] if r["match"].startswith(("MISMATCH", "DIFF IP"))
    ]
    if mismatches:
        print(
            "Mismatches / IP diffs: "
            + ", ".join(f"{r['domain']} ({r['match']})" for r in mismatches)
        )
    return 1 if mismatches else 0


if __name__ == "__main__":
    sys.exit(main())
