"""Iterative DNS resolver built strictly on Python standard library.

Allowed imports ONLY: socket, struct, sys, random, time (plus local dns_packet).
No dnspython, no socket.getaddrinfo(), no external DNS libraries.
"""

import socket
import struct  # kept for strict stdlib compliance / direct packet checks if needed
import sys
import time

try:
    from dns_packet import (
        CLASS_IN,
        DEFAULT_TIMEOUT,
        DNS_PORT,
        RCODE_FORMERR,
        RCODE_NOERROR,
        RCODE_NXDOMAIN,
        RCODE_REFUSED,
        RCODE_SERVFAIL,
        ROOT_SERVER_A,
        TYPE_A,
        TYPE_CNAME,
        TYPE_NAMES,
        TYPE_NS,
        TYPE_SOA,
        UDP_BUFFER_SIZE,
        build_query,
        encode_domain_name,
        parse_response,
    )
except ImportError:
    from src.dns_packet import (
        CLASS_IN,
        DEFAULT_TIMEOUT,
        DNS_PORT,
        RCODE_FORMERR,
        RCODE_NOERROR,
        RCODE_NXDOMAIN,
        RCODE_REFUSED,
        RCODE_SERVFAIL,
        ROOT_SERVER_A,
        TYPE_A,
        TYPE_CNAME,
        TYPE_NAMES,
        TYPE_NS,
        TYPE_SOA,
        UDP_BUFFER_SIZE,
        build_query,
        encode_domain_name,
        parse_response,
    )

# All 13 ICANN root nameservers (IPv4), starting with a.root-servers.net (198.41.0.4)
ROOT_SERVERS = [
    (ROOT_SERVER_A, "a.root-servers.net"),
    ("170.247.170.2", "b.root-servers.net"),
    ("192.33.4.12", "c.root-servers.net"),
    ("199.7.91.13", "d.root-servers.net"),
    ("192.203.230.10", "e.root-servers.net"),
    ("192.5.5.241", "f.root-servers.net"),
    ("192.112.36.4", "g.root-servers.net"),
    ("198.97.190.53", "h.root-servers.net"),
    ("192.36.148.17", "i.root-servers.net"),
    ("192.58.128.30", "j.root-servers.net"),
    ("193.0.14.129", "k.root-servers.net"),
    ("199.7.83.42", "l.root-servers.net"),
    ("202.12.27.33", "m.root-servers.net"),
]

RETRYABLE_RCODES = {RCODE_SERVFAIL, RCODE_REFUSED, RCODE_FORMERR}


def _normalize(domain):
    text = domain.strip().lower()
    if text.endswith("."):
        text = text[:-1]
    return text


def _recv_exact(sock, n):
    """Receive exactly n bytes from a TCP socket."""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("TCP connection closed early")
        buf += chunk
    return buf


def send_tcp_query(domain, server_ip, qtype=TYPE_A, timeout=DEFAULT_TIMEOUT, _start_time=None):
    """Send one non-recursive (RD=0) TCP DNS query (RFC 1035 §4.2.2) and parse it."""
    query_id, packet = build_query(domain, qtype=qtype, qclass=CLASS_IN, rd=0)
    start = time.perf_counter()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect((server_ip, DNS_PORT))
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        length = struct.unpack("!H", _recv_exact(sock, 2))[0]
        if length < 12:
            raise ValueError(f"TCP DNS response too short: {length} bytes")
        data = _recv_exact(sock, length)

    parsed = parse_response(data)
    if parsed["header"]["id"] != query_id:
        raise ValueError("TCP response ID mismatch")
    if parsed["header"]["qr"] != 1:
        raise ValueError("TCP DNS packet is not a response (QR=0)")
    parsed["_transport"] = "TCP"
    origin = _start_time if _start_time is not None else start
    return parsed, (time.perf_counter() - origin) * 1000.0, len(data)


def send_udp_query(domain, server_ip, qtype=TYPE_A, timeout=DEFAULT_TIMEOUT):
    """Send one non-recursive (RD=0) UDP DNS query and parse the response.

    Uses a 4096-byte receive buffer, enforces transaction ID matching within timeout,
    and falls back to TCP when the TC (truncated) flag is set.
    Returns (parsed_response, elapsed_ms, raw_length).
    """
    query_id, packet = build_query(domain, qtype=qtype, qclass=CLASS_IN, rd=0)
    start = time.perf_counter()
    deadline = start + timeout

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (server_ip, DNS_PORT))

        while True:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                raise socket.timeout("Timed out waiting for matching DNS response")
            sock.settimeout(remaining)
            response, addr = sock.recvfrom(UDP_BUFFER_SIZE)
            if len(response) < 12:
                continue
            resp_id = struct.unpack("!H", response[:2])[0]
            if resp_id != query_id:
                continue
            if addr[0] != server_ip:
                continue
            if not (response[2] & 0x80):  # Ignore query echoes (QR=0)
                continue
            if response[2] & 0x02:  # TC=1: fall back to TCP
                return send_tcp_query(domain, server_ip, qtype=qtype, timeout=timeout, _start_time=start)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            parsed = parse_response(response)
            return parsed, elapsed_ms, len(response)


def _extract_answer_chain(answers, target_domain, qtype=TYPE_A):
    """Walk target qtype and CNAME records in the ANSWER section from target_domain.

    Returns (matching_records, cname_hops, final_target, loop_target).
    """
    current = _normalize(target_domain)
    cname_map = {}
    records_by_name = {}

    for rr in answers:
        rr_name = _normalize(rr["name"])
        if rr["type"] == TYPE_CNAME:
            cname_map[rr_name] = _normalize(rr["data"])
        if rr["type"] == qtype:
            records_by_name.setdefault(rr_name, []).append(rr)

    cname_hops = []
    seen = {current}
    loop_target = None
    while current not in records_by_name and current in cname_map:
        nxt = cname_map[current]
        if nxt in seen:
            loop_target = nxt
            break
        seen.add(nxt)
        cname_hops.append((current, nxt))
        current = nxt

    return records_by_name.get(current, []), cname_hops, current, loop_target


def _extract_referral(authorities, additionals, target_domain=None):
    """Extract in-zone NS hostnames, glue-matched (ip, name) list, and glueless NS hostnames.

    When target_domain is provided, only NS records whose owner name is target_domain
    or a parent zone of target_domain are kept.
    Returns (ns_hosts, with_glue, without_glue, zone, rejected_zones).
    """
    norm_target = _normalize(target_domain) if target_domain else None
    ns_hosts = []
    seen_ns = set()
    kept_zones = []
    rejected_zones = []
    seen_rejected = set()

    for rr in authorities:
        if rr["type"] != TYPE_NS:
            continue
        rr_zone = _normalize(rr["name"])
        if norm_target is not None:
            if not rr_zone or (norm_target != rr_zone and not norm_target.endswith("." + rr_zone)):
                if rr_zone not in seen_rejected:
                    seen_rejected.add(rr_zone)
                    rejected_zones.append(rr_zone)
                continue
        if rr_zone:
            kept_zones.append(rr_zone)
        host = _normalize(rr["data"])
        if host and host not in seen_ns:
            seen_ns.add(host)
            ns_hosts.append(host)

    zone = max(kept_zones, key=len) if kept_zones else None

    glue_map = {}
    for rr in additionals:
        if rr["type"] == TYPE_A:
            host = _normalize(rr["name"])
            glue_map.setdefault(host, []).append(rr["data"])

    with_glue = []
    without_glue = []
    seen_ip = set()
    for host in ns_hosts:
        ips = glue_map.get(host, [])
        if ips:
            for ip in ips:
                if ip not in seen_ip:
                    seen_ip.add(ip)
                    with_glue.append((ip, host))
        else:
            without_glue.append(host)

    return ns_hosts, with_glue, without_glue, zone, rejected_zones


def _is_referral_zone_relevant(authorities):
    """Return the delegated zone name from the first NS record, if any."""
    for rr in authorities:
        if rr["type"] == TYPE_NS:
            return _normalize(rr["name"])
    return None


def resolve(
    domain,
    qtype=TYPE_A,
    timeout=DEFAULT_TIMEOUT,
    max_hops=30,
    max_cname_depth=10,
    max_glue_depth=4,
    verbose=False,
    _depth=0,
    _trace=None,
    _seen_ns=None,
    _stats=None,
):
    """Iteratively resolve a domain name to IPv4 A record(s) from root servers."""
    if _trace is None:
        _trace = []
    if _seen_ns is None:
        _seen_ns = set()
    if _stats is None:
        _stats = {
            "hops": 0,
            "glue_lookups": 0,
            "cname_restarts": 0,
            "timeouts": 0,
            "tcp_fallbacks": 0,
        }

    overall_start = time.perf_counter()
    indent = "  " * _depth
    original_domain = _normalize(domain)
    qtype_name = TYPE_NAMES.get(qtype, f"TYPE{qtype}")

    def log(msg):
        line = f"{indent}{msg}"
        _trace.append(line)
        if verbose:
            print(line)

    result = {
        "domain": original_domain,
        "qtype": qtype,
        "qtype_name": qtype_name,
        "canonical_chain": [],
        "ips": [],
        "records": [],
        "nodata": False,
        "rcode": None,
        "rcode_name": "ERROR",
        "error": None,
        "hops": 0,
        "glue_lookups": 0,
        "cname_restarts": 0,
        "timeouts": 0,
        "tcp_fallbacks": 0,
        "elapsed_ms": 0.0,
        "trace": _trace,
    }

    raw_stripped = domain.strip()
    if not raw_stripped:
        result["error"] = "Empty domain name"
        return result

    try:
        encode_domain_name(raw_stripped)
    except (ValueError, UnicodeEncodeError) as exc:
        result["error"] = f"Invalid domain name: {exc}"
        log(f"[INVALID] {result['error']}")
        return result

    if not original_domain:
        result["error"] = "Empty domain name"
        return result

    if _depth > max_glue_depth:
        log(f"[ABORT] Max glue recursion depth ({max_glue_depth}) reached for {original_domain}")
        result["error"] = f"Max glue recursion depth ({max_glue_depth}) exceeded"
        return result

    current_domain = original_domain
    nameservers = list(ROOT_SERVERS)
    seen_cname_targets = {current_domain}
    seen_referral_states = set()
    cname_count = 0
    local_hops = 0
    reserve_hosts = []

    log(f"==> Resolving {current_domain} (starting from root servers)")

    def _resolve_glueless_hosts(hosts):
        """Recursively resolve IPv4 addresses for NS hostnames lacking glue.

        Returns (resolved_ip_host_pairs, remaining_hosts).
        """
        resolved = []
        remaining = []
        for idx, ns_host in enumerate(hosts):
            if ns_host in _seen_ns or ns_host == current_domain:
                log(f"    [SKIP-GLUE] Skipping self/active NS lookup for {ns_host}")
                continue
            _stats["glue_lookups"] += 1
            log(f"    [GLUE-LOOKUP] Resolving nameserver IP for {ns_host}...")
            _seen_ns.add(ns_host)
            try:
                ns_res = resolve(
                    ns_host,
                    qtype=TYPE_A,
                    timeout=timeout,
                    max_hops=max_hops,
                    max_cname_depth=max_cname_depth,
                    max_glue_depth=max_glue_depth,
                    verbose=verbose,
                    _depth=_depth + 1,
                    _trace=_trace,
                    _seen_ns=_seen_ns,
                    _stats=_stats,
                )
            finally:
                _seen_ns.discard(ns_host)

            if ns_res["ips"]:
                for ip in ns_res["ips"]:
                    resolved.append((ip, ns_host))
                log(f"    [GLUE-FOUND] {ns_host} -> {', '.join(ns_res['ips'])}")
                if len(resolved) >= 2:
                    remaining = list(hosts[idx + 1 :])
                    break
            else:
                log(f"    [GLUE-FAIL] Could not resolve {ns_host}: {ns_res['error']}")
        return resolved, remaining

    while local_hops < max_hops:
        progressed = False
        last_error = None

        for server_ip, server_name in nameservers:
            if local_hops >= max_hops:
                break
            local_hops += 1
            _stats["hops"] += 1
            try:
                parsed, elapsed_ms, raw_len = send_udp_query(
                    current_domain, server_ip, qtype=qtype, timeout=timeout
                )
            except (socket.timeout, TimeoutError):
                _stats["timeouts"] += 1
                last_error = f"Timeout querying {server_ip} ({server_name})"
                log(f"  [TIMEOUT] {server_name} ({server_ip}) for {current_domain} — trying next NS")
                continue
            except OSError as exc:
                last_error = f"Socket error querying {server_ip} ({server_name}): {exc}"
                log(f"  [SOCKERR] {server_name} ({server_ip}): {exc} — trying next NS")
                continue
            except ValueError as exc:
                last_error = f"Parse error from {server_ip} ({server_name}): {exc}"
                log(f"  [PARSEERR] {server_name} ({server_ip}): {exc} — trying next NS")
                continue

            header = parsed["header"]
            rcode = header["rcode"]
            rcode_name = header["rcode_name"]
            tc_note = " [TC=1]" if header["tc"] else ""
            aa_note = " [AA=1]" if header["aa"] else ""
            tcp_note = ""
            if parsed.get("_transport") == "TCP":
                _stats["tcp_fallbacks"] += 1
                tcp_note = " [TCP]"
            log(
                f"  Query #{_stats['hops']}: {current_domain} -> {server_name} ({server_ip}) | "
                f"{raw_len}B in {elapsed_ms:.1f}ms | {rcode_name}{aa_note}{tc_note}{tcp_note} "
                f"(AN={header['ancount']}, NS={header['nscount']}, AR={header['arcount']})"
            )

            # Retry alternate NS on transient/server-side errors
            if rcode in RETRYABLE_RCODES:
                last_error = f"{rcode_name} from {server_ip} ({server_name})"
                log(f"    [{rcode_name}] Trying alternate nameserver...")
                continue

            # NXDOMAIN: accept only when authoritative (AA=1)
            if rcode == RCODE_NXDOMAIN:
                if header["aa"] != 1:
                    last_error = f"Non-authoritative NXDOMAIN from {server_ip} ({server_name})"
                    log(
                        f"    [NON-AUTH-NXDOMAIN] Ignoring NXDOMAIN without AA=1 from "
                        f"{server_name} — trying next NS"
                    )
                    continue
                log(f"    [NXDOMAIN] {current_domain} does not exist (authoritative: {server_name})")
                result["rcode"] = rcode
                result["rcode_name"] = rcode_name
                result["error"] = "Domain does not exist (NXDOMAIN)"
                progressed = True
                nameservers = []
                break

            if rcode != RCODE_NOERROR:
                last_error = f"Unexpected {rcode_name} from {server_ip}"
                continue

            # Inspect ANSWER section for target qtype and CNAME records
            if parsed["answers"]:
                matched_records, cname_hops, final_target, loop_target = _extract_answer_chain(
                    parsed["answers"], current_domain, qtype=qtype
                )
                for src_name, dst_name in cname_hops:
                    if dst_name not in result["canonical_chain"]:
                        result["canonical_chain"].append(dst_name)
                    log(f"    [CNAME] {src_name} -> {dst_name}")

                if matched_records:
                    values = []
                    seen_val = set()
                    for rr in matched_records:
                        if rr["data"] not in seen_val:
                            seen_val.add(rr["data"])
                            values.append(rr["data"])
                    log(
                        f"    [ANSWER] {final_target} ({qtype_name}) -> {', '.join(values)} "
                        f"(TTL={matched_records[0]['ttl']}s)"
                    )
                    if qtype == TYPE_A:
                        result["ips"] = values
                    result["records"] = matched_records
                    result["rcode"] = RCODE_NOERROR
                    result["rcode_name"] = "NOERROR"
                    progressed = True
                    nameservers = []
                    break

                # Detect CNAME loop inside the same packet (including self-loops)
                if loop_target is not None:
                    log(f"    [LOOP] CNAME loop detected at {loop_target}")
                    result["rcode"] = RCODE_NOERROR
                    result["rcode_name"] = "NOERROR"
                    result["error"] = f"CNAME loop detected at {loop_target}"
                    progressed = True
                    nameservers = []
                    break

                # CNAME received without corresponding target record -> restart from root
                if cname_hops:
                    if final_target in seen_cname_targets:
                        log(f"    [LOOP] CNAME loop detected at {final_target}")
                        result["rcode"] = RCODE_NOERROR
                        result["rcode_name"] = "NOERROR"
                        result["error"] = f"CNAME loop detected at {final_target}"
                        progressed = True
                        nameservers = []
                        break
                    cname_count += 1
                    _stats["cname_restarts"] += 1
                    if cname_count > max_cname_depth:
                        log(f"    [ABORT] Max CNAME depth ({max_cname_depth}) exceeded")
                        result["error"] = f"Max CNAME depth ({max_cname_depth}) exceeded"
                        progressed = True
                        nameservers = []
                        break
                    try:
                        encode_domain_name(final_target)
                    except (ValueError, UnicodeEncodeError) as exc:
                        result["error"] = f"Invalid CNAME target {final_target!r}: {exc}"
                        log(f"    [INVALID] {result['error']}")
                        progressed = True
                        nameservers = []
                        break
                    seen_cname_targets.add(final_target)
                    current_domain = final_target
                    nameservers = list(ROOT_SERVERS)
                    reserve_hosts = []
                    log(f"    [RESTART] Following CNAME target {current_domain} from root servers")
                    progressed = True
                    break

            # No usable ANSWER -> inspect AUTHORITY section for referral or NODATA
            ns_hosts, with_glue, without_glue, zone, rejected_zones = _extract_referral(
                parsed["authorities"], parsed["additionals"], target_domain=current_domain
            )
            if rejected_zones:
                log(
                    f"    [OUT-OF-ZONE] Ignoring referral for {', '.join(repr(z) for z in rejected_zones)} "
                    f"while resolving {current_domain}"
                )
            if not ns_hosts and rejected_zones:
                last_error = f"Out-of-zone referral: {', '.join(rejected_zones)}"
                continue

            if not ns_hosts:
                has_soa = any(rr["type"] == TYPE_SOA for rr in parsed["authorities"])
                if header["aa"] == 1 and (has_soa or header["nscount"] == 0):
                    suffix = "/SOA" if has_soa else ""
                    log(f"    [NODATA] No {qtype_name} record for {current_domain} (NODATA{suffix})")
                    result["nodata"] = True
                    result["rcode"] = RCODE_NOERROR
                    result["rcode_name"] = "NOERROR"
                    result["error"] = f"No {qtype_name} record found (NODATA{suffix})"
                    progressed = True
                    nameservers = []
                    break
                if has_soa and header["aa"] != 1:
                    last_error = f"Non-authoritative NODATA from {server_ip} ({server_name})"
                    log(
                        f"    [NON-AUTH-NODATA] Ignoring NODATA/SOA without AA=1 from "
                        f"{server_name} — trying next NS"
                    )
                    continue
                last_error = f"Empty referral from {server_ip} ({server_name})"
                log(f"    [EMPTY] No ANSWER or NS referral from {server_name} — trying next NS")
                continue

            # Guard against referral cycles back to the exact same NS set for the same zone/target
            state_key = (current_domain, zone, tuple(sorted(ns_hosts)))
            if state_key in seen_referral_states:
                last_error = f"Referral loop for zone {zone!r} from {server_ip}"
                log(f"    [REF-LOOP] Already referred to NS set for {zone} — trying next NS")
                continue
            seen_referral_states.add(state_key)

            if with_glue:
                glue_preview = ", ".join(f"{n}({ip})" for ip, n in with_glue[:3])
                extra = f" (+{len(with_glue) - 3} more)" if len(with_glue) > 3 else ""
                log(f"    [REFERRAL] zone={zone} -> {glue_preview}{extra}")
                nameservers = with_glue
                reserve_hosts = list(without_glue)
                progressed = True
                break

            # Missing glue records: recursively resolve NS hostname(s) first
            log(
                f"    [NO-GLUE] zone={zone} returned NS without A glue: "
                f"{', '.join(without_glue[:4])}"
                + (f" (+{len(without_glue) - 4} more)" if len(without_glue) > 4 else "")
            )
            resolved_ns, remaining_ns = _resolve_glueless_hosts(without_glue)

            if resolved_ns:
                nameservers = resolved_ns
                reserve_hosts = remaining_ns
                progressed = True
                break

            last_error = f"Failed to resolve any NS hostname for zone {zone}"
            log(f"    [NO-NS-IP] {last_error} — trying alternate server")

        if not progressed and reserve_hosts and local_hops < max_hops:
            log(
                f"  [GLUE-FALLBACK] All glue IPs failed; resolving reserve NS hosts: "
                f"{', '.join(reserve_hosts[:4])}"
            )
            resolved_reserve, remaining_reserve = _resolve_glueless_hosts(reserve_hosts)
            reserve_hosts = remaining_reserve
            if resolved_reserve:
                nameservers = resolved_reserve
                progressed = True

        if not progressed:
            result["error"] = last_error or "All nameservers failed"
            log(f"  [FAILED] {result['error']}")
            break

        if not nameservers:
            break

    if not result["records"] and result["error"] is None:
        result["error"] = f"Max hops ({max_hops}) exceeded without final answer"
        log(f"  [FAILED] {result['error']}")

    result["hops"] = _stats["hops"]
    result["glue_lookups"] = _stats["glue_lookups"]
    result["cname_restarts"] = _stats["cname_restarts"]
    result["timeouts"] = _stats["timeouts"]
    result["tcp_fallbacks"] = _stats["tcp_fallbacks"]
    result["elapsed_ms"] = (time.perf_counter() - overall_start) * 1000.0
    return result


def _parse_qtype(raw):
    text = raw.strip().upper()
    if text.isdigit():
        return int(text)
    for code, name in TYPE_NAMES.items():
        if name == text:
            return code
    raise ValueError(f"Unsupported record type: {raw!r}")


def main(argv=None):
    args = list(argv if argv is not None else sys.argv[1:])
    if not args:
        print("Usage: python src/resolver.py <domain> [qtype] [--quiet]")
        return 1

    quiet = "--quiet" in args
    positional = [a for a in args if a != "--quiet"]
    if not positional:
        print("Usage: python src/resolver.py <domain> [qtype] [--quiet]")
        return 1

    domain = positional[0]
    qtype = TYPE_A
    if len(positional) >= 2:
        try:
            qtype = _parse_qtype(positional[1])
        except ValueError as exc:
            print(exc)
            return 1

    res = resolve(domain, qtype=qtype, verbose=not quiet)

    print()
    print(f"=== Result for {res['domain']} ({res['qtype_name']}) ===")
    print(f"RCODE          : {res['rcode_name']} ({res['rcode']})")
    if res["canonical_chain"]:
        print(f"CNAME chain    : {res['domain']} -> {' -> '.join(res['canonical_chain'])}")
    if res["records"]:
        label = "IPv4 A records" if qtype == TYPE_A else f"{res['qtype_name']} records"
        vals = res["ips"] if qtype == TYPE_A else [rr["data"] for rr in res["records"]]
        print(f"{label:<15}: {', '.join(vals)}")
    else:
        print(f"Error          : {res['error']}")
    print(
        f"Stats          : {res['hops']} queries, {res['glue_lookups']} glue lookups, "
        f"{res['cname_restarts']} CNAME restarts, {res['timeouts']} timeouts, "
        f"{res['tcp_fallbacks']} TCP fallbacks, {res['elapsed_ms']:.1f} ms"
    )
    return 0 if res["records"] or res["rcode"] == RCODE_NXDOMAIN or res.get("nodata") else 2


if __name__ == "__main__":
    sys.exit(main())
