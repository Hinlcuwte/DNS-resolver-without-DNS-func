"""RFC 1035 DNS packet crafting (Step 1) and parsing.

Uses ONLY Python standard library modules: struct, random, socket, sys.
"""

import random
import socket
import struct
import sys

# DNS Record Types (RFC 1035 / common extensions)
TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
TYPE_SOA = 6
TYPE_PTR = 12
TYPE_MX = 15
TYPE_TXT = 16
TYPE_AAAA = 28
TYPE_OPT = 41
TYPE_DS = 43
TYPE_RRSIG = 46
TYPE_NSEC = 47
TYPE_DNSKEY = 48
TYPE_NSEC3 = 50

TYPE_NAMES = {
    TYPE_A: "A",
    TYPE_NS: "NS",
    TYPE_CNAME: "CNAME",
    TYPE_SOA: "SOA",
    TYPE_PTR: "PTR",
    TYPE_MX: "MX",
    TYPE_TXT: "TXT",
    TYPE_AAAA: "AAAA",
    TYPE_OPT: "OPT",
    TYPE_DS: "DS",
    TYPE_RRSIG: "RRSIG",
    TYPE_NSEC: "NSEC",
    TYPE_DNSKEY: "DNSKEY",
    TYPE_NSEC3: "NSEC3",
}

CLASS_IN = 1
CLASS_NAMES = {
    1: "IN",
    2: "CS",
    3: "CH",
    4: "HS",
}

RCODE_NOERROR = 0
RCODE_FORMERR = 1
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_NOTIMP = 4
RCODE_REFUSED = 5

RCODE_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

ROOT_SERVER_A = "198.41.0.4"
DNS_PORT = 53
UDP_BUFFER_SIZE = 4096
DEFAULT_TIMEOUT = 3.0


def encode_domain_name(domain):
    """Encode a domain name into RFC 1035 QNAME label format."""
    cleaned = domain.strip()
    if not cleaned or cleaned == ".":
        return b"\x00"
    if cleaned.endswith("."):
        cleaned = cleaned[:-1]

    labels = cleaned.split(".")
    encoded = bytearray()
    for label in labels:
        raw = label.encode("ascii")
        if len(raw) == 0:
            raise ValueError(f"Empty label in domain name: {domain!r}")
        if len(raw) > 63:
            raise ValueError(f"Label exceeds 63 bytes: {label!r}")
        encoded.append(len(raw))
        encoded.extend(raw)

    encoded.append(0)
    if len(encoded) > 255:
        raise ValueError(f"Encoded domain name exceeds 255 bytes: {domain!r}")
    return bytes(encoded)


def build_header(query_id, flags=0x0000, qdcount=1, ancount=0, nscount=0, arcount=0):
    """Pack a 12-byte RFC 1035 DNS header in network byte order."""
    return struct.pack(
        "!HHHHHH",
        query_id & 0xFFFF,
        flags & 0xFFFF,
        qdcount,
        ancount,
        nscount,
        arcount,
    )


def build_query(domain, qtype=TYPE_A, qclass=CLASS_IN, rd=0, query_id=None):
    """Build a complete RFC 1035 DNS query packet.

    Returns (query_id, packet_bytes).
    """
    if query_id is None:
        query_id = random.randint(0, 0xFFFF)

    # Flags: bit 8 is RD (Recursion Desired); all other bits 0 for standard query.
    flags = (1 << 8) if rd else 0x0000
    header = build_header(query_id, flags=flags, qdcount=1)
    question = encode_domain_name(domain) + struct.pack("!HH", qtype, qclass)
    return query_id, header + question


def decode_domain_name(data, offset, max_jumps=20):
    """Decode a DNS domain name with RFC 1035 compression pointer support.

    Tracks visited pointer offsets and caps jump count to prevent infinite loops.
    Returns (domain_name, next_offset).
    """
    labels = []
    visited = set()
    jumps = 0
    current = offset
    next_offset = None
    data_len = len(data)

    while True:
        if current >= data_len:
            raise ValueError(f"Unexpected end of packet while reading name at offset {current}")

        length = data[current]
        prefix = length & 0xC0

        if prefix == 0xC0:
            if current + 1 >= data_len:
                raise ValueError(f"Truncated compression pointer at offset {current}")
            if next_offset is None:
                next_offset = current + 2
            pointer = ((length & 0x3F) << 8) | data[current + 1]
            if pointer >= data_len:
                raise ValueError(f"Compression pointer out of bounds: {pointer}")
            if pointer in visited:
                raise ValueError(f"DNS compression pointer cycle detected at offset {pointer}")
            jumps += 1
            if jumps > max_jumps:
                raise ValueError(f"Exceeded max DNS compression jumps ({max_jumps})")
            visited.add(pointer)
            current = pointer
            continue

        if prefix != 0x00:
            raise ValueError(f"Invalid label length prefix 0x{length:02x} at offset {current}")

        if length == 0:
            if next_offset is None:
                next_offset = current + 1
            break

        start = current + 1
        end = start + length
        if end > data_len:
            raise ValueError(f"Truncated label at offset {current}")

        label_bytes = data[start:end]
        labels.append(label_bytes.decode("ascii", errors="replace"))
        current = end

    return (".".join(labels) if labels else "."), next_offset


def parse_header(data):
    """Parse the 12-byte RFC 1035 DNS header."""
    if len(data) < 12:
        raise ValueError(f"DNS packet too short for header: {len(data)} bytes")

    resp_id, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    rcode = flags & 0x000F
    return {
        "id": resp_id,
        "flags": flags,
        "qr": (flags >> 15) & 0x1,
        "opcode": (flags >> 11) & 0xF,
        "aa": (flags >> 10) & 0x1,
        "tc": (flags >> 9) & 0x1,
        "rd": (flags >> 8) & 0x1,
        "ra": (flags >> 7) & 0x1,
        "z": (flags >> 4) & 0x7,
        "rcode": rcode,
        "rcode_name": RCODE_NAMES.get(rcode, f"RCODE_{rcode}"),
        "qdcount": qdcount,
        "ancount": ancount,
        "nscount": nscount,
        "arcount": arcount,
    }


def parse_question(data, offset):
    """Parse a single Question section entry."""
    qname, offset = decode_domain_name(data, offset)
    if offset + 4 > len(data):
        raise ValueError(f"Truncated question entry at offset {offset}")
    qtype, qclass = struct.unpack("!HH", data[offset : offset + 4])
    return {
        "name": qname,
        "type": qtype,
        "type_name": TYPE_NAMES.get(qtype, f"TYPE{qtype}"),
        "class": qclass,
        "class_name": CLASS_NAMES.get(qclass, f"CLASS{qclass}"),
    }, offset + 4


def _decode_rdata(data, rtype, rdata_offset, rdlength):
    """Decode common RDATA record payloads into human-readable values."""
    rdata_end = rdata_offset + rdlength
    rdata = data[rdata_offset:rdata_end]

    if rtype == TYPE_A:
        if rdlength != 4:
            raise ValueError(f"Invalid A record rdlength: {rdlength} (expected 4)")
        return socket.inet_ntop(socket.AF_INET, rdata)
    if rtype == TYPE_AAAA:
        if rdlength != 16:
            raise ValueError(f"Invalid AAAA record rdlength: {rdlength} (expected 16)")
        return socket.inet_ntop(socket.AF_INET6, rdata)
    if rtype in (TYPE_NS, TYPE_CNAME, TYPE_PTR):
        name, end_pos = decode_domain_name(data, rdata_offset)
        if end_pos != rdata_end:
            raise ValueError(
                f"Malformed {TYPE_NAMES.get(rtype, rtype)} RDATA: expected end {rdata_end}, got {end_pos}"
            )
        return name
    if rtype == TYPE_MX:
        if rdlength < 3:
            raise ValueError(f"Invalid MX record rdlength: {rdlength} (expected >= 3)")
        pref = struct.unpack("!H", data[rdata_offset : rdata_offset + 2])[0]
        exchange, end_pos = decode_domain_name(data, rdata_offset + 2)
        if end_pos != rdata_end:
            raise ValueError(f"Malformed MX RDATA: expected end {rdata_end}, got {end_pos}")
        return f"{pref} {exchange}"
    if rtype == TYPE_SOA:
        mname, pos = decode_domain_name(data, rdata_offset)
        if pos > rdata_end:
            raise ValueError(f"Malformed SOA MNAME overran RDATA boundary ({pos} > {rdata_end})")
        rname, pos = decode_domain_name(data, pos)
        if pos + 20 != rdata_end:
            raise ValueError(
                f"Malformed SOA RDATA: expected end {rdata_end}, got {pos + 20}"
            )
        serial, refresh, retry, expire, minimum = struct.unpack("!IIIII", data[pos : pos + 20])
        return f"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
    if rtype == TYPE_TXT:
        parts = []
        pos = rdata_offset
        while pos < rdata_end:
            txt_len = data[pos]
            pos += 1
            if pos + txt_len > rdata_end:
                raise ValueError(f"Truncated TXT record inside RDATA ({pos + txt_len} > {rdata_end})")
            parts.append(data[pos : pos + txt_len].decode("ascii", errors="replace"))
            pos += txt_len
        return " ".join(parts)

    return rdata.hex()


def parse_record(data, offset):
    """Parse a single Resource Record (RR)."""
    name, offset = decode_domain_name(data, offset)
    if offset + 10 > len(data):
        raise ValueError(f"Truncated resource record header at offset {offset}")

    rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
    rdata_offset = offset + 10
    if rdata_offset + rdlength > len(data):
        raise ValueError(
            f"Truncated RDATA for {name} (need {rdlength} bytes at {rdata_offset}, packet={len(data)})"
        )

    value = _decode_rdata(data, rtype, rdata_offset, rdlength)
    return {
        "name": name,
        "type": rtype,
        "type_name": TYPE_NAMES.get(rtype, f"TYPE{rtype}"),
        "class": rclass,
        "class_name": CLASS_NAMES.get(rclass, f"CLASS{rclass}"),
        "ttl": ttl,
        "rdlength": rdlength,
        "rdata": data[rdata_offset : rdata_offset + rdlength],
        "data": value,
    }, rdata_offset + rdlength


def parse_response(data):
    """Parse a complete RFC 1035 DNS packet into header and all 4 body sections."""
    header = parse_header(data)
    offset = 12

    questions = []
    for _ in range(header["qdcount"]):
        q, offset = parse_question(data, offset)
        questions.append(q)

    answers = []
    for _ in range(header["ancount"]):
        rr, offset = parse_record(data, offset)
        answers.append(rr)

    authorities = []
    for _ in range(header["nscount"]):
        rr, offset = parse_record(data, offset)
        authorities.append(rr)

    additionals = []
    for _ in range(header["arcount"]):
        rr, offset = parse_record(data, offset)
        additionals.append(rr)

    return {
        "header": header,
        "questions": questions,
        "answers": answers,
        "authorities": authorities,
        "additionals": additionals,
    }


def format_record(rr):
    """Format a parsed resource record similarly to dig output."""
    return f"{rr['name']:<30} {rr['ttl']:<8} {rr['class_name']:<4} {rr['type_name']:<8} {rr['data']}"


def format_response(parsed):
    """Format a full parsed DNS response for readable inspection."""
    h = parsed["header"]
    flags = []
    for flag_name in ("qr", "aa", "tc", "rd", "ra"):
        if h[flag_name]:
            flags.append(flag_name)
    lines = [
        f";; HEADER: ID=0x{h['id']:04x}, RCODE={h['rcode_name']} ({h['rcode']}), "
        f"flags=[{' '.join(flags)}], "
        f"QD={h['qdcount']}, AN={h['ancount']}, NS={h['nscount']}, AR={h['arcount']}",
    ]
    if parsed["questions"]:
        lines.append(";; QUESTION SECTION:")
        for q in parsed["questions"]:
            lines.append(f";{q['name']:<30} {q['class_name']:<4} {q['type_name']}")
    for section_title, key in (
        ("ANSWER SECTION", "answers"),
        ("AUTHORITY SECTION", "authorities"),
        ("ADDITIONAL SECTION", "additionals"),
    ):
        if parsed[key]:
            lines.append(f";; {section_title}:")
            for rr in parsed[key]:
                lines.append(format_record(rr))
    return "\n".join(lines)


def _run_compression_tests():
    """Verify compression pointer decoding and cycle protection offline."""
    # Case 1: Normal label + pointer ("www.example.com" -> "example.com")
    pkt = b"\x00" * 12 + b"\x07example\x03com\x00" + b"\x03www\xc0\x0c"
    name1, off1 = decode_domain_name(pkt, 12)
    name2, off2 = decode_domain_name(pkt, 25)
    assert name1 == "example.com" and off1 == 25, (name1, off1)
    assert name2 == "www.example.com" and off2 == 31, (name2, off2)

    # Case 2: Direct self-referential pointer loop at offset 12 -> 12
    loop_self = b"\x00" * 12 + b"\xc0\x0c"
    try:
        decode_domain_name(loop_self, 12)
        raise AssertionError("Expected cycle error for self-loop")
    except ValueError as exc:
        assert "cycle" in str(exc).lower(), exc

    # Case 3: Two-node pointer cycle (12 -> 14 -> 12)
    loop_two = b"\x00" * 12 + b"\xc0\x0e\xc0\x0c"
    try:
        decode_domain_name(loop_two, 12)
        raise AssertionError("Expected cycle error for two-node loop")
    except ValueError as exc:
        assert "cycle" in str(exc).lower(), exc

    # Case 4: Chain longer than max_jumps (no cycle, 25 chained pointers)
    chain = bytearray(b"\x00" * 12)
    for i in range(25):
        target = 12 + (i + 1) * 2
        chain.extend(bytes([0xC0 | ((target >> 8) & 0x3F), target & 0xFF]))
    chain.extend(b"\x01a\x00")
    try:
        decode_domain_name(bytes(chain), 12, max_jumps=20)
        raise AssertionError("Expected max jump error")
    except ValueError as exc:
        assert "max" in str(exc).lower(), exc

    # Case 5: Out-of-bounds pointer
    oob = b"\x00" * 12 + b"\xc0\xff"
    try:
        decode_domain_name(oob, 12)
        raise AssertionError("Expected out-of-bounds error")
    except ValueError as exc:
        assert "bounds" in str(exc).lower(), exc

    print("[Step 2] Compression pointer & cycle-protection unit tests: ALL PASSED (5/5)")


def _step1_test(domain="hust.edu.vn", server=ROOT_SERVER_A):
    """Step 1 test: send a single non-recursive UDP query to a root server."""
    query_id, packet = build_query(domain, qtype=TYPE_A, qclass=CLASS_IN, rd=0)
    print(f"[Step 1] Querying {server}:{DNS_PORT} for {domain} (ID=0x{query_id:04x}, RD=0)")
    print(f"[Step 1] Request packet ({len(packet)} bytes): {packet.hex()}")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(DEFAULT_TIMEOUT)
        sock.sendto(packet, (server, DNS_PORT))
        response, addr = sock.recvfrom(UDP_BUFFER_SIZE)

    print(f"[Step 1] Received {len(response)} bytes from {addr[0]}:{addr[1]}")
    print(f"[Step 1] Response header (12 bytes): {response[:12].hex()}")
    resp_id, resp_flags, qd, an, ns, ar = struct.unpack("!HHHHHH", response[:12])
    print(
        f"[Step 1] ID=0x{resp_id:04x} (match={resp_id == query_id}), "
        f"FLAGS=0x{resp_flags:04x}, QD={qd}, AN={an}, NS={ns}, AR={ar}"
    )
    print(f"[Step 1] Raw response hex (first 128 chars): {response.hex()[:128]}...")


def _step2_test(domain="hust.edu.vn", server=ROOT_SERVER_A):
    """Step 2 test: offline compression tests + live root response parsing."""
    _run_compression_tests()

    query_id, packet = build_query(domain, qtype=TYPE_A, qclass=CLASS_IN, rd=0)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(DEFAULT_TIMEOUT)
        sock.sendto(packet, (server, DNS_PORT))
        response, addr = sock.recvfrom(UDP_BUFFER_SIZE)

    parsed = parse_response(response)
    assert parsed["header"]["id"] == query_id, "Response ID mismatch"
    assert parsed["header"]["qr"] == 1, "Expected QR=1 response"
    print(f"[Step 2] Live parse from {addr[0]}:{addr[1]} ({len(response)} bytes):")
    print(format_response(parsed))


if __name__ == "__main__":
    args = sys.argv[1:]
    is_step1 = "--step1" in args
    positional = [a for a in args if a != "--step1"]
    target = positional[0] if positional else "hust.edu.vn"
    if is_step1:
        _step1_test(target)
    else:
        _step2_test(target)
