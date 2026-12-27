#!/usr/bin/env python3
"""Produces tests/fixtures/lab-alice.pac, the PAC fixture read by src/pac.rs.

The fixture is a PAC (MS-PAC) of a Windows KDC service ticket for the user
`alice`, with every domain-specific value replaced by a synthetic one:

    domain SID   S-1-5-21-1111111111-2222222222-3333333333  (user RID 1103)
    UPN          alice@example.test
    DNS domain   EXAMPLE.TEST
    NetBIOS      EXAMPLE
    logon server KDC

The three signature values are placeholders, so the fixture parses and its
structure is that of a real Windows PAC, but it does not verify against any
key. Signature checking is covered by PACs built with the crate's own test
builder (`pac::tests::build`).

Usage: remint_pac.py CAPTURED.pac OLD_DOMAIN_SID OUT.pac OLD_SERVER_NAME OLD_NETBIOS_NAME
  CAPTURED.pac     a PAC taken from a service ticket of an AD test domain
                   (examples/lab_pac.rs writes one); it is not kept in the repository
  OLD_DOMAIN_SID   the domain SID inside it, e.g. S-1-5-21-a-b-c
"""
import struct
import sys

NEW_SUBAUTH = (1111111111, 2222222222, 3333333333)
NEW_UPN = "alice@example.test"
NEW_DNS = "EXAMPLE.TEST"
NEW_NETBIOS = "EXAMPLE"
NEW_SERVER = "KDC"


def u16(s):
    return s.encode("utf-16-le")


def domain_sid(sub):
    # revision 1, 4 sub-authorities (21 and three values), authority 5
    return b"\x01\x04\x00\x00\x00\x00\x00\x05" + struct.pack("<4I", 21, *sub)


def pad(n, a):
    return (-n) % a


def ndr_string(text, max_chars):
    """Conformant varying string body: max count, offset, actual count, data, 4-byte padding."""
    data = u16(text) + (b"\x00\x00" if max_chars > len(text) else b"")
    body = struct.pack("<III", max_chars, 0, len(text)) + data
    return body + b"\x00" * pad(len(body), 4)


def main(src, old_sid, out, old_server_name, old_netbios_name):
    pac = open(src, "rb").read()
    old = [int(x) for x in old_sid.split("-")[4:7]]
    old_dom = domain_sid(old)
    count, version = struct.unpack_from("<II", pac, 0)
    assert version == 0 and count == 6
    entries = {}
    for i in range(count):
        kind, size, off = struct.unpack_from("<IIQ", pac, 8 + 16 * i)
        entries[kind] = pac[off:off + size]

    # logon info (type 1): private header (16 bytes) + NDR body
    li = bytearray(entries[1])
    assert li.count(old_dom) == 1
    li = li.replace(old_dom, domain_sid(NEW_SUBAUTH))
    old_server = ndr_string_find(li, old_server_name)
    old_netbios = ndr_string_find(li, old_netbios_name)
    li = li.replace(old_server[0], ndr_string(NEW_SERVER, len(NEW_SERVER) + 1))
    new_nb = ndr_string(NEW_NETBIOS, len(NEW_NETBIOS) + 1)
    li = li.replace(old_netbios[0], new_nb)
    # RPC_UNICODE_STRING headers: Length and MaximumLength of LogonDomainName
    hdr_old = struct.pack("<HH", 2 * len(old_netbios_name), 2 * (len(old_netbios_name) + 1))
    hdr_new = struct.pack("<HH", 2 * len(NEW_NETBIOS), 2 * (len(NEW_NETBIOS) + 1))
    i = li.index(hdr_old, li.index(hdr_old) + 1)  # the second one: LogonServer is the first
    li[i:i + 4] = hdr_new
    li[8:12] = struct.pack("<I", len(li) - 16)
    li += b"\x00" * pad(len(li), 8)
    li = bytes(li)

    # UPN_DNS_INFO (type 12)
    sam = u16("alice")
    # the user's SID: the domain SID with one more sub-authority, the RID
    sid_user = b"\x01\x05\x00\x00\x00\x00\x00\x05" + struct.pack("<5I", 21, *NEW_SUBAUTH, 1103)
    upn, dns = u16(NEW_UPN), u16(NEW_DNS)
    o_upn = 0x18
    o_dns = o_upn + len(upn) + pad(len(upn), 8)
    o_sam = o_dns + len(dns) + pad(len(dns), 8)
    o_sid = o_sam + len(sam) + pad(len(sam), 8)
    ud = struct.pack("<HHHHIHHHH", len(upn), o_upn, len(dns), o_dns, 2, len(sam), o_sam, len(sid_user), o_sid)
    ud = ud.ljust(o_upn, b"\x00")
    ud += upn + b"\x00" * pad(len(ud) + len(upn), 8) + dns + b"\x00" * pad(len(dns), 8)
    ud += sam + b"\x00" * pad(len(sam), 8) + sid_user
    ud += b"\x00" * pad(len(ud), 8)

    # signatures: the type word is kept, the 12 value bytes are placeholders
    def placeholder(buf, fill):
        return buf[:4] + bytes([fill]) * (len(buf) - 4)

    parts = [(1, li), (10, entries[10]), (12, ud),
             (6, placeholder(entries[6], 0x11)), (7, placeholder(entries[7], 0x22)),
             (16, placeholder(entries[16], 0x33))]
    head = struct.pack("<II", len(parts), 0)
    off = 8 + 16 * len(parts)
    table, body = b"", b""
    for kind, buf in parts:
        table += struct.pack("<IIQ", kind, len(buf), off + len(body))
        body += buf + b"\x00" * pad(len(buf), 8)
    open(out, "wb").write(head + table + body)


def ndr_string_find(buf, text):
    for max_chars in (len(text) + 1, len(text)):
        cand = ndr_string(text, max_chars)
        if bytes(buf).count(cand) == 1:
            return (cand,)
    raise SystemExit(f"string {text!r} not found")


if __name__ == "__main__":
    if len(sys.argv) != 6:
        raise SystemExit(__doc__)
    main(*sys.argv[1:])
