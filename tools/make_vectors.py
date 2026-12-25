#!/usr/bin/env python3
"""Writes tb/vectors.txt: frames built by Scapy, with the fields Scapy says they hold.

This checks the parser against software that shares nothing with the testbench.
Only needed to change the vectors: pip install scapy, then run this script.

Each line: frame bytes in hex, then the expected fields in the order of FIELDS.
"""
import pathlib
import random

from scapy.all import ARP, ICMP, IP, TCP, UDP, Dot1Q, Ether, IPOption, IPv6, Raw

FIELDS = ("vlan ipv4 tcp udp bad_checksum tci ethertype ihl tos total_len id flags frag ttl proto "
          "checksum src dst sport dport l4sum udplen seq ack doff tcpflags window urgent "
          "payload_offset payload_len").split()

rng = random.Random(2026)


def mac():
    return ":".join(f"{rng.randrange(256):02x}" for _ in range(6))


def addr():
    return ".".join(str(rng.randrange(1, 255)) for _ in range(4))


def ip_number(text):
    return int.from_bytes(bytes(int(p) for p in text.split(".")), "big")


def expected(raw):
    """Dissects the finished bytes again, so that every automatic field is filled in."""
    p = Ether(raw)
    e = dict.fromkeys(FIELDS, 0)
    tag = p.getlayer(Dot1Q)
    if tag:
        e.update(vlan=1, tci=tag.prio << 13 | tag.dei << 12 | tag.vlan)
    e["ethertype"] = tag.type if tag else p.type
    if IP not in p:
        return e
    ip = p[IP]
    fixed = ip.copy()
    del fixed.chksum
    e.update(ipv4=1, ihl=ip.ihl, tos=ip.tos, total_len=ip.len, id=ip.id, flags=int(ip.flags),
             frag=ip.frag, ttl=ip.ttl, proto=ip.proto, checksum=ip.chksum,
             src=ip_number(ip.src), dst=ip_number(ip.dst),
             bad_checksum=int(IP(bytes(fixed)).chksum != ip.chksum))
    l4_at = 14 + 4 * e["vlan"] + 4 * ip.ihl
    if ip.frag == 0 and TCP in ip:
        t = ip[TCP]
        head = 4 * t.dataofs
        e.update(tcp=1, sport=t.sport, dport=t.dport, l4sum=t.chksum, seq=t.seq, ack=t.ack,
                 doff=t.dataofs, tcpflags=int(t.flags) & 0xFF, window=t.window, urgent=t.urgptr,
                 payload_offset=l4_at + head, payload_len=ip.len - 4 * ip.ihl - head)
    elif ip.frag == 0 and UDP in ip:
        u = ip[UDP]
        e.update(udp=1, sport=u.sport, dport=u.dport, l4sum=u.chksum, udplen=u.len,
                 payload_offset=l4_at + 8,
                 payload_len=min(u.len, ip.len - 4 * ip.ihl) - 8)
    return e


def l2(i):
    p = Ether(dst=mac(), src=mac())
    if i % 3 == 0:
        p /= Dot1Q(prio=rng.randrange(8), vlan=rng.randrange(4096))
    return p


def ipv4(i, **kw):
    options = [IPOption(b"\x01")] * (4 * rng.randrange(1, 11)) if i % 4 == 1 else []
    return IP(src=addr(), dst=addr(), id=rng.randrange(65536), ttl=rng.randrange(1, 256),
              tos=rng.randrange(256), flags=rng.choice(["", "DF"]), options=options, **kw)


def tcp(i):
    options = []
    if i % 2:
        options = [("MSS", 1460), ("NOP", None), ("WScale", 7), ("SAckOK", b""),
                   ("Timestamp", (rng.randrange(2**32), rng.randrange(2**32)))]
    return TCP(sport=rng.randrange(65536), dport=rng.randrange(65536), seq=rng.randrange(2**32),
               ack=rng.randrange(2**32), flags=rng.randrange(256), window=rng.randrange(65536),
               urgptr=rng.randrange(65536), options=options)


def frames():
    for i in range(120):
        data = Raw(rng.randbytes(rng.choice([0, 1, 2, 3, 4, 5, 18, 64, 200, 1400])))
        yield l2(i) / ipv4(i) / tcp(i) / data
        yield l2(i) / ipv4(i) / UDP(sport=40000 + i, dport=9) / data
    for i in range(20):
        yield l2(i) / ipv4(i) / ICMP() / Raw(rng.randbytes(i))
        yield l2(i) / ARP(psrc=addr(), pdst=addr())
        yield l2(i) / IPv6(src="2001:db8::1", dst="2001:db8::2") / UDP() / Raw(rng.randbytes(i))
        bad = ipv4(i, chksum=rng.randrange(65536))
        yield l2(i) / bad / UDP(sport=1, dport=2) / Raw(b"checksum")
        for part in (ipv4(0) / UDP(sport=3, dport=4) / Raw(rng.randbytes(900))).fragment(400):
            yield l2(i) / part


out = pathlib.Path(__file__).resolve().parent.parent / "tb" / "vectors.txt"
count = 0
with out.open("w", newline="\n") as f:
    for frame in frames():
        raw = bytes(frame).ljust(60, b"\0")  # Ethernet pads short frames
        fields = expected(raw)
        f.write(raw.hex() + " " + " ".join(f"{fields[k]:x}" for k in FIELDS) + "\n")
        count += 1
print(f"{count} frames written to {out}")
