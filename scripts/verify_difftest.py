"""Independent Python differential verification against BEP-3/15/29/42/52 vectors."""

from __future__ import annotations

import hashlib
import struct
import subprocess
import sys


def crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x82F63B78 if (crc & 1) else (crc >> 1)
    return crc ^ 0xFFFFFFFF


def bencode_canon(obj) -> bytes:
    if isinstance(obj, int):
        return f"i{obj}e".encode("ascii")
    if isinstance(obj, bytes):
        return f"{len(obj)}:".encode("ascii") + obj
    if isinstance(obj, list):
        return b"l" + b"".join(bencode_canon(x) for x in obj) + b"e"
    if isinstance(obj, dict):
        items = sorted(obj.items(), key=lambda kv: kv[0])
        return b"d" + b"".join(bencode_canon(k) + bencode_canon(v) for k, v in items) + b"e"
    raise TypeError(type(obj))


def bep42_id_hex(ip_str: str, rand_byte: int) -> str:
    parts = [int(x) for x in ip_str.split(".")]
    r = rand_byte & 0x07
    masks = [0x03, 0x0F, 0x3F, 0xFF]
    inp = bytes(((parts[i] & masks[i]) | ((r << 5) if i == 0 else 0)) for i in range(4))
    crc = crc32c(inp)
    out = bytearray(20)
    out[0] = (crc >> 24) & 0xFF
    out[1] = (crc >> 16) & 0xFF
    out[2] = ((crc >> 8) & 0xF8) | r
    out[19] = rand_byte & 0xFF
    return out.hex()


def main() -> int:
    extra = sys.argv[1:]
    proc = subprocess.run(
        ["moon", "run", "src/examples/01-swarm-e2e", "--target", "native", *extra],
        text=True,
        capture_output=True,
        check=True,
    )
    got: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            got[k.strip()] = v.strip()

    sample = b"moonbt-difftest-sample-payload-2026"
    pieces = hashlib.sha1(sample[:16]).digest() + hashlib.sha1(sample[16:32]).digest() + hashlib.sha1(sample[32:]).digest()
    info = {
        b"length": len(sample),
        b"name": b"sample.bin",
        b"piece length": 16,
        b"pieces": pieces,
    }
    exp_ih = hashlib.sha1(bencode_canon(info)).hexdigest()
    exp_bep42 = bep42_id_hex("124.31.75.21", 1)
    exp_bencode = bencode_canon({b"b": 2, b"a": b"ok"}).hex()
    exp_udp_conn = struct.pack(">QII", 0x41727101980, 0, 0x11223344).hex()
    exp_merkle = hashlib.sha256(bytes([0x11] * 32) + bytes([0x22] * 32)).hexdigest()
    exp_utp = struct.pack(">BBHIIIHHBB", (0 << 4) | 1, 1, 200, 3000, 500, 65536, 2, 1, 0, 4) + b"\x01\x00\x00\x00" + b"ok"

    checks = {
        "info_hash": exp_ih,
        "magnet_hash": exp_ih,
        "piece_count": "3",
        "piece0_ok": "true",
        "piece_bad_ok": "false",
        "bep42_id": exp_bep42,
        "bep42_ok": "true",
        "bencode_hex": exp_bencode,
        "udp_conn_hex": exp_udp_conn,
        "handshake_len": "68",
        "utp_connected": "true",
        "utp_wire_hex": exp_utp.hex(),
        "merkle_v2_hex": exp_merkle,
    }

    failures = []
    for k, exp in checks.items():
        act = got.get(k)
        if act != exp:
            failures.append(f"{k}: expected {exp!r}, got {act!r}")

    # Sanity check LEDBAT grew on zero queuing delay
    cwnd = int(got.get("ledbat_cwnd", "0"))
    if cwnd <= 10000:
        failures.append(f"ledbat_cwnd: expected > 10000, got {cwnd}")

    # Cross-check official BEP-42 top 21-bit prefix (5fbfb8) against 5fbfbf
    if (int(exp_bep42[:6], 16) & 0xFFFFF8) != (0x5FBFBF & 0xFFFFF8):
        failures.append("bep42 official prefix mismatch")

    if failures:
        print("DIFFTEST FAILED:")
        for f in failures:
            print("  -", f)
        return 1
    print(f"DIFFTEST OK: {len(checks) + 1} independent BEP-3/15/29/42/52 checks matched.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
