---
name: moonbt
description: Use moonbitstack/moonbt for Sans-IO BitTorrent protocol parsing, torrent v1/v2 metadata, magnet URIs, HTTP/UDP trackers, Mainline DHT with BEP-42, Peer Wire/PEX, and uTP/LEDBAT.
---

# moonbt

Pure Sans-IO BitTorrent protocol stack for MoonBit across `native`, `wasm`, `wasm-gc`, and `js`.

## When to Use

- Strict BEP-3 Bencode decoding and canonical encoding with bounded limits.
- Building or parsing `.torrent` v1 (SHA-1), v2 (SHA-256 Merkle), or hybrid metadata and `magnet:` URIs.
- Encoding/decoding HTTP or BEP-15 UDP tracker messages and compact IPv4/IPv6 peer lists.
- Operating Mainline Kademlia DHT routing tables, KRPC messages, and BEP-42 CRC32C IP-bound node IDs.
- Framing Peer Wire messages, BEP-11 `ut_pex`, rarest-first piece selection, and BEP-29 uTP/LEDBAT sessions.

## Usage

```moonbit
let val = @bencode.decode(b"d3:bar4:spam3:fooi42ee"[:])
assert_eq(val.get_str_key("foo").bind(fn(v) { v.as_int() }), Some(42L))
let uri = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=demo"
let mag = @meta.parse_magnet(uri)
assert_eq(mag.display_name, Some("demo"))
```

## Boundaries

- Network sockets and disk I/O stay outside `moonbt`; implement `PieceStore`, `DhtTransport`, or `SwarmTransport` in your host runtime.
- Do not depend on `moonp2p` (libp2p) or WebRTC for BitTorrent swarms.
