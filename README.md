# moonbt

Sans-IO BitTorrent protocol stack for MoonBit covering BEP-3 Bencode and `.torrent` v1, BEP-52 v2 Merkle metadata, `magnet:` URIs, HTTP/HTTPS and BEP-15 UDP trackers, Mainline Kademlia DHT with BEP-42 CRC32C node ID binding, Peer Wire framing with BEP-10/11 `ut_pex`, and BEP-29 uTP with LEDBAT congestion control.

Documentation and a live workbench: **https://moonbitstack.github.io/moonbt/** — an archive-desk documentation site with five instruments that run the compiled MoonBit engine directly in the browser.

## Packages

| Package | Role |
|:--:|:--|
| `spec` | `Refused`, `Limits`, `InfoHash`, hex codecs, and open `PieceStore` / `DhtTransport` / `SwarmTransport` / `PeerListener` traits |
| `bencode` | Strict BEP-3 decoder (key ordering, no leading or negative zeros, bounded depth/size) and canonical encoder |
| `meta` | `.torrent` v1/v2/hybrid parser, SHA-1 piece verifier, BEP-52 SHA-256 Merkle root, and `magnet:` URI codec via `moonurl` |
| `tracker` | HTTP/HTTPS announce query/response and BEP-15 UDP connect/announce wire codecs with compact v4/v6 peers via `moonip` |
| `dht` | `NodeId`, XOR metric, `k = 8` Kademlia `RoutingTable`, KRPC codec, and BEP-42 CRC32C IP-bound node IDs |
| `wire` | 68-byte handshake, `Bitfield`, framed Peer Wire messages, BEP-11 `ut_pex`, `PeerSession`, and rarest-first picker |
| `utp` | BEP-29 20-byte uTP header, SACK extension, `UtpConn` state machine, and `LedbatController` |
| `laws` | Proof-enabled protocol bounds invariants |

## Quick Start

```moonbit
let payload = b"hello moonbt torrent payload!!"
let raw = @meta.build_torrent_v1("hello.bin", payload[:], 16)
let torrent = @meta.parse_torrent(raw[:])
assert_eq(torrent.piece_count(), 2)
assert_true(torrent.verify_piece_v1(0, payload[:16]))
```

## Live Workbench

The site ships five instruments, each backed by an exported function of `src/examples/browser` compiled to JavaScript:

| Instrument | Demo | What it shows |
|:--|:--|:--|
| 01 Bencode Codec | `demo_bencode` | Strict decode, canonical re-encode, hex output, refusal messages |
| 02 Torrent v1 & v2 | `demo_meta`, `demo_meta_v2` | v1 info-hash, magnet URI, and the BEP-52 SHA-256 pieces root |
| 03 DHT BEP-42 NodeId | `demo_dht_bep42` | CRC32C-bound node IDs and the 21-bit address prefix |
| 04 Peer Wire & uTP / LEDBAT | `demo_swarm_utp` | 68-byte handshake, BEP-15 connect packet, uTP handshake, LEDBAT cwnd step |
| 05 PEX & Rarest-first Picker | `demo_wire_pex` | `ut_pex` roundtrip over an extended frame and rarest-first piece selection |

The site is English-only and offers a two-state Day/Night theme resolved from the system preference on load. Fonts are self-hosted; there are no network font requests. A hidden footer link leads to the **Seed Clock**, a risograph easter-egg page with a five-ring germination dial.

## Conformance

Run the test, differential, and formal checks:

```sh
moon check --target all --deny-warn
moon test --target all
python3 scripts/verify_difftest.py
python3 scripts/verify_formal.py
```

Site checks (also run in CI):

```sh
python3 scripts/gen_api.py --check
python3 scripts/check_snippets.py
python3 scripts/check_site.py
```

Official vectors covered include BEP-42 `124.31.75.21` (`r = 1` -> 21-bit prefix `5fbfb8` matching `5fbfbff10c5d6a4ec8a88e4c6ab4c28b95eee401`), canonical Bencode sorting, BEP-15 UDP connect/announce framing, BEP-29 uTP SACK framing, and BEP-52 SHA-256 Merkle root computation.

## License

Apache-2.0
