// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "showcase: canonical bencode roundtrip and strict refusal" {
  let raw = b"d8:announce26:udp://tracker.example:69694:infod6:lengthi4096e4:name12:showcase.bin12:piece lengthi512eee"
  let value = @bencode.decode(raw[:])
  assert_eq(@bencode.encode(value), raw)
  let info = value.get_str_key("info").unwrap()
  assert_eq(
    info.get_str_key("name").bind(fn(v) { v.as_string() }),
    Some("showcase.bin"),
  )
  let bad : Result[@bencode.Value, @spec.Refused] = Ok(
    @bencode.decode(b"d1:zi1e1:ai2ee"[:]),
  ) catch {
    e => Err(e)
  }
  assert_true(bad is Err(@spec.Refused::InvalidKeyOrder(_)))
}

///|
test "showcase: torrent v1 magnet roundtrip and v2 merkle root" {
  let payload = b"site-showcase-payload-0123456789abcdef"
  let raw = @meta.build_torrent_v1(
    "showcase.bin",
    payload[:],
    16,
    announce="udp://tracker.example:6969/announce",
  )
  let parsed = @meta.parse_torrent(raw[:])
  let hex = parsed.info_hash.hex()
  assert_eq(hex.length(), 40)
  let magnet = "magnet:?xt=urn:btih:\{hex}&dn=showcase.bin"
  let uri = @meta.parse_magnet(magnet)
  assert_eq(uri.info_hash.hex(), hex)
  assert_eq(uri.display_name, Some("showcase.bin"))
  let leaf_a = Bytes::make(32, b'\x11')
  let leaf_b = Bytes::make(32, b'\x22')
  let root = @meta.merkle_root_v2([leaf_a, leaf_b])
  assert_eq(root.length(), 32)
  let leaf_c = Bytes::make(32, b'\x33')
  let zero = Bytes::make(32, b'\x00')
  let three = @meta.merkle_root_v2([leaf_a, leaf_b, leaf_c])
  let padded = @meta.merkle_root_v2([leaf_a, leaf_b, leaf_c, zero])
  assert_eq(three, padded)
  assert_true(root != padded)
}

///|
test "showcase: peer wire handshake 68 bytes, ut_pex roundtrip, rarest first" {
  let info_hash = Bytes::make(20, b'\x42')
  let peer_id = @utf8.encode("-MB0001-012345678901")
  let handshake = @wire.Handshake::new(info_hash, peer_id)
  let encoded = handshake.encode()
  assert_eq(encoded.length(), 68)
  let decoded = @wire.Handshake::decode(encoded[:])
  assert_true(decoded.supports_extensions())
  assert_true(decoded.supports_dht())
  assert_eq(decoded.info_hash, info_hash)
  let p1 = @moonip.AddrPort::parse("203.0.113.1:6881")
  let p2 = @moonip.AddrPort::parse("203.0.113.2:51413")
  let p3 = @moonip.AddrPort::parse("198.51.100.4:6889")
  let pex = @wire.encode_ut_pex([p1, p2], [p3])
  let (added, dropped) = @wire.decode_ut_pex(pex[:])
  assert_eq(added, [p1, p2])
  assert_eq(dropped, [p3])
  let have = @wire.Bitfield::new(8)
  have.set(0)
  have.set(4)
  let peer_a = @wire.Bitfield::new(8)
  peer_a.set(0)
  peer_a.set(1)
  peer_a.set(2)
  peer_a.set(3)
  let peer_b = @wire.Bitfield::new(8)
  peer_b.set(1)
  peer_b.set(2)
  let peer_c = @wire.Bitfield::new(8)
  peer_c.set(1)
  assert_eq(@wire.pick_rarest_piece(have, [peer_a, peer_b, peer_c]), Some(3))
}

///|
test "showcase: utp handshake reaches connected and ledbat yields on delay" {
  let client = @utp.UtpConn::new(100)
  let server = @utp.UtpConn::new(200)
  let syn = client.make_syn(1000U)
  let syn_ack = server.on_packet(syn, 1200U).unwrap()
  let _ = client.on_packet(syn_ack, 1500U)
  assert_eq(client.state, @utp.ConnState::Connected)
  let controller = @utp.LedbatController::new(initial_cwnd=10000L)
  let base = controller.on_ack(20_000L, 1500L)
  assert_true(base > 10000L)
  let delayed = controller.on_ack(220_000L, 1500L)
  assert_true(delayed < base)
  assert_eq(controller.on_timeout(), controller.min_cwnd)
}

///|
test "showcase: bep-42 official vector and roundtrip verification" {
  let ip = @moonip.Addr::parse("124.31.75.21")
  let node_id = @dht.generate_node_id(ip, b'\x01')
  assert_true(@dht.verify_node_id(node_id, ip))
  assert_eq(node_id.hex()[:5], "5fbfb")
  assert_eq(node_id.bytes[2].to_int() & 0xf8, 0xb8)
  let wrong_ip = @moonip.Addr::parse("21.75.31.124")
  assert_false(@dht.verify_node_id(node_id, wrong_ip))
}
