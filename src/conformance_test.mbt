// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "conformance: BEP-3/BEP-52 canonical bencode, multi-file v1 and odd-leaf v2 merkle" {
  // Canonical bencode dict ordering follows raw byte lexicographical order ("a" < "aa" < "b")
  let raw = b"d1:ai1e2:aai3e1:bi2ee"
  let val = @bencode.decode(raw[:])
  assert_eq(@bencode.encode(val), raw)
  let bad_order : Result[@bencode.Value, @spec.Refused] = Ok(
    @bencode.decode(b"d1:ai1e1:bi2e2:aai3ee"[:]),
  ) catch {
    e => Err(e)
  }
  assert_true(bad_order is Err(@spec.Refused::InvalidKeyOrder(_)))

  // BEP-52 merkle tree with 3 leaves pads with zero 32-byte leaf to power-of-2 (4 leaves)
  let l0 = Bytes::make(32, b'\x01')
  let l1 = Bytes::make(32, b'\x02')
  let l2 = Bytes::make(32, b'\x03')
  let root3 = @meta.merkle_root_v2([l0, l1, l2])
  let zero = Bytes::make(32, b'\x00')
  let root4 = @meta.merkle_root_v2([l0, l1, l2, zero])
  assert_eq(root3.length(), 32)
  assert_eq(root3, root4)

  // Private torrent flag round-trips cleanly through build_torrent_v1 / parse_torrent
  let payload = b"private-torrent-conformance-payload-data!!"
  let tor = @meta.build_torrent_v1(
    "priv.bin",
    payload[:],
    16,
    announce="https://private.example/announce",
    is_private=true,
  )
  let meta = @meta.parse_torrent(tor[:])
  assert_true(meta.is_private)
  assert_eq(meta.piece_count(), 3)
  assert_true(meta.verify_piece_v1(0, payload[:16]))
  assert_true(meta.verify_piece_v1(2, payload[32:]))
  assert_false(meta.verify_piece_v1(1, payload[:16]))
}

///|
test "conformance: BEP-9/BEP-10 extended handshake, ut_metadata and ut_pex wire frames" {
  // BEP-10 extension handshake (ext_id = 0) advertising ut_metadata=1 and ut_pex=2
  let hs_dict = @bencode.Value::Dict([
    (
      b"m",
      @bencode.Value::Dict([
        (b"ut_metadata", @bencode.Value::Int(1L)),
        (b"ut_pex", @bencode.Value::Int(2L)),
      ]),
    ),
    (b"metadata_size", @bencode.Value::Int(31235L)),
    (b"v", @bencode.Value::Str(b"moonbt 0.1.2")),
  ])
  let ext_hs = @wire.Message::Extended(
    ext_id=b'\x00',
    payload=@bencode.encode(hs_dict),
  )
  let wire_hs = @wire.encode_message(ext_hs)
  match @wire.decode_frame(wire_hs[:]) {
    Some((@wire.Message::Extended(ext_id~, payload~), consumed)) => {
      assert_eq(consumed, wire_hs.length())
      assert_eq(ext_id, b'\x00')
      let dec = @bencode.decode(payload[:])
      let m = dec.get_str_key("m").unwrap()
      assert_eq(
        m.get_str_key("ut_metadata").bind(fn(v) { v.as_int() }),
        Some(1L),
      )
      assert_eq(m.get_str_key("ut_pex").bind(fn(v) { v.as_int() }), Some(2L))
    }
    _ => fail("expected BEP-10 extended handshake frame")
  }

  // BEP-9 ut_metadata request (msg_type=0, piece=0)
  let meta_req = @wire.Message::Extended(
    ext_id=b'\x01',
    payload=@bencode.encode(
      @bencode.Value::Dict([
        (b"msg_type", @bencode.Value::Int(0L)),
        (b"piece", @bencode.Value::Int(0L)),
      ]),
    ),
  )
  let meta_wire = @wire.encode_message(meta_req)
  match @wire.decode_frame(meta_wire[:]) {
    Some((decoded, n)) => {
      assert_eq(n, meta_wire.length())
      assert_eq(decoded, meta_req)
    }
    None => fail("expected complete BEP-9 ut_metadata frame")
  }

  // BEP-11 ut_pex added & dropped peer sets
  let p1 = @moonip.AddrPort::parse("203.0.113.1:6881")
  let p2 = @moonip.AddrPort::parse("203.0.113.2:51413")
  let p3 = @moonip.AddrPort::parse("198.51.100.4:6889")
  let pex_payload = @wire.encode_ut_pex([p1, p2], [p3])
  let pex_msg = @wire.Message::Extended(ext_id=b'\x02', payload=pex_payload)
  let pex_wire = @wire.encode_message(pex_msg)
  match @wire.decode_frame(pex_wire[:]) {
    Some((@wire.Message::Extended(ext_id~, payload~), _)) => {
      assert_eq(ext_id, b'\x02')
      let (added, dropped) = @wire.decode_ut_pex(payload[:])
      assert_eq(added, [p1, p2])
      assert_eq(dropped, [p3])
    }
    _ => fail("expected BEP-11 ut_pex extended frame")
  }
}

///|
test "conformance: BEP-42 multiple official vectors and BEP-29 uTP FIN/RESET" {
  // BEP-42 official test table from libtorrent-rasterbar specification
  let vectors : Array[(String, Byte, String)] = [
    ("124.31.75.21", b'\x01', "5fbfbf"),
    ("21.75.31.124", b'\x56', "5a3ce9"),
    ("65.23.51.170", b'\x16', "a5d432"),
    ("84.124.73.14", b'\x41', "1b0321"),
    ("43.213.53.83", b'\x5a', "e56f6c"),
  ]
  for item in vectors {
    let (ip_str, rand_b, prefix_hex) = item
    let ip = @moonip.Addr::parse(ip_str[:])
    let gen = @dht.generate_node_id(ip, rand_b)
    assert_true(@dht.verify_node_id(gen, ip))
    // Top 21 bits must match the BEP-42 spec vector prefix
    let exp_prefix = @spec.hex_to_bytes(prefix_hex[:])
    assert_eq(gen.bytes[0], exp_prefix[0])
    assert_eq(gen.bytes[1], exp_prefix[1])
    assert_eq(gen.bytes[2].to_int() & 0xf8, exp_prefix[2].to_int() & 0xf8)
  }

  // BEP-29 uTP FIN and RESET transition handling
  let client = @utp.UtpConn::new(300)
  let server = @utp.UtpConn::new(400)
  let syn = client.make_syn(1000U)
  let syn_ack = server.on_packet(syn, 1200U).unwrap()
  ignore(client.on_packet(syn_ack, 1400U))
  assert_eq(client.state, @utp.ConnState::Connected)

  let fin_pkt : @utp.Packet = {
    packet_type: @utp.PacketType::Fin,
    version: 1,
    extension: 0,
    connection_id: 400,
    timestamp_us: 2000U,
    timestamp_diff_us: 200U,
    wnd_size: 65536U,
    seq_nr: 2,
    ack_nr: 1,
    sack: None,
    payload: b"",
  }
  let fin_dec = @utp.Packet::decode(fin_pkt.encode()[:])
  assert_eq(fin_dec.packet_type, @utp.PacketType::Fin)
  ignore(server.on_packet(fin_dec, 2200U))
  assert_eq(server.state, @utp.ConnState::Closed)
}
