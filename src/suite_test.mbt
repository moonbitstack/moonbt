///|
test "BT05: moonknob config resolve, ErrorClassified, and multi-file VfsPieceStore" {
  let cfg = @spec.BtConfig::resolve(max_peers=128, max_in_flight=32)
  assert_eq(cfg.max_peers, 128)
  assert_eq(cfg.max_in_flight, 32)
  assert_eq(cfg.block_size, 16384)
  assert_eq(
    @moonward.ErrorClassified::error_class(@spec.Refused::InvalidKeyOrder(at=1)),
    @moonward.ErrorClass::Refused,
  )
  assert_eq(
    @moonward.ErrorClassified::error_class(
      @spec.Refused::LimitExceeded(limit=10, got=11),
    ),
    @moonward.ErrorClass::Exceeded,
  )
  assert_eq(
    @moonward.ErrorClassified::error_class(@spec.Refused::BadState("boom")),
    @moonward.ErrorClass::Broken,
  )

  // Multi-file VFS mapping spanning 4 files including an empty file
  let fs = @vfs.MemFs::new()
  let store = @spec.VfsPieceStore::multi(fs, "/tor", 10L, [
    ("a.bin", 4L),
    ("empty.bin", 0L),
    ("sub/b.bin", 5L),
    ("c.bin", 7L),
  ])
  assert_eq(@spec.PieceStore::piece_count(store), 2)
  @spec.PieceStore::write_piece(store, 0, b"0123456789")
  @spec.PieceStore::write_piece(store, 1, b"abcdef")
  assert_eq(@spec.PieceStore::read_piece(store, 0), Some(b"0123456789"))
  assert_eq(@spec.PieceStore::read_piece(store, 1), Some(b"abcdef"))
  assert_eq(store.read_block(0, 2, 5), Some(b"23456"))
  store.write_block(0, 3, b"XYZ")
  assert_eq(@spec.PieceStore::read_piece(store, 0), Some(b"012XYZ6789"))
}

///|
test "BT06 & BT07: BEP-47 pad filter, BEP-53 magnet so=, BEP-52 v2 & hybrid merkle" {
  // BEP-53 selective file range roundtrip
  let ranges = @meta.parse_select_only("0-2,5")
  assert_eq(ranges.length(), 2)
  assert_eq(@meta.format_select_only(ranges), "0-2,5")
  let uri = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&so=0-2,5"
  let m = @meta.parse_magnet(uri)
  assert_true(m.selects_file(1))
  assert_true(m.selects_file(5))
  assert_false(m.selects_file(4))
  assert_true(m.to_string().contains("so=0-2,5"))

  // BEP-52 v2 and hybrid torrent build, parse, and uncle audit path verification
  let data = Bytes::make(40000, b'\x5a')
  let v2_raw = @meta.build_torrent_v2("video.bin", data[:], piece_length=16384)
  let v2 = @meta.parse_torrent(v2_raw[:])
  assert_true(v2.info_hash is @spec.InfoHash::V2(_))
  assert_eq(v2.total_length, 40000L)
  assert_eq(v2.piece_layers.length(), 1)
  let root = v2.files[0].pieces_root.unwrap()
  let leaves = @meta.leaf_hashes_v2(data[:])
  assert_eq(leaves.length(), 3)
  let merkle_root = @meta.merkle_root_v2(leaves)
  assert_eq(merkle_root, root)
  let path = @meta.audit_path_v2(leaves, 2)
  assert_true(@meta.verify_leaf_v2(root, leaves[2], 2, path))
  assert_false(@meta.verify_leaf_v2(root, Bytes::make(32, b'\x00'), 2, path))
  assert_true(@meta.verify_piece_v2(root, data[:]))
  assert_false(@meta.verify_piece_v2(root, b"corrupt"))

  let hyb_raw = @meta.build_torrent_hybrid(
    "both.bin",
    data[:],
    piece_length=16384,
  )
  let hyb = @meta.parse_torrent(hyb_raw[:])
  assert_true(hyb.info_hash is @spec.InfoHash::Hybrid(_, _))
  assert_eq(hyb.piece_count(), 3)
  assert_true(hyb.verify_piece_v1(0, data[:16384]))
}

///|
test "BT08 & BT09: wire pipeline, uTP drift filter, SACK OOO reassembly, fast retransmit" {
  let sess = @wire.PeerSession::new(8, max_in_flight=4)
  assert_false(sess.can_request())
  sess.apply(@wire.Message::Unchoke, now_ms=100L)
  assert_true(sess.enqueue_request(0, 0, 16384, 100L))
  assert_false(sess.enqueue_request(0, 0, 16384, 100L)) // duplicate blocked
  assert_true(sess.enqueue_request(0, 16384, 16384, 150L))
  sess.apply(
    @wire.Message::Piece(index=0, begin=0, block=Bytes::make(16, b'\x01')),
    now_ms=200L,
  )
  assert_eq(sess.in_flight.length(), 1)
  let expired = sess.reap_timed_out(5_200L, 5_000L)
  assert_eq(expired.length(), 1)
  assert_true(sess.tune_pipeline(10_000_000L, 100L) > 16)

  // Bitfield subscript alias
  let bf = @wire.Bitfield::new(4)
  bf.set(2)
  assert_true(bf[2])
  assert_false(bf[1])

  // uTP LEDBAT 2-minute baseline drift compensation
  let cc = @utp.LedbatController::new(initial_cwnd=10000L)
  ignore(cc.on_ack(10_000L, 1500L, now_us=1_000_000L))
  assert_eq(cc.base_delay_us, 10_000L)
  // After > 2 minutes, old low sample expires
  ignore(cc.on_ack(25_000L, 1500L, now_us=130_000_000L))
  assert_eq(cc.base_delay_us, 25_000L)

  // uTP out-of-order SACK reassembly
  let server = @utp.UtpConn::new(200)
  let syn : @utp.Packet = {
    packet_type: @utp.PacketType::Syn,
    version: 1,
    extension: 0,
    connection_id: 200,
    timestamp_us: 100U,
    timestamp_diff_us: 0U,
    wnd_size: 65536U,
    seq_nr: 1,
    ack_nr: 0,
    sack: None,
    payload: b"",
  }
  ignore(server.on_packet(syn, 200U))
  // Deliver seq 3 before seq 2
  let p3 : @utp.Packet = {
    ..syn,
    packet_type: @utp.PacketType::Data,
    seq_nr: 3,
    payload: b"B",
  }
  let ack3 = server.on_packet(p3, 300U).unwrap()
  assert_true(ack3.sack is Some(_))
  assert_eq(server.take_delivered().length(), 0)
  let p2 : @utp.Packet = {
    ..syn,
    packet_type: @utp.PacketType::Data,
    seq_nr: 2,
    payload: b"A",
  }
  ignore(server.on_packet(p2, 400U))
  assert_eq(server.take_delivered(), [b"A", b"B"])

  // 3 dup ACKs trigger fast retransmit
  let client = @utp.UtpConn::new(100)
  let csyn = client.make_syn(10U)
  ignore(csyn)
  let syn_ack : @utp.Packet = {
    ..syn,
    packet_type: @utp.PacketType::State,
    seq_nr: 10,
    ack_nr: 1,
  }
  ignore(client.on_packet(syn_ack, 20U))
  for _i = 0; _i < 3; _i = _i + 1 {
    ignore(client.on_packet(syn_ack, 30U))
  }
  assert_true(client.fast_retransmit_needed)
  @spec.SwarmTransport::send_bytes(client, b"ping")
  assert_eq(client.drain_outbox().length(), 1)
}

///|
test "BT10: tracker scrape, BEP-12 tier failover, and BEP-14 LSD" {
  let ih = Bytes::make(20, b'\x33')
  let scrape_url = @tracker.build_http_scrape_url(
    "http://tracker.example/announce",
    [ih],
  ).unwrap()
  assert_true(scrape_url.has_prefix("http://tracker.example/scrape?info_hash="))
  let s_req = @tracker.encode_udp_scrape_req(123UL, 9U, [ih])
  assert_eq(s_req.length(), 36)

  let tiers = @tracker.TrackerTier::new([
    ["http://t1.example/ann", "http://t2.example/ann"],
    ["http://backup.example/ann"],
  ])
  assert_eq(tiers.next_eligible(0L), Some("http://t1.example/ann"))
  ignore(tiers.mark_fail("http://t1.example/ann", 0L))
  assert_eq(tiers.next_eligible(100L), Some("http://t2.example/ann"))
  tiers.mark_ok("http://t2.example/ann", 60_000L)
  assert_eq(tiers.tiers[0][0].url, "http://t2.example/ann")

  let lsd_wire = @tracker.encode_lsd_announce({
    host: @tracker.lsd_multicast_v4,
    port: 6881,
    info_hashes: [ih],
    cookie: Some("moonbt-1"),
  })
  let lsd = @tracker.decode_lsd_announce(lsd_wire[:])
  assert_eq(lsd.port, 6881)
  assert_eq(lsd.info_hashes, [ih])
  assert_eq(lsd.cookie, Some("moonbt-1"))
}

///|
test "BT11 & BT12: DHT token, IPv6 nodes6, BEP-33 bloom, BEP-44 ed25519 store, BEP-51" {
  let ip = @moonip.Addr::parse("203.0.113.5")
  let tk = @dht.TokenKey::new(b"secret-key-bytes")
  let tok = tk.generate(ip, 10L)
  assert_true(tk.verify(ip, tok[:], 10L))
  assert_true(tk.verify(ip, tok[:], 11L))
  assert_false(tk.verify(ip, tok[:], 13L))

  let nid = @dht.NodeId::from_bytes(Bytes::make(20, b'\x11'))
  let ep6 = @moonip.AddrPort::parse("[2001:db8::1]:6881")
  let raw6 = @dht.encode_compact_nodes_v6([{ id: nid, addr: ep6, }])
  assert_eq(raw6.length(), 38)
  let dec6 = @dht.decode_compact_nodes_v6(raw6[:])
  assert_eq(dec6[0].addr, ep6)

  let bloom = @dht.BloomFilter::new()
  bloom.insert_ip(@moonip.Addr::parse("198.51.100.1"))
  bloom.insert_ip(@moonip.Addr::parse("198.51.100.2"))
  bloom.insert_ip(@moonip.Addr::parse("198.51.100.3"))
  assert_true(bloom.estimate() > 1.5 && bloom.estimate() < 5.0)

  // BEP-44 Ed25519 mutable item store + seq rollback + CAS
  let seed = Bytes::make(32, b'\x07')
  let item1 = @dht.sign_mutable_item(
    seed[:],
    @bencode.Value::Str(b"hello"),
    1L,
    salt=b"ns",
  )
  assert_true(@dht.verify_mutable_item(item1))
  let store = @dht.DhtStore::new()
  let target = store.put_mutable(item1)
  assert_eq(store.get_mutable(target[:]), Some(item1))
  // Reject rollback
  let item_old = @dht.sign_mutable_item(
    seed[:],
    @bencode.Value::Str(b"old"),
    1L,
    salt=b"ns",
  )
  let rollback = Ok(store.put_mutable(item_old)) catch { e => Err(e) }
  assert_true(rollback is Err(@spec.Refused::BadState(_)))
  // Allow valid CAS advance
  let item2 = @dht.sign_mutable_item(
    seed[:],
    @bencode.Value::Str(b"world"),
    2L,
    salt=b"ns",
  )
  ignore(store.put_mutable(item2, cas=1L))
  assert_eq(store.get_mutable(target[:]), Some(item2))

  // BEP-51 infohash sampling
  store.record_infohash(Bytes::make(20, b'\xaa'))
  assert_eq(store.sample_infohashes(nid, max_samples=5).length(), 1)
}

///|
test "BT13-BT16: BEP-10/9 metadata, BEP-6 AllowedFast, BEP-52 hash, BEP-55, MSE/PE" {
  // BEP-10 ext handshake
  let ext_msg = @wire.encode_ext_handshake({
    extensions: [("ut_metadata", 1), ("ut_pex", 2)],
    metadata_size: Some(123L),
    client: Some("moonbt"),
    reqq: Some(64),
    your_ip: None,
  })
  match ext_msg {
    @wire.Message::Extended(ext_id=_, payload~) => {
      let hs = @wire.decode_ext_handshake(payload[:])
      assert_eq(hs.ext_id("ut_metadata"), Some(b'\x01'))
      assert_eq(hs.metadata_size, Some(123L))
    }
    _ => fail("expected Extended message")
  }

  // BEP-9 metadata assembly + verification
  let info_raw = @bencode.encode(
    @bencode.Value::Dict([
      (b"length", @bencode.Value::Int(4L)),
      (b"name", @bencode.Value::Str(b"x")),
      (b"piece length", @bencode.Value::Int(16384L)),
      (b"pieces", @bencode.Value::Str(Bytes::make(20, b'\x00'))),
    ]),
  )
  let tor_raw = @bencode.encode(
    @bencode.Value::Dict([(b"info", @bencode.decode(info_raw[:]))]),
  )
  let parsed = @meta.parse_torrent(tor_raw[:])
  let assembler = @wire.MetadataAssembler::new(info_raw.length())
  assert_true(assembler.add_piece(0, info_raw))
  assert_eq(assembler.finish_and_verify(parsed.info_hash), info_raw)

  // BEP-6 Fast Extension + AllowedFast determinism
  let f = @wire.encode_fast(@wire.FastMessage::AllowedFast(7))
  match @wire.decode_fast(f[:]) {
    Some((@wire.FastMessage::AllowedFast(7), _)) => ()
    _ => fail("expected AllowedFast(7)")
  }
  let ip = @moonip.Addr::parse("80.4.4.200")
  let ih = Bytes::make(20, b'\xaa')
  let af = @wire.allowed_fast_set(ip, ih, 1313, set_size=10)
  assert_eq(af.length(), 10)
  for idx in af {
    assert_true(idx >= 0 && idx < 1313)
  }

  // BEP-52 HashRequest roundtrip
  let root = Bytes::make(32, b'\x55')
  let hwire = @wire.encode_hash_msg(
    @wire.HashMsg::HashRequest(
      pieces_root=root,
      base_layer=0,
      index=0,
      length=2,
      proof_layers=1,
    ),
  )
  assert_true(@wire.decode_hash_msg(hwire[:]) is Some(_))

  // BEP-55 ut_holepunch roundtrip
  let hp_addr = @moonip.AddrPort::parse("203.0.113.99:45000")
  let hp_msg = @wire.encode_holepunch(b'\x03', {
    kind: @wire.HolepunchKind::Error,
    addr: hp_addr,
    err: Some(@wire.HolepunchError::NotConnected),
  })
  match hp_msg {
    @wire.Message::Extended(ext_id=_, payload~) => {
      let dec = @wire.decode_holepunch(payload[:])
      assert_eq(dec.kind, @wire.HolepunchKind::Error)
      assert_eq(dec.addr, hp_addr)
      assert_eq(dec.err, Some(@wire.HolepunchError::NotConnected))
    }
    _ => fail("expected holepunch Extended frame")
  }

  // MSE/PE 768-bit DH + RC4-drop1024 stream roundtrip
  let init_priv = Bytes::make(20, b'\x13')
  let resp_priv = Bytes::make(20, b'\x29')
  let (s_init, s_resp) = @wire.mse_pair_streams(
    init_priv[:],
    resp_priv[:],
    ih[:],
  )
  let ct = s_init.encrypt(b"secret-peer-wire-frame")
  assert_true(ct != b"secret-peer-wire-frame")
  assert_eq(s_resp.decrypt(ct[:]), b"secret-peer-wire-frame")
}

///|
test "BT17-BT20: PiecePicker 3-mode, Tit-for-Tat, WebSeed, TorrentEngine, SwarmRunner" {
  // 3-mode PiecePicker: sequential picks head & tail first, endgame fans out cancels
  let picker = @swarm.PiecePicker::new(
    6,
    16384,
    6L * 16384L,
    mode=@swarm.PickMode::Sequential,
  )
  let all = @wire.Bitfield::new(6)
  for i = 0; i < 6; i = i + 1 {
    all.set(i)
  }
  assert_eq(picker.pick_piece(all, [all]), Some(0))
  picker.mark_have(0)
  assert_eq(picker.pick_piece(all, [all]), Some(5)) // tail priority
  picker.mark_have(5)
  picker.seek(3)
  assert_eq(picker.pick_piece(all, [all]), Some(3))

  picker.set_mode(@swarm.PickMode::Endgame)
  let r1 = picker.next_block(1, all, [all]).unwrap()
  let r2 = picker.next_block(2, all, [all]).unwrap()
  assert_eq(r1, r2)
  let cancels = picker.mark_block_received(r1.index, r1.begin, 2)
  assert_eq(cancels, [1])

  // Tit-for-Tat choking + BEP-40 priority symmetry + TokenBucket
  let choker = @swarm.ChokeScheduler::new(regular_slots=1, optimistic_slots=1)
  let unchoked = choker.select_unchoked(
    [
      {
        peer_id: 1,
        interested: true,
        down_bps: 100L,
        up_bps: 0L,
        last_block_ms: 0L,
        is_snubbed: false,
      },
      {
        peer_id: 2,
        interested: true,
        down_bps: 500L,
        up_bps: 0L,
        last_block_ms: 0L,
        is_snubbed: false,
      },
      {
        peer_id: 3,
        interested: true,
        down_bps: 50L,
        up_bps: 0L,
        last_block_ms: 0L,
        is_snubbed: false,
      },
    ],
    10_000L,
  )
  assert_eq(unchoked[0], 2)
  assert_eq(unchoked.length(), 2)
  let pa = @moonip.AddrPort::parse("203.0.113.1:6881")
  let pb = @moonip.AddrPort::parse("198.51.100.2:6881")
  assert_eq(
    @swarm.canonical_peer_priority(pa, pb),
    @swarm.canonical_peer_priority(pb, pa),
  )
  let tb = @swarm.TokenBucket::new(1000L, now_ms=0L)
  assert_true(tb.allow(600L, 0L))
  assert_false(tb.allow(600L, 0L))
  assert_true(tb.allow(600L, 1000L))

  // BEP-19 WebSeed range mapping & corruption blacklist
  let ranges = @swarm.build_range_requests(
    "https://cdn.example/files/",
    0,
    10L,
    16L,
    [
      { path: ["a.bin"], length: 4L, pieces_root: None, is_pad: false, },
      { path: ["b.bin"], length: 12L, pieces_root: None, is_pad: false, },
    ],
  )
  assert_eq(ranges.length(), 2)
  assert_eq(ranges[0].end_inclusive, 3L)
  assert_eq(ranges[1].end_inclusive, 5L)
  let pool = @swarm.WebSeedPool::new(["https://cdn.example/file.bin"])
  let seed = pool.pick_for_piece(0).unwrap()
  seed.blacklist_piece(0)
  assert_true(pool.pick_for_piece(0) is None)

  // TorrentEngine commit_piece & SwarmRunner
  let payload = b"hello-engine-data"
  let raw = @meta.build_torrent_v1("demo.bin", payload[:], 16)
  let meta = @meta.parse_torrent(raw[:])
  let store = @spec.MemPieceStore::new(2)
  let nid = @dht.NodeId::from_bytes(Bytes::make(20, b'\x01'))
  let eng = @swarm.TorrentEngine::new(meta, nid, store)
  assert_false(eng.commit_piece(0, b"bad-piece-bytes!"))
  assert_true(eng.commit_piece(0, payload[:16].to_owned()))
  assert_true(eng.commit_piece(1, payload[16:].to_owned()))
  assert_true(eng.is_complete())
  let runner = @net.SwarmRunner::new(eng)
  assert_true(runner.is_complete())
  assert_false(runner.is_closed())
}
