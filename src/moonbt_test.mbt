///|
test "bencode strict decode and canonical encode" {
  let raw = b"d3:bar4:spam3:fooi42ee"
  let v = @bencode.decode(raw[:])
  assert_eq(@bencode.encode(v), raw)
  assert_eq(v.get_str_key("foo").bind(fn(x) { x.as_int() }), Some(42L))
  assert_eq(v.get_str_key("bar").bind(fn(x) { x.as_string() }), Some("spam"))
  // Reject leading zero
  let bad1 : Result[@bencode.Value, @spec.Refused] = Ok(
    @bencode.decode(b"i03e"[:]),
  ) catch {
    e => Err(e)
  }
  assert_true(bad1 is Err(_))
  // Reject negative zero
  let bad2 : Result[@bencode.Value, @spec.Refused] = Ok(
    @bencode.decode(b"i-0e"[:]),
  ) catch {
    e => Err(e)
  }
  assert_true(bad2 is Err(_))
  // Reject unsorted dictionary keys
  let bad3 : Result[@bencode.Value, @spec.Refused] = Ok(
    @bencode.decode(b"d1:bi1e1:ai2ee"[:]),
  ) catch {
    e => Err(e)
  }
  assert_true(bad3 is Err(@spec.Refused::InvalidKeyOrder(_)))
  // Reject trailing garbage
  let bad4 : Result[@bencode.Value, @spec.Refused] = Ok(
    @bencode.decode(b"i1ex"[:]),
  ) catch {
    e => Err(e)
  }
  assert_true(bad4 is Err(_))
}

///|
test "torrent v1 build, parse, and piece SHA-1 verification" {
  let payload = b"hello moonbt torrent payload!!"
  let raw = @meta.build_torrent_v1(
    "hello.bin",
    payload[:],
    16,
    announce="udp://tracker.example:6969/announce",
  )
  let t = @meta.parse_torrent(raw[:])
  assert_eq(t.name, "hello.bin")
  assert_eq(t.piece_count(), 2)
  assert_eq(t.total_length, payload.length().to_int64())
  assert_true(t.verify_piece_v1(0, payload[:16]))
  assert_true(t.verify_piece_v1(1, payload[16:]))
  assert_false(t.verify_piece_v1(0, b"corrupted_piece!"))
}

///|
test "torrent v2 BEP-52 merkle root and file tree parsing" {
  let leaf0 = Bytes::make(32, b'\x11')
  let leaf1 = Bytes::make(32, b'\x22')
  let root = @meta.merkle_root_v2([leaf0, leaf1])
  assert_eq(root.length(), 32)
  let info = @bencode.Value::Dict([
    (
      b"file tree",
      @bencode.Value::Dict([
        (
          b"dir",
          @bencode.Value::Dict([
            (
              b"a.bin",
              @bencode.Value::Dict([
                (
                  b"",
                  @bencode.Value::Dict([
                    (b"length", @bencode.Value::Int(1024L)),
                    (b"pieces root", @bencode.Value::Str(root)),
                  ]),
                ),
              ]),
            ),
          ]),
        ),
      ]),
    ),
    (b"meta version", @bencode.Value::Int(2L)),
    (b"name", @bencode.Value::Str(b"v2test")),
    (b"piece length", @bencode.Value::Int(16384L)),
  ])
  let doc = @bencode.encode(@bencode.Value::Dict([(b"info", info)]))
  let t = @meta.parse_torrent(doc[:])
  assert_true(t.info_hash is @spec.InfoHash::V2(_))
  assert_eq(t.info_hash.trunc_20().length(), 20)
  assert_eq(t.files.length(), 1)
  assert_eq(t.total_length, 1024L)
}

///|
test "magnet URI roundtrip via moonurl" {
  let uri = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=moon%20test&tr=http%3A%2F%2Ftracker.example%2Fann"
  let m = @meta.parse_magnet(uri)
  assert_eq(m.info_hash.hex(), "0123456789abcdef0123456789abcdef01234567")
  assert_eq(m.display_name, Some("moon test"))
  assert_eq(m.trackers, ["http://tracker.example/ann"])
  let formatted = m.to_string()
  let m2 = @meta.parse_magnet(formatted)
  assert_eq(m2.info_hash, m.info_hash)
  assert_eq(m2.display_name, m.display_name)
}

///|
test "BEP-42 official vector 124.31.75.21 rand 1 -> 5fbfb8/5fbfbf" {
  let ip = @moonip.Addr::parse("124.31.75.21")
  let nid = @dht.generate_node_id(ip, b'\x01')
  assert_true(nid.hex().has_prefix("5fbfb9"))
  assert_true(@dht.verify_node_id(nid, ip))
  let official = @dht.NodeId::from_bytes(
    @spec.hex_to_bytes("5fbfbff10c5d6a4ec8a88e4c6ab4c28b95eee401"),
  )
  assert_true(@dht.verify_node_id(official, ip))
  let bad_bytes = Bytes::make(20, b'\xaa')
  let bad_id = @dht.NodeId::from_bytes(bad_bytes)
  assert_false(@dht.verify_node_id(bad_id, ip))
}

///|
test "DHT routing table and KRPC codec" {
  let self_id = @dht.NodeId::from_bytes(Bytes::make(20, b'\x00'))
  let table = @dht.RoutingTable::new(self_id)
  let b1 = Array::make(20, b'\x00')
  b1[19] = b'\x01'
  let n1 = @dht.NodeId::from_bytes(Bytes::from_array(b1))
  let ep = @moonip.AddrPort::parse("203.0.113.10:6881")
  assert_true(table.upsert({ id: n1, addr: ep, }))
  assert_eq(table.len(), 1)
  let closest = table.closest(n1, 4)
  assert_eq(closest.length(), 1)
  let pkt = @dht.encode_krpc_nodes_resp(b"aa", self_id, closest)
  match @dht.decode_krpc(pkt[:]) {
    @dht.KrpcMessage::Response(tx_id~, body~) => {
      assert_eq(tx_id, b"aa")
      let nodes_raw = body
        .get_str_key("nodes")
        .bind(fn(v) { v.as_bytes() })
        .unwrap()
      let nodes = @dht.decode_compact_nodes_v4(nodes_raw[:])
      assert_eq(nodes.length(), 1)
      assert_eq(nodes[0].addr, ep)
    }
    _ => fail("expected KRPC response")
  }
}

///|
test "HTTP and UDP BEP-15 tracker codecs" {
  let ih = Bytes::make(20, b'\xab')
  let pid = Bytes::make(20, b'\xcd')
  let req : @tracker.AnnounceReq = {
    info_hash: ih,
    peer_id: pid,
    port: 6881,
    uploaded: 0L,
    downloaded: 0L,
    left: 1024L,
    event: @tracker.Event::Started,
    compact: true,
    numwant: 50,
    key: 42U,
  }
  let q = @tracker.build_http_announce_query(req)
  assert_true(q.contains("event=started"))
  assert_true(q.contains("compact=1"))
  let c_req = @tracker.encode_udp_connect_req(0x12345678U)
  assert_eq(c_req.length(), 16)
  let a_req = @tracker.encode_udp_announce_req(0x0102030405060708UL, 7U, req)
  assert_eq(a_req.length(), 98)
  let peer = @moonip.AddrPort::parse("198.51.100.7:51413")
  let resp_raw = @bencode.encode(
    @bencode.Value::Dict([
      (b"complete", @bencode.Value::Int(12L)),
      (b"incomplete", @bencode.Value::Int(3L)),
      (b"interval", @bencode.Value::Int(1800L)),
      (b"peers", @bencode.Value::Str(@tracker.encode_compact_v4([peer]))),
    ]),
  )
  let resp = @tracker.parse_http_announce_response(resp_raw[:])
  assert_eq(resp.complete, 12)
  assert_eq(resp.peers, [peer])
}

///|
test "peer wire handshake, framing, PEX, and rarest-first session" {
  let ih = Bytes::make(20, b'\x42')
  let pid = @utf8.encode("-MB0001-012345678901")
  let hs = @wire.Handshake::new(ih, pid)
  let hs_raw = hs.encode()
  assert_eq(hs_raw.length(), 68)
  let hs2 = @wire.Handshake::decode(hs_raw[:])
  assert_true(hs2.supports_extensions())
  assert_true(hs2.supports_dht())
  assert_eq(hs2.info_hash, ih)
  let msg = @wire.Message::Piece(index=1, begin=0, block=b"data")
  let frame = @wire.encode_message(msg)
  match @wire.decode_frame(frame[:]) {
    Some((decoded, consumed)) => {
      assert_eq(consumed, frame.length())
      assert_eq(decoded, msg)
    }
    None => fail("expected complete frame")
  }
  let p = @moonip.AddrPort::parse("192.0.2.9:6881")
  let pex = @wire.encode_ut_pex([p], [])
  let (added, dropped) = @wire.decode_ut_pex(pex[:])
  assert_eq(added, [p])
  assert_eq(dropped.length(), 0)
  let local_bf = @wire.Bitfield::new(3)
  local_bf.set(0)
  let peer_a = @wire.Bitfield::new(3)
  peer_a.set(1)
  peer_a.set(2)
  let peer_b = @wire.Bitfield::new(3)
  peer_b.set(1)
  assert_eq(@wire.pick_rarest_piece(local_bf, [peer_a, peer_b]), Some(2))
  let sess = @wire.PeerSession::new(3)
  sess.apply(@wire.Message::Unchoke)
  assert_false(sess.peer_choking)
  sess.apply(msg)
  assert_eq(sess.downloaded, 4L)
}

///|
test "BEP-29 uTP handshake, SACK extension, and LEDBAT cwnd" {
  let c = @utp.UtpConn::new(100)
  let s = @utp.UtpConn::new(200)
  let syn = c.make_syn(1000U)
  let syn_wire = syn.encode()
  let syn_dec = @utp.Packet::decode(syn_wire[:])
  assert_eq(syn_dec.packet_type, @utp.PacketType::Syn)
  let syn_ack = s.on_packet(syn_dec, 1500U).unwrap()
  let _ = c.on_packet(syn_ack, 2000U)
  assert_eq(c.state, @utp.ConnState::Connected)
  let data_pkt : @utp.Packet = {
    packet_type: @utp.PacketType::Data,
    version: 1,
    extension: 1,
    connection_id: 200,
    timestamp_us: 3000U,
    timestamp_diff_us: 500U,
    wnd_size: 65536U,
    seq_nr: 2,
    ack_nr: 1,
    sack: Some(b"\x01\x00\x00\x00"),
    payload: b"hello-utp",
  }
  let dec = @utp.Packet::decode(data_pkt.encode()[:])
  assert_eq(dec.sack, Some(b"\x01\x00\x00\x00"))
  assert_eq(dec.payload, b"hello-utp")
  let ack = s.on_packet(dec, 3400U).unwrap()
  assert_eq(s.state, @utp.ConnState::Connected)
  assert_eq(ack.ack_nr, 2)
  let cc = @utp.LedbatController::new(initial_cwnd=10000L)
  let c1 = cc.on_ack(20_000L, 1500L)
  assert_true(c1 > 10000L)
  let c2 = cc.on_ack(220_000L, 1500L)
  assert_true(c2 < c1)
  assert_eq(cc.on_timeout(), cc.min_cwnd)
}

///|
test "facade re-exports compile cleanly" {
  let st = @moonbt.MemPieceStore::new(2)
  assert_eq(
    @moonbt.hex_to_bytes(@moonbt.bytes_to_hex(b"\xde\xad\xbe\xef")),
    b"\xde\xad\xbe\xef",
  )
  assert_eq(@moonbt.PieceStore::piece_count(st), 2)
}

///|
test "moonhttp tracker wire framing and moonnet VfsPieceStore" {
  let ih = Bytes::make(20, b'\x11')
  let pid = Bytes::make(20, b'\x22')
  let req : @tracker.AnnounceReq = {
    info_hash: ih,
    peer_id: pid,
    port: 6881,
    uploaded: 0L,
    downloaded: 0L,
    left: 512L,
    event: @tracker.Event::Started,
    compact: true,
    numwant: 30,
    key: 9U,
  }
  let raw_req = @tracker.encode_http_announce_request(
    "tracker.example", "/announce", req,
  )
  let (parsed_req, _) = @http1.request(raw_req[:])
  assert_eq(parsed_req.verb, "GET")
  assert_true(parsed_req.target.has_prefix("/announce?info_hash="))
  assert_true(parsed_req.target.contains("event=started"))

  let peer = @moonip.AddrPort::parse("198.51.100.9:51413")
  let body = @bencode.encode(
    @bencode.Value::Dict([
      (b"complete", @bencode.Value::Int(7L)),
      (b"incomplete", @bencode.Value::Int(2L)),
      (b"interval", @bencode.Value::Int(900L)),
      (b"peers", @bencode.Value::Str(@tracker.encode_compact_v4([peer]))),
    ]),
  )
  // Content-Length 200 response
  let head = "HTTP/1.1 200 OK\r\nContent-Length: \{body.length()}\r\nConnection: close\r\n\r\n"
  let buf_cl = Buffer()
  buf_cl.write_bytesview(@utf8.encode(head)[:])
  buf_cl.write_bytesview(body[:])
  let resp_cl = @tracker.decode_http_announce_wire(buf_cl.to_bytes()[:])
  assert_eq(resp_cl.complete, 7)
  assert_eq(resp_cl.peers, [peer])

  // Chunked 200 response
  let buf_ch = Buffer()
  buf_ch.write_bytesview(
    @utf8.encode(
      "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
    )[:],
  )
  buf_ch.write_bytesview(@http1.chunk(body[:12])[:])
  buf_ch.write_bytesview(@http1.chunk(body[12:])[:])
  buf_ch.write_bytesview(@http1.last_chunk()[:])
  let resp_ch = @tracker.decode_http_announce_wire(buf_ch.to_bytes()[:])
  assert_eq(resp_ch.interval, 900)
  assert_eq(resp_ch.peers, [peer])

  // Non-200 status refused
  let err_wire = @utf8.encode(
    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
  )
  let err_res : Result[@tracker.AnnounceResp, @spec.Refused] = Ok(
    @tracker.decode_http_announce_wire(err_wire[:]),
  ) catch {
    e => Err(e)
  }
  assert_true(err_res is Err(@spec.Refused::BadState(_)))

  // VfsPieceStore over @vfs.MemFs
  let fs = @vfs.MemFs::new()
  let store = @spec.VfsPieceStore::new(fs, "/pieces", 3)
  assert_eq(@spec.PieceStore::piece_count(store), 3)
  assert_false(@spec.PieceStore::has_piece(store, 0))
  assert_eq(@spec.PieceStore::read_piece(store, 0), None)
  @spec.PieceStore::write_piece(store, 1, b"chunk-one")
  assert_true(@spec.PieceStore::has_piece(store, 1))
  assert_eq(@spec.PieceStore::read_piece(store, 1), Some(b"chunk-one"))
  let oob : Result[Unit, @spec.Refused] = Ok(
    @spec.PieceStore::write_piece(store, 5, b"x"),
  ) catch {
    e => Err(e)
  }
  assert_true(oob is Err(@spec.Refused::OutOfBounds(_)))

  // @moonnet/spec peer host & tracker request helpers
  assert_true(@moonbt.is_peer_ip_literal("198.51.100.9"))
  assert_false(@moonbt.is_peer_ip_literal("tracker.example"))
  assert_true(@moonbt.parse_peer_host("198.51.100.9") is Some(_))
  let nreq = @moonbt.build_tracker_net_request("/announce", "tracker.example")
  assert_eq(nreq.verb, "GET")
  assert_eq(nreq.field("Host"), Some("tracker.example"))
}
