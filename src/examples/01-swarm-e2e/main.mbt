///|
fn main {
  let sample = b"moonbt-difftest-sample-payload-2026"
  let torrent_raw = @meta.build_torrent_v1(
    "sample.bin",
    sample[:],
    16,
    announce="udp://tracker.example:6969/announce",
  ) catch {
    e => {
      println("ERR:\{e}")
      return
    }
  }
  let meta = @meta.parse_torrent(torrent_raw[:]) catch {
    e => {
      println("ERR:\{e}")
      return
    }
  }
  let ih_hex = meta.info_hash.hex()
  let magnet = "magnet:?xt=urn:btih:\{ih_hex}&dn=sample.bin&tr=udp%3A%2F%2Ftracker.example%3A6969%2Fannounce"
  let parsed_mag = @meta.parse_magnet(magnet) catch {
    e => {
      println("ERR:\{e}")
      return
    }
  }
  let ip4 = @moonip.Addr::parse("124.31.75.21") catch {
    e => {
      println("ERR:\{e}")
      return
    }
  }
  let bep42_id = @dht.generate_node_id(ip4, b'\x01')
  let bep42_ok = @dht.verify_node_id(bep42_id, ip4)
  let udp_conn_req = @tracker.encode_udp_connect_req(0x11223344U)
  let bencode_canonical = @bencode.encode(
    @bencode.Value::Dict([
      (b"b", @bencode.Value::Int(2L)),
      (b"a", @bencode.Value::Str(b"ok")),
    ]),
  )
  let peer_id = @utf8.encode("-MB0001-012345678901")
  let hs = @wire.Handshake::new(meta.info_hash.trunc_20(), peer_id) catch {
    e => {
      println("ERR:\{e}")
      return
    }
  }
  let hs_bytes = hs.encode()
  let c = @utp.UtpConn::new(100)
  let s = @utp.UtpConn::new(200)
  let syn = c.make_syn(1000U)
  let syn_ack = s.on_packet(syn, 1200U).unwrap()
  let _ = c.on_packet(syn_ack, 1500U)
  let cc = @utp.LedbatController::new(initial_cwnd=10000L)
  let cwnd_after = cc.on_ack(20_000L, 1500L)
  let piece0_ok = meta.verify_piece_v1(0, sample[:16])
  let piece_bad_ok = meta.verify_piece_v1(0, b"0123456789abcdef")
  let leaf0 = Bytes::make(32, b'\x11')
  let leaf1 = Bytes::make(32, b'\x22')
  let merkle_root = @meta.merkle_root_v2([leaf0, leaf1]) catch {
    e => {
      println("ERR:\{e}")
      return
    }
  }
  let utp_pkt : @utp.Packet = {
    packet_type: @utp.PacketType::Data,
    version: 1,
    extension: 0,
    connection_id: 200,
    timestamp_us: 3000U,
    timestamp_diff_us: 500U,
    wnd_size: 65536U,
    seq_nr: 2,
    ack_nr: 1,
    sack: Some(b"\x01\x00\x00\x00"),
    payload: b"ok",
  }
  let utp_wire = utp_pkt.encode()
  println("info_hash=\{ih_hex}")
  println("magnet_hash=\{parsed_mag.info_hash.hex()}")
  println("piece_count=\{meta.piece_count()}")
  println("piece0_ok=\{piece0_ok}")
  println("piece_bad_ok=\{piece_bad_ok}")
  println("bep42_id=\{bep42_id.hex()}")
  println("bep42_ok=\{bep42_ok}")
  println("bencode_hex=\{@spec.bytes_to_hex(bencode_canonical[:])}")
  println("udp_conn_hex=\{@spec.bytes_to_hex(udp_conn_req[:])}")
  println("handshake_len=\{hs_bytes.length()}")
  println("utp_connected=\{c.state == @utp.ConnState::Connected}")
  println("utp_wire_hex=\{@spec.bytes_to_hex(utp_wire[:])}")
  println("ledbat_cwnd=\{cwnd_after}")
  println("merkle_v2_hex=\{@spec.bytes_to_hex(merkle_root[:])}")
}
