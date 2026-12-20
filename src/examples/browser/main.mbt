///|
/// Decode a Bencode string strictly and return canonical re-encoded output as JSON.
#export_name("demo_bencode")
pub fn demo_bencode(raw_text : String) -> String {
  let bytes = @utf8.encode(raw_text)
  let val = @bencode.decode(bytes[:], strict=true) catch {
    e => return Json({ "ok": Json(false), "error": Json("\{e}") }).stringify()
  }
  let canon = @bencode.encode(val)
  Json({
    "ok": Json(true),
    "input_len": Json(bytes.length()),
    "canonical": Json(@utf8.decode_lossy(canon[:])),
    "hex": Json(@spec.bytes_to_hex(canon[:])),
  }).stringify()
}

///|
/// Build a canonical v1 torrent from payload text and parse a roundtripped magnet URI.
#export_name("demo_meta")
pub fn demo_meta(
  name : String,
  payload_text : String,
  piece_len : Int32,
) -> String {
  let pl = if piece_len > 0 { piece_len } else { 16 }
  let payload = @utf8.encode(payload_text)
  let torrent = @meta.build_torrent_v1(
    name,
    payload[:],
    pl,
    announce="udp://tracker.example:6969/announce",
  ) catch {
    e => return Json({ "ok": Json(false), "error": Json("\{e}") }).stringify()
  }
  let parsed = @meta.parse_torrent(torrent[:]) catch {
    e => return Json({ "ok": Json(false), "error": Json("\{e}") }).stringify()
  }
  let ih_hex = parsed.info_hash.hex()
  let magnet = "magnet:?xt=urn:btih:\{ih_hex}&dn=\{name}"
  Json({
    "ok": Json(true),
    "name": Json(parsed.name),
    "info_hash": Json(ih_hex),
    "piece_count": Json(parsed.piece_count()),
    "total_bytes": Json(parsed.total_length.to_string()),
    "torrent_bytes": Json(torrent.length()),
    "magnet": Json(magnet),
  }).stringify()
}

///|
/// Generate and verify a BEP-42 CRC32C DHT NodeId for an IPv4/IPv6 address and seed byte.
#export_name("demo_dht_bep42")
pub fn demo_dht_bep42(ip_text : String, rand_byte : Int32) -> String {
  let addr = @moonip.Addr::parse(ip_text) catch {
    e => return Json({ "ok": Json(false), "error": Json("\{e}") }).stringify()
  }
  let r = (rand_byte & 0xff).to_byte()
  let nid = @dht.generate_node_id(addr, r)
  let ok = @dht.verify_node_id(nid, addr)
  let hex = nid.hex()
  Json({
    "ok": Json(true),
    "ip": Json(ip_text),
    "rand": Json(rand_byte & 0x07),
    "node_id": Json(hex),
    "prefix6": Json(hex[:6].to_owned()),
    "bep42_valid": Json(ok),
  }).stringify()
}

///|
/// Run a Sans-I/O peer handshake, BEP-15 UDP connect packet, uTP handshake, and LEDBAT step.
#export_name("demo_swarm_utp")
pub fn demo_swarm_utp(delay_ms : Int32, bytes_acked : Int32) -> String {
  let ih = Bytes::make(20, b'\x42')
  let peer_id = @utf8.encode("-MB0001-012345678901")
  let hs = @wire.Handshake::new(ih, peer_id) catch {
    e => return Json({ "ok": Json(false), "error": Json("\{e}") }).stringify()
  }
  let hs_raw = hs.encode()
  let udp_req = @tracker.encode_udp_connect_req(0x11223344U)
  let c = @utp.UtpConn::new(100)
  let s = @utp.UtpConn::new(200)
  let syn = c.make_syn(1000U)
  let syn_ack = s.on_packet(syn, 1200U).unwrap()
  let _ = c.on_packet(syn_ack, 1500U)
  let cc = @utp.LedbatController::new(initial_cwnd=10000L)
  let base = cc.on_ack(20_000L, 1500L)
  let d_us = (if delay_ms < 0 { 0 } else { delay_ms }).to_int64() * 1000L +
    20_000L
  let ba = (if bytes_acked < 0 { 0 } else { bytes_acked }).to_int64()
  let after = cc.on_ack(d_us, ba)
  Json({
    "ok": Json(true),
    "handshake_len": Json(hs_raw.length()),
    "udp_connect_len": Json(udp_req.length()),
    "utp_state": Json(
      if c.state == @utp.ConnState::Connected {
        "Connected"
      } else {
        "Other"
      },
    ),
    "cwnd_base": Json(base.to_string()),
    "cwnd_after": Json(after.to_string()),
    "target_ms": Json(100),
  }).stringify()
}
