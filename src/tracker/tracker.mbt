///|
/// BEP-15 UDP tracker magic protocol identifier.
pub let udp_protocol_id : UInt64 = 0x41727101980UL

///|
/// Tracker announce lifecycle event (BEP-3 / BEP-15).
#derive(Eq, @debug.Debug)
pub(all) enum Event {
  None
  Completed
  Started
  Stopped
}

///|
/// Convert a tracker event to its BEP-15 integer wire code.
pub fn Event::udp_code(self : Event) -> UInt32 {
  match self {
    None => 0U
    Completed => 1U
    Started => 2U
    Stopped => 3U
  }
}

///|
/// Convert a tracker event to its HTTP query string value.
pub fn Event::http_name(self : Event) -> String? {
  match self {
    None => None
    Completed => Some("completed")
    Started => Some("started")
    Stopped => Some("stopped")
  }
}

///|
/// Announce request parameters shared by HTTP and UDP trackers.
#derive(Eq, @debug.Debug)
pub(all) struct AnnounceReq {
  info_hash : Bytes
  peer_id : Bytes
  port : Int32
  uploaded : Int64
  downloaded : Int64
  left : Int64
  event : Event
  compact : Bool
  numwant : Int32
  key : UInt32
}

///|
/// Parsed announce response from an HTTP or UDP tracker.
#derive(Eq, @debug.Debug)
pub(all) struct AnnounceResp {
  interval : Int32
  complete : Int32
  incomplete : Int32
  peers : Array[@moonip.AddrPort]
  failure_reason : String?
}

///|
/// Encode a list of IPv4 endpoints as compact 6-byte BEP-23 peer records.
pub fn encode_compact_v4(peers : Array[@moonip.AddrPort]) -> Bytes {
  let buf = Buffer()
  for i = 0; i < peers.length(); i = i + 1 {
    let ep = peers[i]
    if ep.addr.is_v4() {
      buf.write_bytesview(ep.addr.encode())
      @fixed.write_u16(buf, ep.port, order=@fixed.Order::Big)
    }
  }
  buf.to_bytes()
}

///|
/// Decode compact 6-byte IPv4 peer records (BEP-23).
pub fn decode_compact_v4(
  raw : BytesView,
) -> Array[@moonip.AddrPort] raise @spec.Refused {
  if raw.length() % 6 != 0 {
    raise @spec.Refused::Malformed(
      at=0,
      detail="compact v4 peers length must be multiple of 6",
    )
  }
  let out : Array[@moonip.AddrPort] = Array(capacity=raw.length() / 6)
  for i = 0; i < raw.length(); i = i + 6 {
    let addr = @moonip.Addr::decode(raw[i:i + 4]) catch {
      e => raise @spec.Refused::Malformed(at=i, detail=e.to_string())
    }
    let port = @fixed.read_u16(raw, at=i + 4, order=@fixed.Order::Big).unwrap_or(
      0,
    )
    let ep = @moonip.AddrPort::new(addr, port) catch {
      e => raise @spec.Refused::Malformed(at=i, detail=e.to_string())
    }
    out.push(ep)
  }
  out
}

///|
/// Decode compact 18-byte IPv6 peer records (BEP-7).
pub fn decode_compact_v6(
  raw : BytesView,
) -> Array[@moonip.AddrPort] raise @spec.Refused {
  if raw.length() % 18 != 0 {
    raise @spec.Refused::Malformed(
      at=0,
      detail="compact v6 peers length must be multiple of 18",
    )
  }
  let out : Array[@moonip.AddrPort] = Array(capacity=raw.length() / 18)
  for i = 0; i < raw.length(); i = i + 18 {
    let addr = @moonip.Addr::decode(raw[i:i + 16]) catch {
      e => raise @spec.Refused::Malformed(at=i, detail=e.to_string())
    }
    let port = @fixed.read_u16(raw, at=i + 16, order=@fixed.Order::Big).unwrap_or(
      0,
    )
    let ep = @moonip.AddrPort::new(addr, port) catch {
      e => raise @spec.Refused::Malformed(at=i, detail=e.to_string())
    }
    out.push(ep)
  }
  out
}

///|
/// Build an HTTP/HTTPS tracker announce query string (BEP-3).
pub fn build_http_announce_query(
  req : AnnounceReq,
) -> String raise @spec.Refused {
  if req.info_hash.length() != 20 || req.peer_id.length() != 20 {
    raise @spec.Refused::InvalidHash("info_hash and peer_id must be 20 bytes")
  }
  let buf = StringBuilder()
  buf.write_string("info_hash=")
  buf.write_string(@moonurl.escape(req.info_hash[:], kind=@moonurl.Kind::Query))
  buf.write_string("&peer_id=")
  buf.write_string(@moonurl.escape(req.peer_id[:], kind=@moonurl.Kind::Query))
  buf.write_string("&port=")
  buf.write_string(req.port.to_string())
  buf.write_string("&uploaded=")
  buf.write_string(req.uploaded.to_string())
  buf.write_string("&downloaded=")
  buf.write_string(req.downloaded.to_string())
  buf.write_string("&left=")
  buf.write_string(req.left.to_string())
  buf.write_string("&compact=")
  buf.write_string(if req.compact { "1" } else { "0" })
  if req.numwant > 0 {
    buf.write_string("&numwant=")
    buf.write_string(req.numwant.to_string())
  }
  match req.event.http_name() {
    Some(ev) => {
      buf.write_string("&event=")
      buf.write_string(ev)
    }
    None => ()
  }
  buf.to_string()
}

///|
/// Parse an HTTP/HTTPS tracker Bencode announce response (supports compact v4/v6 and dict lists).
pub fn parse_http_announce_response(
  raw : BytesView,
) -> AnnounceResp raise @spec.Refused {
  let root = @bencode.decode(raw, strict=false)
  match root.get_str_key("failure reason") {
    Some(fr) =>
      return {
        interval: 0,
        complete: 0,
        incomplete: 0,
        peers: [],
        failure_reason: fr.as_string(),
      }
    None => ()
  }
  let interval = root
    .get_str_key("interval")
    .bind(fn(v) { v.as_int() })
    .unwrap_or(0L)
    .to_int()
  let complete = root
    .get_str_key("complete")
    .bind(fn(v) { v.as_int() })
    .unwrap_or(0L)
    .to_int()
  let incomplete = root
    .get_str_key("incomplete")
    .bind(fn(v) { v.as_int() })
    .unwrap_or(0L)
    .to_int()
  let peers : Array[@moonip.AddrPort] = []
  match root.get_str_key("peers") {
    Some(@bencode.Value::Str(b)) => {
      let decoded = decode_compact_v4(b[:])
      for i = 0; i < decoded.length(); i = i + 1 {
        peers.push(decoded[i])
      }
    }
    Some(@bencode.Value::List(xs)) =>
      for i = 0; i < xs.length(); i = i + 1 {
        let item = xs[i]
        match (item.get_str_key("ip"), item.get_str_key("port")) {
          (Some(ipv), Some(pv)) =>
            match (ipv.as_string(), pv.as_int()) {
              (Some(ip_s), Some(p)) => {
                let addr = @moonip.Addr::parse(ip_s) catch {
                  e =>
                    raise @spec.Refused::Malformed(at=i, detail=e.to_string())
                }
                let ep = @moonip.AddrPort::new(addr, p.to_int()) catch {
                  e =>
                    raise @spec.Refused::Malformed(at=i, detail=e.to_string())
                }
                peers.push(ep)
              }
              _ => ()
            }
          _ => ()
        }
      }
    _ => ()
  }
  match root.get_str_key("peers6") {
    Some(@bencode.Value::Str(b)) => {
      let decoded6 = decode_compact_v6(b[:])
      for i = 0; i < decoded6.length(); i = i + 1 {
        peers.push(decoded6[i])
      }
    }
    _ => ()
  }
  { interval, complete, incomplete, peers, failure_reason: None, }
}

///|
/// Encode a BEP-15 UDP tracker connect request (16 bytes).
pub fn encode_udp_connect_req(tx_id : UInt32) -> Bytes {
  let buf = Buffer(capacity=16)
  @fixed.write_u64(buf, udp_protocol_id, order=@fixed.Order::Big)
  @fixed.write_u32(buf, 0U, order=@fixed.Order::Big)
  @fixed.write_u32(buf, tx_id, order=@fixed.Order::Big)
  buf.to_bytes()
}

///|
/// Decode a BEP-15 UDP tracker connect response (16 bytes), returning `(tx_id, connection_id)`.
pub fn decode_udp_connect_resp(
  raw : BytesView,
) -> (UInt32, UInt64) raise @spec.Refused {
  if raw.length() < 16 {
    raise @spec.Refused::OutOfBounds(offset=0, need=16, avail=raw.length())
  }
  let action = @fixed.read_u32(raw, at=0, order=@fixed.Order::Big).unwrap()
  if action != 0U {
    raise @spec.Refused::Malformed(at=0, detail="expected connect action 0")
  }
  let tx_id = @fixed.read_u32(raw, at=4, order=@fixed.Order::Big).unwrap()
  let conn_id = @fixed.read_u64(raw, at=8, order=@fixed.Order::Big).unwrap()
  (tx_id, conn_id)
}

///|
/// Encode a BEP-15 UDP tracker announce request (98 bytes).
pub fn encode_udp_announce_req(
  conn_id : UInt64,
  tx_id : UInt32,
  req : AnnounceReq,
) -> Bytes raise @spec.Refused {
  if req.info_hash.length() != 20 || req.peer_id.length() != 20 {
    raise @spec.Refused::InvalidHash("info_hash and peer_id must be 20 bytes")
  }
  let buf = Buffer(capacity=98)
  @fixed.write_u64(buf, conn_id, order=@fixed.Order::Big)
  @fixed.write_u32(buf, 1U, order=@fixed.Order::Big)
  @fixed.write_u32(buf, tx_id, order=@fixed.Order::Big)
  buf.write_bytesview(req.info_hash)
  buf.write_bytesview(req.peer_id)
  @fixed.write_i64(buf, req.downloaded, order=@fixed.Order::Big)
  @fixed.write_i64(buf, req.left, order=@fixed.Order::Big)
  @fixed.write_i64(buf, req.uploaded, order=@fixed.Order::Big)
  @fixed.write_u32(buf, req.event.udp_code(), order=@fixed.Order::Big)
  @fixed.write_u32(buf, 0U, order=@fixed.Order::Big)
  @fixed.write_u32(buf, req.key, order=@fixed.Order::Big)
  @fixed.write_i32(buf, req.numwant, order=@fixed.Order::Big)
  @fixed.write_u16(buf, req.port, order=@fixed.Order::Big)
  buf.to_bytes()
}

///|
/// Decode a BEP-15 UDP tracker announce response (20 + 6*N bytes).
pub fn decode_udp_announce_resp(
  raw : BytesView,
) -> (UInt32, AnnounceResp) raise @spec.Refused {
  if raw.length() < 20 {
    raise @spec.Refused::OutOfBounds(offset=0, need=20, avail=raw.length())
  }
  let action = @fixed.read_u32(raw, at=0, order=@fixed.Order::Big).unwrap()
  let tx_id = @fixed.read_u32(raw, at=4, order=@fixed.Order::Big).unwrap()
  if action == 3U {
    let msg = @utf8.decode_lossy(raw[8:])
    return (
      tx_id,
      {
        interval: 0,
        complete: 0,
        incomplete: 0,
        peers: [],
        failure_reason: Some(msg),
      },
    )
  }
  if action != 1U {
    raise @spec.Refused::Malformed(at=0, detail="expected announce action 1")
  }
  let interval = @fixed.read_i32(raw, at=8, order=@fixed.Order::Big).unwrap()
  let leechers = @fixed.read_i32(raw, at=12, order=@fixed.Order::Big).unwrap()
  let seeders = @fixed.read_i32(raw, at=16, order=@fixed.Order::Big).unwrap()
  let peers = decode_compact_v4(raw[20:])
  (
    tx_id,
    {
      interval,
      complete: seeders,
      incomplete: leechers,
      peers,
      failure_reason: None,
    },
  )
}

///|
/// Encode a BEP-3 HTTP/1.1 tracker announce GET request via `@moonhttp/http1`.
pub fn encode_http_announce_request(
  host : String,
  path : String,
  req : AnnounceReq,
  user_agent~ : String = "moonbt/0.0.2",
) -> Bytes raise @spec.Refused {
  let query = build_http_announce_query(req)
  let target = if path.contains("?") {
    path + "&" + query
  } else {
    path + "?" + query
  }
  let http_req = @http1.Request::of(
    "GET",
    target,
    host~,
    fields=[
      @header.Header::of("User-Agent", user_agent),
      @header.Header::of("Accept", "application/x-bittorrent"),
    ],
    keep_alive=false,
  )
  http_req.encode()
}

///|
/// Decode an HTTP/1.1 tracker announce response wire buffer via `@moonhttp/http1`.
/// Handles `Content-Length`, `Transfer-Encoding: chunked`, and close-delimited bodies.
pub fn decode_http_announce_wire(
  raw : BytesView,
) -> AnnounceResp raise @spec.Refused {
  let (resp, consumed) = @http1.response(raw, verb="GET") catch {
    e => raise @spec.Refused::Malformed(at=0, detail=Show::to_string(e))
  }
  if resp.status != 200 {
    raise @spec.Refused::BadState(
      "tracker returned HTTP status " + resp.status.to_string(),
    )
  }
  let body_view = raw[consumed:]
  let payload : BytesView = match resp.body {
    @http1.Body::Sized(n) => {
      if body_view.length() < n {
        raise @spec.Refused::OutOfBounds(
          offset=consumed,
          need=n,
          avail=body_view.length(),
        )
      }
      body_view[:n]
    }
    @http1.Body::Chunked => {
      let buf = Buffer()
      let mut rem = body_view
      while true {
        let ch = @http1.chunked(rem) catch {
          e => raise @spec.Refused::Malformed(at=0, detail=Show::to_string(e))
        }
        match ch {
          @http1.Chunk::Piece(data, adv) => {
            buf.write_bytesview(data)
            rem = rem[adv:]
          }
          @http1.Chunk::Done(_, _) => break
        }
      }
      buf.to_bytes()[:]
    }
    @http1.Body::Closed | @http1.Body::Empty => body_view
  }
  parse_http_announce_response(payload)
}
