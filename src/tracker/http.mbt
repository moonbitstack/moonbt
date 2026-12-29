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
/// Per-torrent scrape statistics (BEP-15 / BEP-48).
#derive(Eq, @debug.Debug)
pub(all) struct ScrapeEntry {
  complete : Int32
  downloaded : Int32
  incomplete : Int32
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
/// Convert a BEP-48 HTTP announce URL into its corresponding scrape URL, if eligible.
pub fn build_http_scrape_url(
  announce_url : StringView,
  info_hashes : Array[Bytes],
) -> String? raise @spec.Refused {
  let s = announce_url.to_owned()
  let mut last_slash = -1
  for i = 0; i < s.length(); i = i + 1 {
    if s[i] == '/' {
      last_slash = i
    }
  }
  if last_slash < 0 {
    return None
  }
  let tail = s[last_slash + 1:]
  if !tail.has_prefix("announce") {
    return None
  }
  let buf = StringBuilder()
  buf.write_string(s[:last_slash + 1].to_owned())
  buf.write_string("scrape")
  buf.write_string(tail[8:].to_owned())
  for i = 0; i < info_hashes.length(); i = i + 1 {
    if info_hashes[i].length() != 20 {
      raise @spec.Refused::InvalidHash("scrape info_hash must be 20 bytes")
    }
    buf.write_string(if i == 0 { "?" } else { "&" })
    buf.write_string("info_hash=")
    buf.write_string(
      @moonurl.escape(info_hashes[i][:], kind=@moonurl.Kind::Query),
    )
  }
  Some(buf.to_string())
}

///|
/// Parse a BEP-48 HTTP scrape Bencode response into `(info_hash, ScrapeEntry)` pairs.
pub fn parse_http_scrape_response(
  raw : BytesView,
) -> Array[(Bytes, ScrapeEntry)] raise @spec.Refused {
  let root = @bencode.decode(raw, strict=false)
  let files = match root.get_str_key("files").bind(fn(v) { v.as_dict() }) {
    Some(d) => d
    None =>
      raise @spec.Refused::Malformed(at=0, detail="scrape missing files dict")
  }
  let out : Array[(Bytes, ScrapeEntry)] = []
  for i = 0; i < files.length(); i = i + 1 {
    let (ih, v) = files[i]
    let complete = v
      .get_str_key("complete")
      .bind(fn(x) { x.as_int() })
      .unwrap_or(0L)
      .to_int()
    let downloaded = v
      .get_str_key("downloaded")
      .bind(fn(x) { x.as_int() })
      .unwrap_or(0L)
      .to_int()
    let incomplete = v
      .get_str_key("incomplete")
      .bind(fn(x) { x.as_int() })
      .unwrap_or(0L)
      .to_int()
    out.push((ih, { complete, downloaded, incomplete, }))
  }
  out
}

///|
/// Encode a BEP-3 HTTP/1.1 tracker announce GET request via `@moonhttp/http1`.
pub fn encode_http_announce_request(
  host : String,
  path : String,
  req : AnnounceReq,
  user_agent~ : String = "moonbt/0.1.2",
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
