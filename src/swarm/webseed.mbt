///|
/// Planned HTTP `Range` request corresponding to a BEP-19 WebSeed piece slice.
#derive(Eq, @debug.Debug)
pub(all) struct WebRangeReq {
  url : String
  start : Int64
  end_inclusive : Int64
}

///|
/// BEP-19 / BEP-17 WebSeed mirror entry with per-piece corruption blacklist.
pub struct WebSeed {
  base_url : String
  bad_pieces : Map[Int32, Bool]
  mut failures : Int32
  mut disabled : Bool
}

///|
/// Create a WebSeed mirror for `base_url`.
pub fn WebSeed::new(base_url : String) -> WebSeed {
  { base_url, bad_pieces: {}, failures: 0, disabled: false, }
}

///|
/// Mark a piece as corrupted/rejected from this mirror so future pulls fall back to P2P.
pub fn WebSeed::blacklist_piece(self : WebSeed, piece_index : Int32) -> Unit {
  self.bad_pieces.set(piece_index, true)
  self.failures = self.failures + 1
  if self.failures >= 5 {
    self.disabled = true
  }
}

///|
/// Return true if this WebSeed is eligible to serve `piece_index`.
pub fn WebSeed::can_serve(self : WebSeed, piece_index : Int32) -> Bool {
  !self.disabled && !self.bad_pieces.contains(piece_index)
}

///|
/// Map a torrent piece index across single or multi-file spans into BEP-19 HTTP `Range` requests.
pub fn build_range_requests(
  base_url : String,
  piece_index : Int32,
  piece_length : Int64,
  total_length : Int64,
  files : Array[@meta.FileEntry],
) -> Array[WebRangeReq] {
  let start = piece_index.to_int64() * piece_length
  let end_raw = start + piece_length
  let end = if end_raw < total_length { end_raw } else { total_length }
  if start >= end || files.length() == 0 {
    return []
  }
  let out : Array[WebRangeReq] = []
  let mut cursor = 0L
  for i = 0; i < files.length(); i = i + 1 {
    let f = files[i]
    let f_end = cursor + f.length
    if f.length > 0L && f_end > start && cursor < end {
      let lo = if start > cursor { start - cursor } else { 0L }
      let hi = if end < f_end { end - cursor - 1L } else { f.length - 1L }
      let url = if files.length() == 1 {
        base_url
      } else {
        let joined = f.path.join("/")
        if base_url.has_suffix("/") {
          "\{base_url}\{joined}"
        } else {
          "\{base_url}/\{joined}"
        }
      }
      out.push({ url, start: lo, end_inclusive: hi, })
    }
    cursor = f_end
  }
  out
}

///|
/// Encode a BEP-19 HTTP/1.1 `GET` request with `Range: bytes=start-end` header via `@moonhttp/http1`.
pub fn encode_range_get(
  host : String,
  path : String,
  req : WebRangeReq,
) -> Bytes {
  let http_req = @http1.Request::of(
    "GET",
    path,
    host~,
    fields=[
      @header.Header::of("Range", "bytes=\{req.start}-\{req.end_inclusive}"),
      @header.Header::of("User-Agent", "moonbt/0.1.2"),
    ],
    keep_alive=true,
  )
  http_req.encode()
}

///|
/// Pool of BEP-19 WebSeed mirrors sharing piece verification failure isolation.
pub struct WebSeedPool {
  seeds : Array[WebSeed]
}

///|
/// Create a pool from seed URLs.
pub fn WebSeedPool::new(urls : Array[String]) -> WebSeedPool {
  let seeds : Array[WebSeed] = []
  for i = 0; i < urls.length(); i = i + 1 {
    seeds.push(WebSeed::new(urls[i]))
  }
  { seeds, }
}

///|
/// Select the first healthy mirror eligible for `piece_index`.
pub fn WebSeedPool::pick_for_piece(
  self : WebSeedPool,
  piece_index : Int32,
) -> WebSeed? {
  for i = 0; i < self.seeds.length(); i = i + 1 {
    if self.seeds[i].can_serve(piece_index) {
      return Some(self.seeds[i])
    }
  }
  None
}
