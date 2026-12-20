///|
/// Single file entry inside a v1 or v2 `.torrent` metainfo document.
#derive(Eq, @debug.Debug)
pub(all) struct FileEntry {
  path : Array[String]
  length : Int64
  pieces_root : Bytes?
}

///|
/// Parsed BitTorrent metainfo (`.torrent`) supporting BEP-3 v1, BEP-52 v2, and hybrid.
#derive(Eq, @debug.Debug)
pub(all) struct TorrentMeta {
  info_hash : @spec.InfoHash
  name : String
  announce : String?
  announce_list : Array[Array[String]]
  piece_length : Int64
  pieces_v1 : Bytes?
  files : Array[FileEntry]
  total_length : Int64
  is_private : Bool
}

///|
fn parse_file_tree(
  dict : @bencode.Value,
  prefix : Array[String],
  out : Array[FileEntry],
) -> Int64 raise @spec.Refused {
  let entries = match dict.as_dict() {
    Some(e) => e
    None =>
      raise @spec.Refused::Malformed(at=0, detail="file tree must be dict")
  }
  let mut total = 0L
  for i = 0; i < entries.length(); i = i + 1 {
    let (k, v) = entries[i]
    if k.length() == 0 {
      let len = match v.get_str_key("length") {
        Some(lv) =>
          match lv.as_int() {
            Some(n) if n >= 0L => n
            _ =>
              raise @spec.Refused::Malformed(
                at=0,
                detail="invalid file tree length",
              )
          }
        None =>
          raise @spec.Refused::Malformed(
            at=0,
            detail="missing file tree length",
          )
      }
      let root = match v.get_str_key("pieces root") {
        Some(rv) =>
          match rv.as_bytes() {
            Some(b) if b.length() == 32 => Some(b)
            _ =>
              raise @spec.Refused::InvalidHash("pieces root must be 32 bytes")
          }
        None => None
      }
      out.push({ path: prefix.copy(), length: len, pieces_root: root, })
      total = total + len
    } else {
      let next_prefix = prefix.copy()
      next_prefix.push(@utf8.decode_lossy(k[:]))
      total = total + parse_file_tree(v, next_prefix, out)
    }
  }
  total
}

///|
/// Decode a `.torrent` file (BEP-3 v1, BEP-52 v2, or hybrid v1+v2).
pub fn parse_torrent(raw : BytesView) -> TorrentMeta raise @spec.Refused {
  let root = @bencode.decode(raw, strict=true)
  let info_slice = match @bencode.slice_dict_value(raw, b"info") {
    Some(s) => s
    None => raise @spec.Refused::Malformed(at=0, detail="missing info dict")
  }
  let info = match root.get_str_key("info") {
    Some(v) => v
    None => raise @spec.Refused::Malformed(at=0, detail="missing info dict")
  }
  let name = match info.get_str_key("name") {
    Some(v) =>
      match v.as_string() {
        Some(s) => s
        None =>
          raise @spec.Refused::Malformed(at=0, detail="name must be string")
      }
    None => raise @spec.Refused::Malformed(at=0, detail="missing info.name")
  }
  let piece_length = match info.get_str_key("piece length") {
    Some(v) =>
      match v.as_int() {
        Some(n) if n > 0L => n
        _ =>
          raise @spec.Refused::Malformed(
            at=0,
            detail="piece length must be positive",
          )
      }
    None =>
      raise @spec.Refused::Malformed(at=0, detail="missing info.piece length")
  }
  let meta_version = match info.get_str_key("meta version") {
    Some(v) => v.as_int().unwrap_or(1L)
    None => 1L
  }
  let pieces_v1 = match info.get_str_key("pieces") {
    Some(v) =>
      match v.as_bytes() {
        Some(b) => {
          if b.length() % 20 != 0 {
            raise @spec.Refused::InvalidHash(
              "info.pieces length must be multiple of 20",
            )
          }
          Some(b)
        }
        None =>
          raise @spec.Refused::Malformed(at=0, detail="pieces must be bytes")
      }
    None => None
  }
  let has_v2 = match info.get_str_key("file tree") {
    Some(_) => meta_version == 2L
    None => false
  }
  let info_hash = match (pieces_v1, has_v2) {
    (Some(_), true) =>
      @spec.InfoHash::Hybrid(
        @sha1.hash(info_slice),
        @sha2.hash(info_slice, kind=@sha2.Kind::Sha256),
      )
    (Some(_), false) => @spec.InfoHash::V1(@sha1.hash(info_slice))
    (None, true) =>
      @spec.InfoHash::V2(@sha2.hash(info_slice, kind=@sha2.Kind::Sha256))
    (None, false) =>
      raise @spec.Refused::Malformed(
        at=0,
        detail="info dict missing both pieces and v2 file tree",
      )
  }
  let files : Array[FileEntry] = []
  let mut total_length = 0L
  if has_v2 {
    match info.get_str_key("file tree") {
      Some(ft) => total_length = parse_file_tree(ft, [], files)
      None => ()
    }
  } else {
    match info.get_str_key("files") {
      Some(fl) =>
        match fl.as_list() {
          Some(list) =>
            for i = 0; i < list.length(); i = i + 1 {
              let item = list[i]
              let len = match item.get_str_key("length") {
                Some(lv) =>
                  match lv.as_int() {
                    Some(n) if n >= 0L => n
                    _ =>
                      raise @spec.Refused::Malformed(
                        at=0,
                        detail="invalid file length",
                      )
                  }
                None =>
                  raise @spec.Refused::Malformed(
                    at=0,
                    detail="missing file length",
                  )
              }
              let path_arr : Array[String] = []
              match item.get_str_key("path") {
                Some(pv) =>
                  match pv.as_list() {
                    Some(pl) =>
                      for j = 0; j < pl.length(); j = j + 1 {
                        match pl[j].as_string() {
                          Some(seg) => path_arr.push(seg)
                          None =>
                            raise @spec.Refused::Malformed(
                              at=0,
                              detail="path segment must be string",
                            )
                        }
                      }
                    None =>
                      raise @spec.Refused::Malformed(
                        at=0,
                        detail="file path must be list",
                      )
                  }
                None =>
                  raise @spec.Refused::Malformed(
                    at=0,
                    detail="missing file path",
                  )
              }
              files.push({ path: path_arr, length: len, pieces_root: None, })
              total_length = total_length + len
            }
          None =>
            raise @spec.Refused::Malformed(
              at=0,
              detail="info.files must be list",
            )
        }
      None => {
        let len = match info.get_str_key("length") {
          Some(lv) =>
            match lv.as_int() {
              Some(n) if n >= 0L => n
              _ =>
                raise @spec.Refused::Malformed(
                  at=0,
                  detail="invalid single-file length",
                )
            }
          None =>
            raise @spec.Refused::Malformed(at=0, detail="missing info.length")
        }
        files.push({ path: [name], length: len, pieces_root: None, })
        total_length = len
      }
    }
  }
  let announce = match root.get_str_key("announce") {
    Some(v) => v.as_string()
    None => None
  }
  let announce_list : Array[Array[String]] = []
  match root.get_str_key("announce-list") {
    Some(v) =>
      match v.as_list() {
        Some(tiers) =>
          for i = 0; i < tiers.length(); i = i + 1 {
            match tiers[i].as_list() {
              Some(urls) => {
                let tier : Array[String] = []
                for j = 0; j < urls.length(); j = j + 1 {
                  match urls[j].as_string() {
                    Some(u) => tier.push(u)
                    None => ()
                  }
                }
                if tier.length() > 0 {
                  announce_list.push(tier)
                }
              }
              None => ()
            }
          }
        None => ()
      }
    None => ()
  }
  let is_private = match info.get_str_key("private") {
    Some(v) => v.as_int().unwrap_or(0L) == 1L
    None => false
  }
  {
    info_hash,
    name,
    announce,
    announce_list,
    piece_length,
    pieces_v1,
    files,
    total_length,
    is_private,
  }
}

///|
/// Return the number of v1 pieces recorded in this torrent.
pub fn TorrentMeta::piece_count(self : TorrentMeta) -> Int32 {
  match self.pieces_v1 {
    Some(p) => p.length() / 20
    None =>
      if self.piece_length > 0L && self.total_length > 0L {
        ((self.total_length + self.piece_length - 1L) / self.piece_length).to_int()
      } else {
        0
      }
  }
}

///|
/// Verify a v1 piece payload against its SHA-1 digest in `info.pieces`.
pub fn TorrentMeta::verify_piece_v1(
  self : TorrentMeta,
  index : Int32,
  data : BytesView,
) -> Bool {
  match self.pieces_v1 {
    Some(p) => {
      let off = index * 20
      if index < 0 || off + 20 > p.length() {
        return false
      }
      let got = @sha1.hash(data)
      for i = 0; i < 20; i = i + 1 {
        if got[i] != p[off + i] {
          return false
        }
      }
      true
    }
    None => false
  }
}

///|
/// Compute the BEP-52 SHA-256 Merkle root from leaf 32-byte block hashes.
pub fn merkle_root_v2(leaves : Array[Bytes]) -> Bytes raise @spec.Refused {
  if leaves.length() == 0 {
    raise @spec.Refused::InvalidHash("merkle tree requires at least one leaf")
  }
  for i = 0; i < leaves.length(); i = i + 1 {
    if leaves[i].length() != 32 {
      raise @spec.Refused::InvalidHash("merkle leaf must be 32 bytes")
    }
  }
  let zero = Bytes::make(32, b'\x00')
  let mut level = leaves.copy()
  while level.length() > 1 {
    if level.length() % 2 != 0 {
      level.push(zero)
    }
    let next : Array[Bytes] = Array(capacity=level.length() / 2)
    for i = 0; i < level.length(); i = i + 2 {
      let pair : Array[Byte] = Array(capacity=64)
      for j = 0; j < 32; j = j + 1 {
        pair.push(level[i][j])
      }
      for j = 0; j < 32; j = j + 1 {
        pair.push(level[i + 1][j])
      }
      next.push(@sha2.hash(Bytes::from_array(pair)[:], kind=@sha2.Kind::Sha256))
    }
    level = next
  }
  level[0]
}

///|
/// Build a minimal canonical v1 single-file `.torrent` document.
pub fn build_torrent_v1(
  name : String,
  data : BytesView,
  piece_length : Int32,
  announce? : String,
  is_private~ : Bool = false,
) -> Bytes raise @spec.Refused {
  if piece_length <= 0 {
    raise @spec.Refused::Malformed(at=0, detail="piece_length must be positive")
  }
  let pieces_buf : Array[Byte] = []
  let mut off = 0
  while off < data.length() {
    let end = if off + piece_length < data.length() {
      off + piece_length
    } else {
      data.length()
    }
    let digest = @sha1.hash(data[off:end])
    for i = 0; i < 20; i = i + 1 {
      pieces_buf.push(digest[i])
    }
    off = end
  }
  let info_entries : Array[(Bytes, @bencode.Value)] = [
    (b"length", @bencode.Value::Int(data.length().to_int64())),
    (b"name", @bencode.Value::Str(@utf8.encode(name))),
    (b"piece length", @bencode.Value::Int(piece_length.to_int64())),
    (b"pieces", @bencode.Value::Str(Bytes::from_array(pieces_buf))),
  ]
  if is_private {
    info_entries.push((b"private", @bencode.Value::Int(1L)))
  }
  let top : Array[(Bytes, @bencode.Value)] = [
    (b"info", @bencode.Value::Dict(info_entries)),
  ]
  match announce {
    Some(url) => top.push((b"announce", @bencode.Value::Str(@utf8.encode(url))))
    None => ()
  }
  @bencode.encode(@bencode.Value::Dict(top))
}

///|
/// Parsed BEP-9 / BEP-52 `magnet:` URI.
#derive(Eq, @debug.Debug)
pub(all) struct MagnetUri {
  info_hash : @spec.InfoHash
  display_name : String?
  trackers : Array[String]
  web_seeds : Array[String]
}

///|
fn decode_base32_20(s : StringView) -> Bytes raise @spec.Refused {
  if s.length() != 32 {
    raise @spec.Refused::InvalidHash("base32 btih must be 32 chars")
  }
  let out : Array[Byte] = Array(capacity=20)
  let mut bits = 0
  let mut acc = 0
  for i = 0; i < s.length(); i = i + 1 {
    let ch = s[i].to_int()
    let val = if ch >= 'A'.to_int() && ch <= 'Z'.to_int() {
      ch - 'A'.to_int()
    } else if ch >= 'a'.to_int() && ch <= 'z'.to_int() {
      ch - 'a'.to_int()
    } else if ch >= '2'.to_int() && ch <= '7'.to_int() {
      ch - '2'.to_int() + 26
    } else {
      raise @spec.Refused::InvalidHash("invalid base32 char in magnet xt")
    }
    acc = (acc << 5) | val
    bits = bits + 5
    if bits >= 8 {
      bits = bits - 8
      out.push(((acc >> bits) & 0xff).to_byte())
    }
  }
  Bytes::from_array(out)
}

///|
/// Parse a `magnet:` URI using `moonurl` query decoding.
pub fn parse_magnet(uri : StringView) -> MagnetUri raise @spec.Refused {
  let u = @moonurl.Url::decode(uri) catch {
    e => raise @spec.Refused::InvalidUrl(@debug.to_string(e))
  }
  match u.scheme {
    Some("magnet") => ()
    _ => raise @spec.Refused::InvalidUrl("scheme must be magnet")
  }
  let q_str = match u.query {
    Some(s) => s
    None => raise @spec.Refused::InvalidUrl("magnet URI missing query")
  }
  let query = @moonurl.Query::decode(@utf8.encode(q_str)[:]) catch {
    e => raise @spec.Refused::InvalidUrl(@debug.to_string(e))
  }
  let mut v1 : Bytes? = None
  let mut v2 : Bytes? = None
  let xts = query.values("xt")
  for i = 0; i < xts.length(); i = i + 1 {
    let xt = xts[i]
    if xt.has_prefix("urn:btih:") {
      let body = xt[9:]
      let raw = if body.length() == 40 {
        @spec.hex_to_bytes(body)
      } else if body.length() == 32 {
        decode_base32_20(body)
      } else {
        raise @spec.Refused::InvalidHash(
          "btih must be 40 hex or 32 base32 chars",
        )
      }
      v1 = Some(raw)
    } else if xt.has_prefix("urn:btmh:1220") {
      let body = xt[13:]
      if body.length() != 64 {
        raise @spec.Refused::InvalidHash("btmh sha256 must be 64 hex chars")
      }
      v2 = Some(@spec.hex_to_bytes(body))
    }
  }
  let info_hash = match (v1, v2) {
    (Some(h1), Some(h2)) => @spec.InfoHash::Hybrid(h1, h2)
    (Some(h1), None) => @spec.InfoHash::V1(h1)
    (None, Some(h2)) => @spec.InfoHash::V2(h2)
    (None, None) =>
      raise @spec.Refused::InvalidUrl("magnet URI missing xt=urn:btih/btmh")
  }
  {
    info_hash,
    display_name: query.get("dn"),
    trackers: query.values("tr"),
    web_seeds: query.values("ws"),
  }
}

///|
/// Format a `MagnetUri` back to its canonical URI string.
pub fn MagnetUri::to_string(self : MagnetUri) -> String {
  let buf = StringBuilder()
  buf.write_string("magnet:?")
  let mut first = true
  fn sep(b : StringBuilder, f : Bool) -> Bool {
    if !f {
      b.write_char('&')
    }
    false
  }
  match self.info_hash {
    V1(h) => {
      first = sep(buf, first)
      buf.write_string("xt=urn:btih:")
      buf.write_string(@spec.bytes_to_hex(h[:]))
    }
    V2(h) => {
      first = sep(buf, first)
      buf.write_string("xt=urn:btmh:1220")
      buf.write_string(@spec.bytes_to_hex(h[:]))
    }
    Hybrid(h1, h2) => {
      first = sep(buf, first)
      buf.write_string("xt=urn:btih:")
      buf.write_string(@spec.bytes_to_hex(h1[:]))
      first = sep(buf, first)
      buf.write_string("xt=urn:btmh:1220")
      buf.write_string(@spec.bytes_to_hex(h2[:]))
    }
  }
  match self.display_name {
    Some(dn) => {
      first = sep(buf, first)
      buf.write_string("dn=")
      buf.write_string(@moonurl.escape_text(dn, kind=@moonurl.Kind::Query))
    }
    None => ()
  }
  for i = 0; i < self.trackers.length(); i = i + 1 {
    first = sep(buf, first)
    buf.write_string("tr=")
    buf.write_string(
      @moonurl.escape_text(self.trackers[i], kind=@moonurl.Kind::Query),
    )
  }
  for i = 0; i < self.web_seeds.length(); i = i + 1 {
    first = sep(buf, first)
    buf.write_string("ws=")
    buf.write_string(
      @moonurl.escape_text(self.web_seeds[i], kind=@moonurl.Kind::Query),
    )
  }
  buf.to_string()
}
