///|
/// Single file entry inside a v1 or v2 `.torrent` metainfo document.
#derive(Eq, @debug.Debug)
pub(all) struct FileEntry {
  path : Array[String]
  length : Int64
  pieces_root : Bytes?
  is_pad : Bool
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
  piece_layers : Array[(Bytes, Bytes)]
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
      let len = match v.get_str_key("length").bind(fn(x) { x.as_int() }) {
        Some(n) if n >= 0L => n
        _ =>
          raise @spec.Refused::Malformed(
            at=0,
            detail="invalid file tree length",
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
      let is_pad = match v.get_str_key("attr").bind(fn(x) { x.as_string() }) {
        Some(a) => a.contains("p")
        None => false
      }
      out.push({ path: prefix.copy(), length: len, pieces_root: root, is_pad, })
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
fn parse_v1_files(
  info : @bencode.Value,
  name : String,
  out : Array[FileEntry],
) -> Int64 raise @spec.Refused {
  match info.get_str_key("files") {
    Some(fl) =>
      match fl.as_list() {
        Some(list) => {
          let mut total = 0L
          for i = 0; i < list.length(); i = i + 1 {
            let item = list[i]
            let len = match
              item.get_str_key("length").bind(fn(x) { x.as_int() }) {
              Some(n) if n >= 0L => n
              _ =>
                raise @spec.Refused::Malformed(
                  at=0,
                  detail="invalid file length",
                )
            }
            let path_arr : Array[String] = []
            match item.get_str_key("path").bind(fn(x) { x.as_list() }) {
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
                raise @spec.Refused::Malformed(at=0, detail="missing file path")
            }
            let is_pad = match
              item.get_str_key("attr").bind(fn(x) { x.as_string() }) {
              Some(a) => a.contains("p")
              None => false
            }
            out.push({ path: path_arr, length: len, pieces_root: None, is_pad, })
            total = total + len
          }
          total
        }
        None =>
          raise @spec.Refused::Malformed(at=0, detail="info.files must be list")
      }
    None => {
      let len = match info.get_str_key("length").bind(fn(x) { x.as_int() }) {
        Some(n) if n >= 0L => n
        _ =>
          raise @spec.Refused::Malformed(
            at=0,
            detail="invalid or missing info.length",
          )
      }
      out.push({ path: [name], length: len, pieces_root: None, is_pad: false, })
      len
    }
  }
}

///|
fn parse_announce_list(root : @bencode.Value) -> Array[Array[String]] {
  let out : Array[Array[String]] = []
  match root.get_str_key("announce-list").bind(fn(v) { v.as_list() }) {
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
              out.push(tier)
            }
          }
          None => ()
        }
      }
    None => ()
  }
  out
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
  let name = match info.get_str_key("name").bind(fn(v) { v.as_string() }) {
    Some(s) => s
    None => raise @spec.Refused::Malformed(at=0, detail="missing info.name")
  }
  let piece_length = match
    info.get_str_key("piece length").bind(fn(v) { v.as_int() }) {
    Some(n) if n > 0L => n
    _ =>
      raise @spec.Refused::Malformed(
        at=0,
        detail="piece length must be positive",
      )
  }
  let meta_version = info
    .get_str_key("meta version")
    .bind(fn(v) { v.as_int() })
    .unwrap_or(1L)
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
  let total_length = if has_v2 {
    match info.get_str_key("file tree") {
      Some(ft) => parse_file_tree(ft, [], files)
      None => 0L
    }
  } else {
    parse_v1_files(info, name, files)
  }
  let piece_layers : Array[(Bytes, Bytes)] = []
  match root.get_str_key("piece layers").bind(fn(v) { v.as_dict() }) {
    Some(entries) =>
      for i = 0; i < entries.length(); i = i + 1 {
        let (k, v) = entries[i]
        match v.as_bytes() {
          Some(b) if k.length() == 32 && b.length() % 32 == 0 =>
            piece_layers.push((k, b))
          _ =>
            raise @spec.Refused::InvalidHash(
              "invalid piece layers entry length",
            )
        }
      }
    None => ()
  }
  let announce = root.get_str_key("announce").bind(fn(v) { v.as_string() })
  let announce_list = parse_announce_list(root)
  let is_private = info
    .get_str_key("private")
    .bind(fn(v) { v.as_int() })
    .unwrap_or(0L) ==
    1L
  {
    info_hash,
    name,
    announce,
    announce_list,
    piece_length,
    pieces_v1,
    piece_layers,
    files,
    total_length,
    is_private,
  }
}

///|
/// Return the list of non-padding files (BEP-47 filter).
pub fn TorrentMeta::data_files(self : TorrentMeta) -> Array[FileEntry] {
  let out : Array[FileEntry] = []
  for i = 0; i < self.files.length(); i = i + 1 {
    if !self.files[i].is_pad {
      out.push(self.files[i])
    }
  }
  out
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
