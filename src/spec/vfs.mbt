///|
/// Logical file span inside a multi-file torrent mapped onto a 64-bit byte space.
#derive(Eq, @debug.Debug)
pub(all) struct FileSpan {
  path : String
  offset : Int64
  length : Int64
}

///|
/// VFS-backed `PieceStore` supporting both flat piece-per-file mode and
/// multi-file directory boundary 64-bit offset mapping over `@moonnet/vfs.Fs`.
pub struct VfsPieceStore {
  fs : &@vfs.Fs
  dir : String
  count : Int32
  piece_length : Int64
  total_length : Int64
  spans : Array[FileSpan]
  present : Array[Bool]
}

///|
fn piece_path(dir : String, idx : Int32) -> String {
  "\{dir}/piece-\{idx}.bin"
}

///|
/// Create a flat `VfsPieceStore` rooted at `dir` for `count` pieces.
pub fn VfsPieceStore::new(
  fs : &@vfs.Fs,
  dir : String,
  count : Int32,
) -> VfsPieceStore raise Refused {
  if count < 0 {
    raise Refused::OutOfBounds(offset=count, need=0, avail=0)
  }
  fs.mkdir(dir) catch {
    @vfs.Refused::AlreadyExists(_) => ()
    e => raise Refused::BadState(@debug.to_string(e))
  }
  {
    fs,
    dir,
    count,
    piece_length: 0L,
    total_length: 0L,
    spans: [],
    present: Array::make(count.to_int(), false),
  }
}

///|
/// Create a multi-file `VfsPieceStore` mapping logical piece indices across `files`
/// `(relative_path, length)` boundaries using 64-bit offsets.
pub fn VfsPieceStore::multi(
  fs : &@vfs.Fs,
  dir : String,
  piece_length : Int64,
  files : Array[(String, Int64)],
) -> VfsPieceStore raise Refused {
  if piece_length <= 0L {
    raise Refused::Malformed(at=0, detail="piece_length must be positive")
  }
  fs.mkdir(dir) catch {
    @vfs.Refused::AlreadyExists(_) => ()
    e => raise Refused::BadState(@debug.to_string(e))
  }
  let spans : Array[FileSpan] = []
  let mut cursor = 0L
  for i = 0; i < files.length(); i = i + 1 {
    let (rel, len) = files[i]
    if len < 0L {
      raise Refused::Malformed(at=i, detail="file length must be non-negative")
    }
    let full = if dir == "" || dir == "/" { rel } else { "\{dir}/\{rel}" }
    spans.push({ path: full, offset: cursor, length: len, })
    cursor = cursor + len
  }
  let count = if cursor == 0L {
    0
  } else {
    ((cursor + piece_length - 1L) / piece_length).to_int()
  }
  {
    fs,
    dir,
    count,
    piece_length,
    total_length: cursor,
    spans,
    present: Array::make(count, false),
  }
}

///|
fn VfsPieceStore::piece_bounds(
  self : VfsPieceStore,
  idx : Int32,
) -> (Int64, Int64) {
  let start = idx.to_int64() * self.piece_length
  let end_raw = start + self.piece_length
  let end = if end_raw < self.total_length {
    end_raw
  } else {
    self.total_length
  }
  (start, end)
}

///|
fn VfsPieceStore::ensure_parent_dirs(
  self : VfsPieceStore,
  path : String,
) -> Unit {
  let mut i = 1
  while i < path.length() {
    if path[i] == '/' {
      let sub = path[:i].to_owned()
      self.fs.mkdir(sub) catch {
        @vfs.Refused::AlreadyExists(_) => ()
        _ => ()
      }
    }
    i = i + 1
  }
}

///|
fn VfsPieceStore::read_range_multi(
  self : VfsPieceStore,
  start : Int64,
  length : Int64,
) -> Bytes? {
  if length <= 0L {
    return Some(b"")
  }
  let end = start + length
  if start < 0L || end > self.total_length {
    return None
  }
  let out : Array[Byte] = Array(capacity=length.to_int())
  for i = 0; i < self.spans.length(); i = i + 1 {
    let sp = self.spans[i]
    if sp.length == 0L {
      continue
    }
    let sp_end = sp.offset + sp.length
    if sp_end <= start || sp.offset >= end {
      continue
    }
    let lo = if start > sp.offset { start - sp.offset } else { 0L }
    let hi = if end < sp_end { end - sp.offset } else { sp.length }
    let raw = self.fs.read(sp.path) catch { _ => return None }
    if raw.length().to_int64() < hi {
      return None
    }
    let lo_i = lo.to_int()
    let hi_i = hi.to_int()
    for j = lo_i; j < hi_i; j = j + 1 {
      out.push(raw[j])
    }
  }
  Some(Bytes::from_array(out))
}

///|
fn VfsPieceStore::write_range_multi(
  self : VfsPieceStore,
  start : Int64,
  data : BytesView,
) -> Unit raise Refused {
  let end = start + data.length().to_int64()
  if start < 0L || end > self.total_length {
    raise Refused::OutOfBounds(
      offset=start.to_int(),
      need=data.length(),
      avail=self.total_length.to_int(),
    )
  }
  let mut src_pos = 0
  for i = 0; i < self.spans.length(); i = i + 1 {
    let sp = self.spans[i]
    if sp.length == 0L {
      continue
    }
    let sp_end = sp.offset + sp.length
    if sp_end <= start || sp.offset >= end {
      continue
    }
    let lo = if start > sp.offset { start - sp.offset } else { 0L }
    let hi = if end < sp_end { end - sp.offset } else { sp.length }
    let chunk_len = (hi - lo).to_int()
    self.ensure_parent_dirs(sp.path)
    let buf : Array[Byte] = match
      (Some(self.fs.read(sp.path)) catch { _ => None }) {
      Some(existing) => {
        let arr = Array::make(sp.length.to_int(), b'\x00')
        let copy_n = if existing.length() < arr.length() {
          existing.length()
        } else {
          arr.length()
        }
        for k = 0; k < copy_n; k = k + 1 {
          arr[k] = existing[k]
        }
        arr
      }
      None => Array::make(sp.length.to_int(), b'\x00')
    }
    let lo_i = lo.to_int()
    for k = 0; k < chunk_len; k = k + 1 {
      buf[lo_i + k] = data[src_pos + k]
    }
    self.fs.write(sp.path, Bytes::from_array(buf)[:]) catch {
      e => raise Refused::BadState(@debug.to_string(e))
    }
    src_pos = src_pos + chunk_len
  }
}

///|
/// Read a 16 KiB (or arbitrary) sub-block inside piece `idx`.
pub fn VfsPieceStore::read_block(
  self : VfsPieceStore,
  idx : Int32,
  begin : Int32,
  length : Int32,
) -> Bytes? {
  if idx < 0 || idx >= self.count || begin < 0 || length < 0 {
    return None
  }
  if self.spans.length() > 0 {
    let (start, end) = self.piece_bounds(idx)
    let b_start = start + begin.to_int64()
    if b_start + length.to_int64() > end {
      return None
    }
    self.read_range_multi(b_start, length.to_int64())
  } else {
    match PieceStore::read_piece(self, idx) {
      Some(p) if begin + length <= p.length() =>
        Some(p[begin:begin + length].to_owned())
      _ => None
    }
  }
}

///|
/// Write a sub-block inside piece `idx` (multi-file mode only).
pub fn VfsPieceStore::write_block(
  self : VfsPieceStore,
  idx : Int32,
  begin : Int32,
  data : BytesView,
) -> Unit raise Refused {
  if idx < 0 || idx >= self.count {
    raise Refused::OutOfBounds(offset=idx, need=1, avail=self.count)
  }
  if self.spans.length() == 0 {
    raise Refused::BadState("write_block requires multi-file VfsPieceStore")
  }
  let (start, end) = self.piece_bounds(idx)
  let b_start = start + begin.to_int64()
  if begin < 0 || b_start + data.length().to_int64() > end {
    raise Refused::OutOfBounds(
      offset=begin,
      need=data.length(),
      avail=(end - start).to_int(),
    )
  }
  self.write_range_multi(b_start, data)
}

///|
pub impl PieceStore for VfsPieceStore with fn read_piece(self, idx) {
  if idx < 0 || idx >= self.count {
    return None
  }
  if self.spans.length() > 0 {
    let (start, end) = self.piece_bounds(idx)
    self.read_range_multi(start, end - start)
  } else {
    let raw = self.fs.read(piece_path(self.dir, idx)) catch { _ => return None }
    Some(raw)
  }
}

///|
pub impl PieceStore for VfsPieceStore with fn write_piece(self, idx, data) {
  if idx < 0 || idx >= self.count {
    raise Refused::OutOfBounds(offset=idx, need=1, avail=self.count)
  }
  if self.spans.length() > 0 {
    let (start, _) = self.piece_bounds(idx)
    self.write_range_multi(start, data[:])
    self.present[idx] = true
  } else {
    self.fs.write(piece_path(self.dir, idx), data[:]) catch {
      e => raise Refused::BadState(@debug.to_string(e))
    }
    self.present[idx] = true
  }
}

///|
pub impl PieceStore for VfsPieceStore with fn has_piece(self, idx) {
  if idx < 0 || idx >= self.count {
    false
  } else if self.spans.length() > 0 {
    self.present[idx]
  } else {
    self.fs.exists(piece_path(self.dir, idx))
  }
}

///|
pub impl PieceStore for VfsPieceStore with fn piece_count(self) {
  self.count
}

///|
/// Parse a peer host string into an IP address via `@moonnet/spec`.
pub fn parse_peer_host(host : StringView) -> @moonip.Addr? {
  @netspec.parse_addr(host)
}

///|
/// Check whether `host` is an IPv4 or IPv6 literal via `@moonnet/spec`.
pub fn is_peer_ip_literal(host : StringView) -> Bool {
  @netspec.is_ip_literal(host)
}

///|
/// Build a transport-agnostic tracker GET request via `@moonnet/spec`.
pub fn build_tracker_net_request(
  target : String,
  host : String,
) -> @netspec.Request {
  @netspec.Request::new("GET", target, fields=[
    @netspec.Field::new("Host", host),
    @netspec.Field::new("Accept", "application/x-bittorrent"),
  ])
}
