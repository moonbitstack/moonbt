///|
/// VFS-backed `PieceStore` storing verified pieces in a `@moonnet/vfs.Fs` directory.
pub struct VfsPieceStore {
  fs : &@vfs.Fs
  dir : String
  count : Int32
}

///|
fn piece_path(dir : String, idx : Int32) -> String {
  "\{dir}/piece-\{idx}.bin"
}

///|
/// Create a `VfsPieceStore` rooted at `dir` for `count` pieces.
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
  { fs, dir, count, }
}

///|
pub impl PieceStore for VfsPieceStore with fn read_piece(self, idx) {
  if idx < 0 || idx >= self.count {
    return None
  }
  let raw = self.fs.read(piece_path(self.dir, idx)) catch { _ => return None }
  Some(raw)
}

///|
pub impl PieceStore for VfsPieceStore with fn write_piece(self, idx, data) {
  if idx < 0 || idx >= self.count {
    raise Refused::OutOfBounds(offset=idx, need=1, avail=self.count)
  }
  self.fs.write(piece_path(self.dir, idx), data[:]) catch {
    e => raise Refused::BadState(@debug.to_string(e))
  }
}

///|
pub impl PieceStore for VfsPieceStore with fn has_piece(self, idx) {
  if idx < 0 || idx >= self.count {
    false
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
