///|
/// Unified refusal error across the BitTorrent protocol stack.
#derive(Eq, @debug.Debug)
pub(all) suberror Refused {
  Malformed(at~ : Int32, detail~ : String)
  Overflow(String)
  LimitExceeded(limit~ : Int32, got~ : Int32)
  OutOfBounds(offset~ : Int32, need~ : Int32, avail~ : Int32)
  InvalidKeyOrder(at~ : Int32)
  InvalidHash(String)
  Unsupported(String)
  BadState(String)
  CheckFailed(String)
  InvalidUrl(String)
}

///|
pub impl Show for Refused with fn output(self, logger) {
  logger.write_string(@debug.to_string(self))
}

///|
pub impl @moonward.ErrorClassified for Refused with fn error_class(self) {
  match self {
    Malformed(..) | InvalidKeyOrder(..) | InvalidHash(_) | InvalidUrl(_) =>
      @moonward.ErrorClass::Refused
    Unsupported(_) | CheckFailed(_) => @moonward.ErrorClass::Refused
    Overflow(_) | LimitExceeded(..) | OutOfBounds(..) =>
      @moonward.ErrorClass::Exceeded
    BadState(_) => @moonward.ErrorClass::Broken
  }
}

///|
/// BitTorrent torrent info-hash supporting BEP-3 v1, BEP-52 v2, and hybrid swarms.
#derive(Eq, @debug.Debug)
pub(all) enum InfoHash {
  V1(Bytes)
  V2(Bytes)
  Hybrid(Bytes, Bytes)
}

///|
/// Construct a v1 (20-byte SHA-1) info-hash after validating length.
pub fn InfoHash::v1(raw : Bytes) -> InfoHash raise Refused {
  if raw.length() != 20 {
    raise Refused::InvalidHash("v1 info-hash must be 20 bytes")
  }
  InfoHash::V1(raw)
}

///|
/// Construct a v2 (32-byte SHA-256) info-hash after validating length.
pub fn InfoHash::v2(raw : Bytes) -> InfoHash raise Refused {
  if raw.length() != 32 {
    raise Refused::InvalidHash("v2 info-hash must be 32 bytes")
  }
  InfoHash::V2(raw)
}

///|
/// Return the 20-byte wire hash used by v1 handshakes, trackers, and DHT.
pub fn InfoHash::trunc_20(self : InfoHash) -> Bytes {
  match self {
    V1(h) => h
    V2(h) => h[:20].to_owned()
    Hybrid(h1, _) => h1
  }
}

///|
/// Format the primary raw bytes of this info-hash as lowercase hex.
pub fn InfoHash::hex(self : InfoHash) -> String {
  match self {
    V1(h) => bytes_to_hex(h)
    V2(h) => bytes_to_hex(h)
    Hybrid(h1, _) => bytes_to_hex(h1)
  }
}

///|
/// Encode a byte view as lowercase hexadecimal via `@moonbase/base16`.
pub fn bytes_to_hex(data : BytesView) -> String {
  @base16.encode(data, kind=@base16.Kind::Lower)
}

///|
/// Decode a hexadecimal string into raw bytes via `@moonbase/base16`.
pub fn hex_to_bytes(s : StringView) -> Bytes raise Refused {
  @base16.decode(s) catch {
    e => raise Refused::InvalidHash(@debug.to_string(e))
  }
}

///|
/// Open storage contract for verified torrent piece I/O.
pub(open) trait PieceStore {
  fn read_piece(Self, Int32) -> Bytes?
  fn write_piece(Self, Int32, Bytes) -> Unit raise Refused
  fn has_piece(Self, Int32) -> Bool
  fn piece_count(Self) -> Int32
}

///|
/// Open datagram transport contract for DHT and uTP sockets.
pub(open) trait DhtTransport {
  fn send_packet(Self, @moonip.AddrPort, Bytes) -> Unit raise Refused
}

///|
/// Open byte-stream transport contract for peer wire sessions.
pub(open) trait SwarmTransport {
  fn send_bytes(Self, Bytes) -> Unit raise Refused
  fn close(Self) -> Unit
}

///|
/// Open event sink notified when pieces verify or peers disconnect.
pub(open) trait PeerListener {
  fn on_piece_verified(Self, Int32) -> Unit
  fn on_peer_choked(Self, Bool) -> Unit
}

///|
/// In-memory reference PieceStore implementation for tests and small swarms.
pub struct MemPieceStore {
  pieces : Array[Bytes?]
}

///|
/// Create an empty in-memory store for `count` pieces.
pub fn MemPieceStore::new(count : Int32) -> MemPieceStore {
  let pieces : Array[Bytes?] = Array::make(count.to_int(), None)
  { pieces, }
}

///|
pub impl PieceStore for MemPieceStore with fn read_piece(self, idx) {
  if idx < 0 || idx >= self.pieces.length() {
    None
  } else {
    self.pieces[idx]
  }
}

///|
pub impl PieceStore for MemPieceStore with fn write_piece(self, idx, data) {
  if idx < 0 || idx >= self.pieces.length() {
    raise Refused::OutOfBounds(offset=idx, need=1, avail=self.pieces.length())
  }
  self.pieces[idx] = Some(data)
}

///|
pub impl PieceStore for MemPieceStore with fn has_piece(self, idx) {
  if idx < 0 || idx >= self.pieces.length() {
    false
  } else {
    match self.pieces[idx] {
      Some(_) => true
      None => false
    }
  }
}

///|
pub impl PieceStore for MemPieceStore with fn piece_count(self) {
  self.pieces.length()
}
