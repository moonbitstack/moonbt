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
/// Bounded resource limits enforced while decoding untrusted wire data.
#derive(Eq, @debug.Debug)
pub(all) struct Limits {
  max_depth : Int32
  max_bytes : Int32
  max_items : Int32
  max_pieces : Int32
  max_packet : Int32
}

///|
/// Conservative default protocol decoding limits.
pub let limits : Limits = {
  max_depth: 64,
  max_bytes: 16 * 1024 * 1024,
  max_items: 100_000,
  max_pieces: 1_000_000,
  max_packet: 65536,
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
/// Encode a byte view as lowercase hexadecimal.
pub fn bytes_to_hex(data : BytesView) -> String {
  let buf = StringBuilder()
  let hex = b"0123456789abcdef"
  for i = 0; i < data.length(); i = i + 1 {
    let b = data[i].to_int()
    buf.write_char(hex[(b >> 4) & 0x0f].to_int().unsafe_to_char())
    buf.write_char(hex[b & 0x0f].to_int().unsafe_to_char())
  }
  buf.to_string()
}

///|
fn hex_nibble(ch : Int32) -> Int32? {
  if ch >= '0'.to_int() && ch <= '9'.to_int() {
    Some(ch - '0'.to_int())
  } else if ch >= 'a'.to_int() && ch <= 'f'.to_int() {
    Some(ch - 'a'.to_int() + 10)
  } else if ch >= 'A'.to_int() && ch <= 'F'.to_int() {
    Some(ch - 'A'.to_int() + 10)
  } else {
    None
  }
}

///|
/// Decode a hexadecimal string into raw bytes.
pub fn hex_to_bytes(s : StringView) -> Bytes raise Refused {
  if s.length() % 2 != 0 {
    raise Refused::InvalidHash("hex string must have even length")
  }
  let out : Array[Byte] = Array(capacity=s.length() / 2)
  for i = 0; i < s.length(); i = i + 2 {
    let hi = match hex_nibble(s[i].to_int()) {
      Some(v) => v
      None => raise Refused::InvalidHash("invalid hex character")
    }
    let lo = match hex_nibble(s[i + 1].to_int()) {
      Some(v) => v
      None => raise Refused::InvalidHash("invalid hex character")
    }
    out.push(((hi << 4) | lo).to_byte())
  }
  Bytes::from_array(out)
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
