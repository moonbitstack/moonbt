///|
/// Canonical BEP-3 handshake protocol string.
pub let protocol_name : Bytes = b"BitTorrent protocol"

///|
/// 68-byte BitTorrent peer wire handshake (BEP-3 + reserved extension bits).
#derive(Eq, @debug.Debug)
pub(all) struct Handshake {
  reserved : Bytes
  info_hash : Bytes
  peer_id : Bytes
}

///|
/// Create a handshake with the BEP-10 extension protocol bit (`reserved[5] |= 0x10`) enabled.
pub fn Handshake::new(
  info_hash : Bytes,
  peer_id : Bytes,
  enable_extensions~ : Bool = true,
  enable_dht~ : Bool = true,
) -> Handshake raise @spec.Refused {
  if info_hash.length() != 20 || peer_id.length() != 20 {
    raise @spec.Refused::InvalidHash("info_hash and peer_id must be 20 bytes")
  }
  let res : Array[Byte] = Array::make(8, b'\x00')
  if enable_extensions {
    res[5] = (res[5].to_int() | 0x10).to_byte()
  }
  if enable_dht {
    res[7] = (res[7].to_int() | 0x01).to_byte()
  }
  { reserved: Bytes::from_array(res), info_hash, peer_id, }
}

///|
/// Return true when the peer advertises BEP-10 extension protocol support.
pub fn Handshake::supports_extensions(self : Handshake) -> Bool {
  (self.reserved[5].to_int() & 0x10) != 0
}

///|
/// Return true when the peer advertises DHT port messages (BEP-5).
pub fn Handshake::supports_dht(self : Handshake) -> Bool {
  (self.reserved[7].to_int() & 0x01) != 0
}

///|
/// Encode a handshake into 68 wire bytes.
pub fn Handshake::encode(self : Handshake) -> Bytes {
  let buf = Buffer(capacity=68)
  buf.write_byte(b'\x13')
  buf.write_bytesview(protocol_name)
  buf.write_bytesview(self.reserved)
  buf.write_bytesview(self.info_hash)
  buf.write_bytesview(self.peer_id)
  buf.to_bytes()
}

///|
/// Decode a 68-byte peer handshake from `raw`.
pub fn Handshake::decode(raw : BytesView) -> Handshake raise @spec.Refused {
  if raw.length() < 68 {
    raise @spec.Refused::OutOfBounds(offset=0, need=68, avail=raw.length())
  }
  if raw[0] != b'\x13' {
    raise @spec.Refused::Malformed(at=0, detail="invalid pstrlen")
  }
  for i = 0; i < 19; i = i + 1 {
    if raw[1 + i] != protocol_name[i] {
      raise @spec.Refused::Malformed(at=1 + i, detail="invalid protocol string")
    }
  }
  {
    reserved: raw[20:28].to_owned(),
    info_hash: raw[28:48].to_owned(),
    peer_id: raw[48:68].to_owned(),
  }
}

///|
/// Peer piece availability bitfield (MSB-first per BEP-3).
#derive(Eq, @debug.Debug)
pub struct Bitfield {
  bits : Array[Byte]
  piece_count : Int32
}

///|
/// Allocate an empty bitfield covering `piece_count` pieces.
pub fn Bitfield::new(piece_count : Int32) -> Bitfield {
  let nbytes = (piece_count + 7) / 8
  { bits: Array::make(nbytes.to_int(), b'\x00'), piece_count, }
}

///|
/// Construct a bitfield from wire bytes, validating minimum byte length.
pub fn Bitfield::from_bytes(
  raw : BytesView,
  piece_count : Int32,
) -> Bitfield raise @spec.Refused {
  let need = (piece_count + 7) / 8
  if raw.length() < need {
    raise @spec.Refused::OutOfBounds(offset=0, need~, avail=raw.length())
  }
  let bits : Array[Byte] = Array(capacity=need.to_int())
  for i = 0; i < need; i = i + 1 {
    bits.push(raw[i])
  }
  { bits, piece_count, }
}

///|
/// Export bitfield wire bytes.
pub fn Bitfield::to_bytes(self : Bitfield) -> Bytes {
  Bytes::from_array(self.bits)
}

///|
/// Return true if piece `idx` is set.
pub fn Bitfield::has(self : Bitfield, idx : Int32) -> Bool {
  if idx < 0 || idx >= self.piece_count {
    return false
  }
  let byte_i = idx / 8
  let bit_i = 7 - idx % 8
  ((self.bits[byte_i].to_int() >> bit_i) & 1) != 0
}

///|
/// Mark piece `idx` as available.
pub fn Bitfield::set(self : Bitfield, idx : Int32) -> Unit {
  if idx >= 0 && idx < self.piece_count {
    let byte_i = idx / 8
    let bit_i = 7 - idx % 8
    self.bits[byte_i] = (self.bits[byte_i].to_int() | (1 << bit_i)).to_byte()
  }
}

///|
/// Return the total count of available pieces.
pub fn Bitfield::count_ones(self : Bitfield) -> Int32 {
  let mut c = 0
  for i = 0; i < self.piece_count; i = i + 1 {
    if self.has(i) {
      c = c + 1
    }
  }
  c
}

///|
/// Return true when every piece is set.
pub fn Bitfield::is_complete(self : Bitfield) -> Bool {
  self.count_ones() == self.piece_count
}

///|
/// Peer wire message (BEP-3 + BEP-10 Extended).
#derive(Eq, @debug.Debug)
pub(all) enum Message {
  KeepAlive
  Choke
  Unchoke
  Interested
  NotInterested
  Have(Int32)
  Bitfield(Bytes)
  Request(index~ : Int32, begin~ : Int32, length~ : Int32)
  Piece(index~ : Int32, begin~ : Int32, block~ : Bytes)
  Cancel(index~ : Int32, begin~ : Int32, length~ : Int32)
  Port(Int32)
  Extended(ext_id~ : Byte, payload~ : Bytes)
}

///|
/// Encode a single length-prefixed peer wire frame.
pub fn encode_message(msg : Message) -> Bytes {
  let buf = Buffer()
  match msg {
    KeepAlive => @fixed.write_u32(buf, 0U, order=@fixed.Order::Big)
    Choke => {
      @fixed.write_u32(buf, 1U, order=@fixed.Order::Big)
      buf.write_byte(b'\x00')
    }
    Unchoke => {
      @fixed.write_u32(buf, 1U, order=@fixed.Order::Big)
      buf.write_byte(b'\x01')
    }
    Interested => {
      @fixed.write_u32(buf, 1U, order=@fixed.Order::Big)
      buf.write_byte(b'\x02')
    }
    NotInterested => {
      @fixed.write_u32(buf, 1U, order=@fixed.Order::Big)
      buf.write_byte(b'\x03')
    }
    Have(idx) => {
      @fixed.write_u32(buf, 5U, order=@fixed.Order::Big)
      buf.write_byte(b'\x04')
      @fixed.write_u32(buf, idx.reinterpret_as_uint(), order=@fixed.Order::Big)
    }
    Bitfield(bits) => {
      @fixed.write_u32(
        buf,
        (1 + bits.length()).reinterpret_as_uint(),
        order=@fixed.Order::Big,
      )
      buf.write_byte(b'\x05')
      buf.write_bytesview(bits)
    }
    Request(index~, begin~, length~) => {
      @fixed.write_u32(buf, 13U, order=@fixed.Order::Big)
      buf.write_byte(b'\x06')
      @fixed.write_u32(
        buf,
        index.reinterpret_as_uint(),
        order=@fixed.Order::Big,
      )
      @fixed.write_u32(
        buf,
        begin.reinterpret_as_uint(),
        order=@fixed.Order::Big,
      )
      @fixed.write_u32(
        buf,
        length.reinterpret_as_uint(),
        order=@fixed.Order::Big,
      )
    }
    Piece(index~, begin~, block~) => {
      @fixed.write_u32(
        buf,
        (9 + block.length()).reinterpret_as_uint(),
        order=@fixed.Order::Big,
      )
      buf.write_byte(b'\x07')
      @fixed.write_u32(
        buf,
        index.reinterpret_as_uint(),
        order=@fixed.Order::Big,
      )
      @fixed.write_u32(
        buf,
        begin.reinterpret_as_uint(),
        order=@fixed.Order::Big,
      )
      buf.write_bytesview(block)
    }
    Cancel(index~, begin~, length~) => {
      @fixed.write_u32(buf, 13U, order=@fixed.Order::Big)
      buf.write_byte(b'\x08')
      @fixed.write_u32(
        buf,
        index.reinterpret_as_uint(),
        order=@fixed.Order::Big,
      )
      @fixed.write_u32(
        buf,
        begin.reinterpret_as_uint(),
        order=@fixed.Order::Big,
      )
      @fixed.write_u32(
        buf,
        length.reinterpret_as_uint(),
        order=@fixed.Order::Big,
      )
    }
    Port(port) => {
      @fixed.write_u32(buf, 3U, order=@fixed.Order::Big)
      buf.write_byte(b'\x09')
      @fixed.write_u16(buf, port, order=@fixed.Order::Big)
    }
    Extended(ext_id~, payload~) => {
      @fixed.write_u32(
        buf,
        (2 + payload.length()).reinterpret_as_uint(),
        order=@fixed.Order::Big,
      )
      buf.write_byte(b'\x14')
      buf.write_byte(ext_id)
      buf.write_bytesview(payload)
    }
  }
  buf.to_bytes()
}

///|
/// Decode one length-prefixed peer wire frame from `raw`, returning `Some((msg, consumed))` or `None` if incomplete.
pub fn decode_frame(
  raw : BytesView,
  max_frame~ : Int32 = 2 * 1024 * 1024,
) -> (Message, Int32)? raise @spec.Refused {
  if raw.length() < 4 {
    return None
  }
  let len_u = @fixed.read_u32(raw, at=0, order=@fixed.Order::Big).unwrap()
  let len = len_u.reinterpret_as_int()
  if len < 0 || len > max_frame {
    raise @spec.Refused::LimitExceeded(limit=max_frame, got=len)
  }
  if raw.length() < 4 + len {
    return None
  }
  if len == 0 {
    return Some((Message::KeepAlive, 4))
  }
  let id = raw[4].to_int()
  let body = raw[5:4 + len]
  let msg = match id {
    0 => Message::Choke
    1 => Message::Unchoke
    2 => Message::Interested
    3 => Message::NotInterested
    4 => {
      if body.length() != 4 {
        raise @spec.Refused::Malformed(at=4, detail="Have requires 4B payload")
      }
      Message::Have(
        @fixed.read_u32(body, at=0, order=@fixed.Order::Big)
        .unwrap()
        .reinterpret_as_int(),
      )
    }
    5 => Message::Bitfield(body.to_owned())
    6 => {
      if body.length() != 12 {
        raise @spec.Refused::Malformed(
          at=4,
          detail="Request requires 12B payload",
        )
      }
      Message::Request(
        index=@fixed.read_u32(body, at=0, order=@fixed.Order::Big)
          .unwrap()
          .reinterpret_as_int(),
        begin=@fixed.read_u32(body, at=4, order=@fixed.Order::Big)
          .unwrap()
          .reinterpret_as_int(),
        length=@fixed.read_u32(body, at=8, order=@fixed.Order::Big)
          .unwrap()
          .reinterpret_as_int(),
      )
    }
    7 => {
      if body.length() < 8 {
        raise @spec.Refused::Malformed(at=4, detail="Piece missing header")
      }
      Message::Piece(
        index=@fixed.read_u32(body, at=0, order=@fixed.Order::Big)
          .unwrap()
          .reinterpret_as_int(),
        begin=@fixed.read_u32(body, at=4, order=@fixed.Order::Big)
          .unwrap()
          .reinterpret_as_int(),
        block=body[8:].to_owned(),
      )
    }
    8 => {
      if body.length() != 12 {
        raise @spec.Refused::Malformed(
          at=4,
          detail="Cancel requires 12B payload",
        )
      }
      Message::Cancel(
        index=@fixed.read_u32(body, at=0, order=@fixed.Order::Big)
          .unwrap()
          .reinterpret_as_int(),
        begin=@fixed.read_u32(body, at=4, order=@fixed.Order::Big)
          .unwrap()
          .reinterpret_as_int(),
        length=@fixed.read_u32(body, at=8, order=@fixed.Order::Big)
          .unwrap()
          .reinterpret_as_int(),
      )
    }
    9 => {
      if body.length() != 2 {
        raise @spec.Refused::Malformed(at=4, detail="Port requires 2B payload")
      }
      Message::Port(
        @fixed.read_u16(body, at=0, order=@fixed.Order::Big).unwrap(),
      )
    }
    20 => {
      if body.length() < 1 {
        raise @spec.Refused::Malformed(
          at=4,
          detail="Extended missing extension id",
        )
      }
      Message::Extended(ext_id=body[0], payload=body[1:].to_owned())
    }
    _ => raise @spec.Refused::Unsupported("unknown peer wire message id")
  }
  Some((msg, 4 + len))
}

///|
/// Encode a BEP-11 `ut_pex` peer exchange payload (IPv4 added/dropped peers).
pub fn encode_ut_pex(
  added : Array[@moonip.AddrPort],
  dropped : Array[@moonip.AddrPort],
) -> Bytes {
  let flags = Bytes::make(added.length(), b'\x00')
  @bencode.encode(
    @bencode.Value::Dict([
      (b"added", @bencode.Value::Str(@tracker.encode_compact_v4(added))),
      (b"added.f", @bencode.Value::Str(flags)),
      (b"dropped", @bencode.Value::Str(@tracker.encode_compact_v4(dropped))),
    ]),
  )
}

///|
/// Decode a BEP-11 `ut_pex` peer exchange payload into `(added, dropped)`.
pub fn decode_ut_pex(
  raw : BytesView,
) -> (Array[@moonip.AddrPort], Array[@moonip.AddrPort]) raise @spec.Refused {
  let root = @bencode.decode(raw, strict=false)
  let added = match root.get_str_key("added").bind(fn(v) { v.as_bytes() }) {
    Some(b) => @tracker.decode_compact_v4(b[:])
    None => []
  }
  let dropped = match root.get_str_key("dropped").bind(fn(v) { v.as_bytes() }) {
    Some(b) => @tracker.decode_compact_v4(b[:])
    None => []
  }
  (added, dropped)
}

///|
/// Sans-I/O per-peer session state machine tracking choking, interest, and availability.
pub struct PeerSession {
  mut am_choking : Bool
  mut am_interested : Bool
  mut peer_choking : Bool
  mut peer_interested : Bool
  remote_have : Bitfield
  mut downloaded : Int64
  mut uploaded : Int64
}

///|
/// Create a new peer session initialized to BitTorrent defaults (both sides choked, uninterested).
pub fn PeerSession::new(piece_count : Int32) -> PeerSession {
  {
    am_choking: true,
    am_interested: false,
    peer_choking: true,
    peer_interested: false,
    remote_have: Bitfield::new(piece_count),
    downloaded: 0L,
    uploaded: 0L,
  }
}

///|
/// Process an incoming peer wire message and update session state.

///|
/// Update local choking flag.
pub fn PeerSession::set_choking(self : PeerSession, v : Bool) -> Unit {
  self.am_choking = v
}

///|
/// Update local interest flag.
pub fn PeerSession::set_interested(self : PeerSession, v : Bool) -> Unit {
  self.am_interested = v
}

///|
/// Account outbound payload bytes.
pub fn PeerSession::record_upload(self : PeerSession, n : Int64) -> Unit {
  self.uploaded = self.uploaded + n
}

///|
/// Process an incoming peer wire message and update session state.
pub fn PeerSession::apply(self : PeerSession, msg : Message) -> Unit {
  match msg {
    Choke => self.peer_choking = true
    Unchoke => self.peer_choking = false
    Interested => self.peer_interested = true
    NotInterested => self.peer_interested = false
    Have(idx) => self.remote_have.set(idx)
    Bitfield(raw) => {
      let n = self.remote_have.piece_count
      for i = 0; i < n; i = i + 1 {
        let bi = i / 8
        let bit = 7 - i % 8
        if bi < raw.length() && ((raw[bi].to_int() >> bit) & 1) != 0 {
          self.remote_have.set(i)
        }
      }
    }
    Piece(index=_, begin=_, block~) =>
      self.downloaded = self.downloaded + block.length().to_int64()
    _ => ()
  }
}

///|
/// Select the rarest missing piece available in `peer_bitfields`, or `None` if complete/unavailable.
pub fn pick_rarest_piece(
  local_have : Bitfield,
  peer_bitfields : Array[Bitfield],
) -> Int32? {
  let mut best_idx = -1
  let mut best_freq = 2147483647
  for i = 0; i < local_have.piece_count; i = i + 1 {
    if local_have.has(i) {
      continue
    }
    let mut freq = 0
    for j = 0; j < peer_bitfields.length(); j = j + 1 {
      if peer_bitfields[j].has(i) {
        freq = freq + 1
      }
    }
    if freq > 0 && freq < best_freq {
      best_freq = freq
      best_idx = i
    }
  }
  if best_idx >= 0 {
    Some(best_idx)
  } else {
    None
  }
}
