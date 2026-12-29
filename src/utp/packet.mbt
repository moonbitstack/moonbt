///|
/// BEP-29 uTP packet types.
#derive(Eq, @debug.Debug)
pub(all) enum PacketType {
  Data
  Fin
  State
  Reset
  Syn
}

///|
/// Convert packet type to its 4-bit wire nibble.
pub fn PacketType::code(self : PacketType) -> Int32 {
  match self {
    Data => 0
    Fin => 1
    State => 2
    Reset => 3
    Syn => 4
  }
}

///|
/// Parse a 4-bit wire nibble into a `PacketType`.
pub fn PacketType::from_code(c : Int32) -> PacketType raise @spec.Refused {
  match c {
    0 => PacketType::Data
    1 => PacketType::Fin
    2 => PacketType::State
    3 => PacketType::Reset
    4 => PacketType::Syn
    _ => raise @spec.Refused::Malformed(at=0, detail="invalid uTP packet type")
  }
}

///|
/// Fixed 20-byte BEP-29 uTP header plus optional payload and SACK extension.
#derive(Eq, @debug.Debug)
pub(all) struct Packet {
  packet_type : PacketType
  version : Int32
  extension : Int32
  connection_id : Int32
  timestamp_us : UInt32
  timestamp_diff_us : UInt32
  wnd_size : UInt32
  seq_nr : Int32
  ack_nr : Int32
  sack : Bytes?
  payload : Bytes
}

///|
/// Encode a BEP-29 uTP packet (header + optional SACK extension + payload).
pub fn Packet::encode(self : Packet) -> Bytes {
  let ext = match self.sack {
    Some(_) => 1
    None => self.extension
  }
  let buf = Buffer(capacity=20 + self.payload.length())
  buf.write_byte(
    ((self.packet_type.code() << 4) | (self.version & 0x0f)).to_byte(),
  )
  buf.write_byte(ext.to_byte())
  @fixed.write_u16(buf, self.connection_id, order=@fixed.Order::Big)
  @fixed.write_u32(buf, self.timestamp_us, order=@fixed.Order::Big)
  @fixed.write_u32(buf, self.timestamp_diff_us, order=@fixed.Order::Big)
  @fixed.write_u32(buf, self.wnd_size, order=@fixed.Order::Big)
  @fixed.write_u16(buf, self.seq_nr, order=@fixed.Order::Big)
  @fixed.write_u16(buf, self.ack_nr, order=@fixed.Order::Big)
  match self.sack {
    Some(s) => {
      buf.write_byte(b'\x00')
      buf.write_byte(s.length().to_byte())
      buf.write_bytesview(s)
    }
    None => ()
  }
  buf.write_bytesview(self.payload)
  buf.to_bytes()
}

///|
/// Decode a BEP-29 uTP packet including optional SACK (extension 1) blocks.
pub fn Packet::decode(raw : BytesView) -> Packet raise @spec.Refused {
  if raw.length() < 20 {
    raise @spec.Refused::OutOfBounds(offset=0, need=20, avail=raw.length())
  }
  let b0 = raw[0].to_int()
  let packet_type = PacketType::from_code((b0 >> 4) & 0x0f)
  let version = b0 & 0x0f
  if version != 1 {
    raise @spec.Refused::Unsupported("uTP version must be 1")
  }
  let mut ext = raw[1].to_int()
  let connection_id = @fixed.read_u16(raw, at=2, order=@fixed.Order::Big).unwrap()
  let timestamp_us = @fixed.read_u32(raw, at=4, order=@fixed.Order::Big).unwrap()
  let timestamp_diff_us = @fixed.read_u32(raw, at=8, order=@fixed.Order::Big).unwrap()
  let wnd_size = @fixed.read_u32(raw, at=12, order=@fixed.Order::Big).unwrap()
  let seq_nr = @fixed.read_u16(raw, at=16, order=@fixed.Order::Big).unwrap()
  let ack_nr = @fixed.read_u16(raw, at=18, order=@fixed.Order::Big).unwrap()
  let mut off = 20
  let mut sack : Bytes? = None
  while ext != 0 {
    if off + 2 > raw.length() {
      raise @spec.Refused::OutOfBounds(
        offset=off,
        need=2,
        avail=raw.length() - off,
      )
    }
    let next_ext = raw[off].to_int()
    let ext_len = raw[off + 1].to_int()
    off = off + 2
    if off + ext_len > raw.length() {
      raise @spec.Refused::OutOfBounds(
        offset=off,
        need=ext_len,
        avail=raw.length() - off,
      )
    }
    if ext == 1 {
      sack = Some(raw[off:off + ext_len].to_owned())
    }
    off = off + ext_len
    ext = next_ext
  }
  {
    packet_type,
    version,
    extension: 0,
    connection_id,
    timestamp_us,
    timestamp_diff_us,
    wnd_size,
    seq_nr,
    ack_nr,
    sack,
    payload: raw[off:].to_owned(),
  }
}
