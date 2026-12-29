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
/// Create a handshake with BEP-10, BEP-6 Fast, and BEP-5 DHT bits configurable.
pub fn Handshake::new(
  info_hash : Bytes,
  peer_id : Bytes,
  enable_extensions~ : Bool = true,
  enable_dht~ : Bool = true,
  enable_fast~ : Bool = true,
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
  if enable_fast {
    res[7] = (res[7].to_int() | 0x04).to_byte()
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
/// Return true when the peer advertises BEP-6 Fast Extension support.
pub fn Handshake::supports_fast(self : Handshake) -> Bool {
  (self.reserved[7].to_int() & 0x04) != 0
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
/// Decode one length-prefixed peer wire frame from `raw`.
pub fn decode_frame(
  raw : BytesView,
  max_frame~ : Int32 = 2 * 1024 * 1024,
) -> (Message, Int32)? raise @spec.Refused {
  if raw.length() < 4 {
    return None
  }
  let len = @fixed.read_u32(raw, at=0, order=@fixed.Order::Big)
    .unwrap()
    .reinterpret_as_int()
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
