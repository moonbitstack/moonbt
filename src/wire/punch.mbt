///|
/// BEP-55 `ut_holepunch` message types.
#derive(Eq, @debug.Debug)
pub(all) enum HolepunchKind {
  Rendezvous
  Connect
  Error
}

///|
/// BEP-55 standard holepunch error codes.
#derive(Eq, @debug.Debug)
pub(all) enum HolepunchError {
  NoSuchPeer
  NotConnected
  NoSupport
  NoSelf
}

///|
/// Convert a `HolepunchError` to its BEP-55 wire integer.
pub fn HolepunchError::code(self : HolepunchError) -> UInt32 {
  match self {
    NoSuchPeer => 1U
    NotConnected => 2U
    NoSupport => 3U
    NoSelf => 4U
  }
}

///|
/// Decode a BEP-55 wire error code.
pub fn HolepunchError::from_code(
  c : UInt32,
) -> HolepunchError raise @spec.Refused {
  match c {
    1U => HolepunchError::NoSuchPeer
    2U => HolepunchError::NotConnected
    3U => HolepunchError::NoSupport
    4U => HolepunchError::NoSelf
    _ => raise @spec.Refused::Malformed(at=0, detail="unknown holepunch error")
  }
}

///|
/// BEP-55 `ut_holepunch` NAT traversal message.
#derive(Eq, @debug.Debug)
pub(all) struct HolepunchMsg {
  kind : HolepunchKind
  addr : @moonip.AddrPort
  err : HolepunchError?
}

///|
/// Encode a BEP-55 `ut_holepunch` payload for extension message `ext_id`.
pub fn encode_holepunch(ext_id : Byte, msg : HolepunchMsg) -> Message {
  let buf = Buffer(capacity=24)
  let t : Byte = match msg.kind {
    Rendezvous => b'\x00'
    Connect => b'\x01'
    Error => b'\x02'
  }
  buf.write_byte(t)
  if msg.addr.addr.is_v4() {
    buf.write_byte(b'\x00')
    buf.write_bytesview(msg.addr.addr.encode())
  } else {
    buf.write_byte(b'\x01')
    buf.write_bytesview(msg.addr.addr.encode())
  }
  @fixed.write_u16(buf, msg.addr.port, order=@fixed.Order::Big)
  let err_code = match msg.err {
    Some(e) => e.code()
    None => 0U
  }
  @fixed.write_u32(buf, err_code, order=@fixed.Order::Big)
  Message::Extended(ext_id~, payload=buf.to_bytes())
}

///|
/// Decode a BEP-55 `ut_holepunch` extension payload.
pub fn decode_holepunch(
  payload : BytesView,
) -> HolepunchMsg raise @spec.Refused {
  if payload.length() < 12 {
    raise @spec.Refused::OutOfBounds(offset=0, need=12, avail=payload.length())
  }
  let kind = match payload[0] {
    b'\x00' => HolepunchKind::Rendezvous
    b'\x01' => HolepunchKind::Connect
    b'\x02' => HolepunchKind::Error
    _ => raise @spec.Refused::Malformed(at=0, detail="invalid holepunch type")
  }
  let addr_len = match payload[1] {
    b'\x00' => 4
    b'\x01' => 16
    _ =>
      raise @spec.Refused::Malformed(at=1, detail="invalid holepunch addr type")
  }
  let need = 2 + addr_len + 2 + 4
  if payload.length() < need {
    raise @spec.Refused::OutOfBounds(offset=0, need~, avail=payload.length())
  }
  let ip = @moonip.Addr::decode(payload[2:2 + addr_len]) catch {
    e => raise @spec.Refused::Malformed(at=2, detail=e.to_string())
  }
  let port = @fixed.read_u16(payload, at=2 + addr_len, order=@fixed.Order::Big).unwrap()
  let addr = @moonip.AddrPort::new(ip, port) catch {
    e => raise @spec.Refused::Malformed(at=2 + addr_len, detail=e.to_string())
  }
  let err_u = @fixed.read_u32(payload, at=4 + addr_len, order=@fixed.Order::Big).unwrap()
  let err = if kind == HolepunchKind::Error && err_u != 0U {
    Some(HolepunchError::from_code(err_u))
  } else {
    None
  }
  { kind, addr, err, }
}
