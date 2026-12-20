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

///|
/// LEDBAT congestion control state (RFC 6817 / BEP-29, 100 ms target queuing delay).
pub struct LedbatController {
  target_us : Int64
  mut base_delay_us : Int64
  mut cwnd : Int64
  min_cwnd : Int64
  max_cwnd : Int64
}

///|
/// Create a LEDBAT controller with standard BEP-29 defaults (`target = 100 ms`).
pub fn LedbatController::new(
  initial_cwnd~ : Int64 = 3000L,
  min_cwnd~ : Int64 = 150L,
  max_cwnd~ : Int64 = 1_048_576L,
  target_us~ : Int64 = 100_000L,
) -> LedbatController {
  {
    target_us,
    base_delay_us: 9_223_372_036_854_775_807L,
    cwnd: initial_cwnd,
    min_cwnd,
    max_cwnd,
  }
}

///|
/// Apply a single ACK delay sample and update `cwnd` according to LEDBAT.
pub fn LedbatController::on_ack(
  self : LedbatController,
  delay_us : Int64,
  bytes_acked : Int64,
) -> Int64 {
  if delay_us < self.base_delay_us {
    self.base_delay_us = delay_us
  }
  let queuing_delay = delay_us - self.base_delay_us
  let off_target = (self.target_us - queuing_delay).to_double() /
    self.target_us.to_double()
  let safe_cwnd = if self.cwnd > 0L { self.cwnd.to_double() } else { 1.0 }
  let gain = 3000.0
  let delta = (gain * off_target * bytes_acked.to_double() / safe_cwnd).to_int64()
  let next = self.cwnd + delta
  self.cwnd = if next < self.min_cwnd {
    self.min_cwnd
  } else if next > self.max_cwnd {
    self.max_cwnd
  } else {
    next
  }
  self.cwnd
}

///|
/// Collapse `cwnd` back to `min_cwnd` on packet loss timeout.
pub fn LedbatController::on_timeout(self : LedbatController) -> Int64 {
  self.cwnd = self.min_cwnd
  self.cwnd
}

///|
/// Sans-I/O uTP connection lifecycle states.
#derive(Eq, @debug.Debug)
pub(all) enum ConnState {
  Idle
  SynSent
  SynRecv
  Connected
  FinSent
  Reset
  Closed
}

///|
/// Sans-I/O BEP-29 uTP connection state machine.
pub struct UtpConn {
  mut state : ConnState
  recv_id : Int32
  send_id : Int32
  mut seq_nr : Int32
  mut ack_nr : Int32
  ledbat : LedbatController
}

///|
/// Initialize an outbound uTP connection with the given `recv_id` (`send_id = recv_id + 1`).
pub fn UtpConn::new(recv_id : Int32, initial_seq~ : Int32 = 1) -> UtpConn {
  {
    state: ConnState::Idle,
    recv_id: recv_id & 0xffff,
    send_id: (recv_id + 1) & 0xffff,
    seq_nr: initial_seq & 0xffff,
    ack_nr: 0,
    ledbat: LedbatController::new(),
  }
}

///|
/// Build an outbound `ST_SYN` packet and transition to `SynSent`.
pub fn UtpConn::make_syn(self : UtpConn, now_us : UInt32) -> Packet {
  self.state = ConnState::SynSent
  let pkt : Packet = {
    packet_type: PacketType::Syn,
    version: 1,
    extension: 0,
    connection_id: self.recv_id,
    timestamp_us: now_us,
    timestamp_diff_us: 0U,
    wnd_size: self.ledbat.cwnd.to_int().reinterpret_as_uint(),
    seq_nr: self.seq_nr,
    ack_nr: 0,
    sack: None,
    payload: b"",
  }
  self.seq_nr = (self.seq_nr + 1) & 0xffff
  pkt
}

///|
/// Feed an incoming packet into the uTP state machine and return an optional response packet.
pub fn UtpConn::on_packet(
  self : UtpConn,
  pkt : Packet,
  now_us : UInt32,
) -> Packet? {
  match (self.state, pkt.packet_type) {
    (Idle, Syn) => {
      self.state = ConnState::SynRecv
      self.ack_nr = pkt.seq_nr
      let resp : Packet = {
        packet_type: PacketType::State,
        version: 1,
        extension: 0,
        connection_id: self.send_id,
        timestamp_us: now_us,
        timestamp_diff_us: now_us - pkt.timestamp_us,
        wnd_size: self.ledbat.cwnd.to_int().reinterpret_as_uint(),
        seq_nr: self.seq_nr,
        ack_nr: self.ack_nr,
        sack: None,
        payload: b"",
      }
      self.seq_nr = (self.seq_nr + 1) & 0xffff
      Some(resp)
    }
    (SynSent, State) => {
      self.state = ConnState::Connected
      self.ack_nr = pkt.seq_nr
      None
    }
    (SynRecv, Data) => {
      self.state = ConnState::Connected
      self.ack_nr = pkt.seq_nr
      Some({
        packet_type: PacketType::State,
        version: 1,
        extension: 0,
        connection_id: self.send_id,
        timestamp_us: now_us,
        timestamp_diff_us: now_us - pkt.timestamp_us,
        wnd_size: self.ledbat.cwnd.to_int().reinterpret_as_uint(),
        seq_nr: self.seq_nr,
        ack_nr: self.ack_nr,
        sack: None,
        payload: b"",
      })
    }
    (Connected, Data) => {
      self.ack_nr = pkt.seq_nr
      Some({
        packet_type: PacketType::State,
        version: 1,
        extension: 0,
        connection_id: self.send_id,
        timestamp_us: now_us,
        timestamp_diff_us: now_us - pkt.timestamp_us,
        wnd_size: self.ledbat.cwnd.to_int().reinterpret_as_uint(),
        seq_nr: self.seq_nr,
        ack_nr: self.ack_nr,
        sack: None,
        payload: b"",
      })
    }
    (_, Fin) => {
      self.state = ConnState::Closed
      self.ack_nr = pkt.seq_nr
      None
    }
    (_, Reset) => {
      self.state = ConnState::Reset
      None
    }
    _ => None
  }
}
