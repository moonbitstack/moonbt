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
/// Sans-I/O BEP-29 uTP connection state machine with SACK out-of-order reassembly
/// and 3-duplicate-ACK fast retransmit detection.
pub struct UtpConn {
  mut state : ConnState
  recv_id : Int32
  send_id : Int32
  mut seq_nr : Int32
  mut ack_nr : Int32
  mut last_ack_seen : Int32
  mut dup_ack_count : Int32
  mut fast_retransmit_needed : Bool
  ooo_buf : Map[Int32, Bytes]
  delivered : Array[Bytes]
  outbox : Array[Packet]
  ledbat : LedbatController
}

///|
/// Initialize an outbound uTP connection with the given `recv_id`.
pub fn UtpConn::new(recv_id : Int32, initial_seq~ : Int32 = 1) -> UtpConn {
  {
    state: ConnState::Idle,
    recv_id: recv_id & 0xffff,
    send_id: (recv_id + 1) & 0xffff,
    seq_nr: initial_seq & 0xffff,
    ack_nr: 0,
    last_ack_seen: 0,
    dup_ack_count: 0,
    fast_retransmit_needed: false,
    ooo_buf: {},
    delivered: [],
    outbox: [],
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
/// Build a 4-byte BEP-29 SACK bitmask covering up to 32 packets after `ack_nr + 1`.
pub fn UtpConn::build_sack(self : UtpConn) -> Bytes? {
  if self.ooo_buf.length() == 0 {
    return None
  }
  let bits = FixedArray::make(4, b'\x00')
  let mut any = false
  for i = 0; i < 32; i = i + 1 {
    let seq = (self.ack_nr + 2 + i) & 0xffff
    if self.ooo_buf.contains(seq) {
      bits[i >> 3] = (bits[i >> 3].to_int() | (1 << (i & 7))).to_byte()
      any = true
    }
  }
  if any {
    Some(Bytes::from_array(bits[:].to_owned()))
  } else {
    None
  }
}

///|
/// Drain all in-order delivered payloads accumulated from incoming `Data` packets.
pub fn UtpConn::take_delivered(self : UtpConn) -> Array[Bytes] {
  let out = self.delivered.copy()
  self.delivered.clear()
  out
}

///|
/// Drain queued outbound packets generated via `SwarmTransport::send_bytes`.
pub fn UtpConn::drain_outbox(self : UtpConn) -> Array[Packet] {
  let out = self.outbox.copy()
  self.outbox.clear()
  out
}

///|
fn UtpConn::ingest_data(
  self : UtpConn,
  seq_nr : Int32,
  payload : Bytes,
) -> Unit {
  let expected = (self.ack_nr + 1) & 0xffff
  if seq_nr == expected {
    if payload.length() > 0 {
      self.delivered.push(payload)
    }
    self.ack_nr = seq_nr
    while true {
      let next_seq = (self.ack_nr + 1) & 0xffff
      match self.ooo_buf.get(next_seq) {
        Some(p) => {
          self.ooo_buf.remove(next_seq)
          if p.length() > 0 {
            self.delivered.push(p)
          }
          self.ack_nr = next_seq
        }
        None => break
      }
    }
  } else if ((seq_nr - expected) & 0xffff) < 0x8000 {
    self.ooo_buf.set(seq_nr, payload)
  }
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
      self.last_ack_seen = pkt.ack_nr
      None
    }
    (Connected, State) => {
      if pkt.ack_nr == self.last_ack_seen {
        self.dup_ack_count = self.dup_ack_count + 1
        if self.dup_ack_count >= 3 {
          self.fast_retransmit_needed = true
        }
      } else {
        self.last_ack_seen = pkt.ack_nr
        self.dup_ack_count = 0
        self.fast_retransmit_needed = false
      }
      None
    }
    (SynRecv, Data) => {
      self.state = ConnState::Connected
      self.ingest_data(pkt.seq_nr, pkt.payload)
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
        sack: self.build_sack(),
        payload: b"",
      })
    }
    (Connected, Data) => {
      self.ingest_data(pkt.seq_nr, pkt.payload)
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
        sack: self.build_sack(),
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

///|
pub impl @spec.SwarmTransport for UtpConn with fn send_bytes(self, data) {
  if self.state != ConnState::Connected && self.state != ConnState::SynSent {
    raise @spec.Refused::BadState("uTP connection not open for send")
  }
  self.outbox.push({
    packet_type: PacketType::Data,
    version: 1,
    extension: 0,
    connection_id: self.send_id,
    timestamp_us: 0U,
    timestamp_diff_us: 0U,
    wnd_size: self.ledbat.cwnd.to_int().reinterpret_as_uint(),
    seq_nr: self.seq_nr,
    ack_nr: self.ack_nr,
    sack: None,
    payload: data,
  })
  self.seq_nr = (self.seq_nr + 1) & 0xffff
}

///|
pub impl @spec.SwarmTransport for UtpConn with fn close(self) {
  self.state = ConnState::Closed
}
