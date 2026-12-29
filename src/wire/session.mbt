///|
/// Tracked in-flight sub-block request inside a `PeerSession` pipeline.
#derive(Eq, @debug.Debug)
pub(all) struct InFlightReq {
  index : Int32
  begin : Int32
  length : Int32
  sent_at_ms : Int64
}

///|
/// Sans-I/O per-peer session state machine with pipelined request queue,
/// timeout reclamation, and sliding-window byte counters.
pub struct PeerSession {
  mut am_choking : Bool
  mut am_interested : Bool
  mut peer_choking : Bool
  mut peer_interested : Bool
  remote_have : Bitfield
  mut downloaded : Int64
  mut uploaded : Int64
  mut max_in_flight : Int32
  in_flight : Array[InFlightReq]
  mut last_rx_ms : Int64
}

///|
/// Create a new peer session initialized to BitTorrent defaults.
pub fn PeerSession::new(
  piece_count : Int32,
  max_in_flight~ : Int32 = 16,
) -> PeerSession {
  {
    am_choking: true,
    am_interested: false,
    peer_choking: true,
    peer_interested: false,
    remote_have: Bitfield::new(piece_count),
    downloaded: 0L,
    uploaded: 0L,
    max_in_flight,
    in_flight: [],
    last_rx_ms: 0L,
  }
}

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
/// Check whether the session can issue another pipelined sub-block request.
pub fn PeerSession::can_request(self : PeerSession) -> Bool {
  !self.peer_choking && self.in_flight.length() < self.max_in_flight
}

///|
/// Queue an outbound sub-block request in the pipeline if capacity permits.
pub fn PeerSession::enqueue_request(
  self : PeerSession,
  index : Int32,
  begin : Int32,
  length : Int32,
  now_ms : Int64,
) -> Bool {
  if !self.can_request() {
    return false
  }
  for i = 0; i < self.in_flight.length(); i = i + 1 {
    let r = self.in_flight[i]
    if r.index == index && r.begin == begin && r.length == length {
      return false
    }
  }
  self.in_flight.push({ index, begin, length, sent_at_ms: now_ms, })
  true
}

///|
/// Reclaim any in-flight requests older than `timeout_ms` and return them for retry.
pub fn PeerSession::reap_timed_out(
  self : PeerSession,
  now_ms : Int64,
  timeout_ms : Int64,
) -> Array[InFlightReq] {
  let expired : Array[InFlightReq] = []
  let mut i = 0
  while i < self.in_flight.length() {
    if now_ms - self.in_flight[i].sent_at_ms >= timeout_ms {
      expired.push(self.in_flight.remove(i))
    } else {
      i = i + 1
    }
  }
  expired
}

///|
/// Adapt pipeline depth `max_in_flight` from measured rate (bytes/sec) and RTT (ms).
pub fn PeerSession::tune_pipeline(
  self : PeerSession,
  rate_bps : Int64,
  rtt_ms : Int64,
  block_size~ : Int64 = 16384L,
) -> Int32 {
  let bdp = rate_bps * rtt_ms / 1000L
  let target = (bdp / block_size).to_int() + 4
  let clamped = if target < 4 { 4 } else if target > 256 { 256 } else { target }
  self.max_in_flight = clamped
  clamped
}

///|
/// Process an incoming peer wire message and update session & pipeline state.
pub fn PeerSession::apply(
  self : PeerSession,
  msg : Message,
  now_ms~ : Int64 = 0L,
) -> Unit {
  if now_ms > 0L {
    self.last_rx_ms = now_ms
  }
  match msg {
    Choke => {
      self.peer_choking = true
      self.in_flight.clear()
    }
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
    Piece(index~, begin~, block~) => {
      self.downloaded = self.downloaded + block.length().to_int64()
      for i = 0; i < self.in_flight.length(); i = i + 1 {
        let r = self.in_flight[i]
        if r.index == index && r.begin == begin {
          let _ = self.in_flight.remove(i)
          break
        }
      }
    }
    _ => ()
  }
}

///|
/// Select the rarest missing piece available in `peer_bitfields`, or `None`.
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
