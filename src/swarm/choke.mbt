///|
/// Per-peer transfer rate metrics consumed by the Tit-for-Tat choker.
#derive(Eq, @debug.Debug)
pub(all) struct PeerStats {
  peer_id : Int32
  interested : Bool
  down_bps : Int64
  up_bps : Int64
  last_block_ms : Int64
  is_snubbed : Bool
}

///|
/// Cohen Tit-for-Tat choking scheduler:
/// - 10s regular unchoke slots ranked by download rate (or upload rate when seeding)
/// - 30s rotating optimistic unchoke slot
/// - 60s snubbing detection
pub struct ChokeScheduler {
  regular_slots : Int32
  optimistic_slots : Int32
  mut last_unchoke_ms : Int64
  mut last_optimistic_ms : Int64
  mut optimistic_peer : Int32?
  snub_timeout_ms : Int64
}

///|
/// Create a `ChokeScheduler` with standard BitTorrent defaults (4 regular + 1 optimistic).
pub fn ChokeScheduler::new(
  regular_slots~ : Int32 = 4,
  optimistic_slots~ : Int32 = 1,
  snub_timeout_ms~ : Int64 = 60_000L,
) -> ChokeScheduler {
  {
    regular_slots,
    optimistic_slots,
    last_unchoke_ms: 0L,
    last_optimistic_ms: 0L,
    optimistic_peer: None,
    snub_timeout_ms,
  }
}

///|
/// Mark peers that have not delivered a block within `snub_timeout_ms`.
pub fn ChokeScheduler::is_snubbed(
  self : ChokeScheduler,
  last_block_ms : Int64,
  now_ms : Int64,
) -> Bool {
  now_ms - last_block_ms >= self.snub_timeout_ms
}

///|
/// Compute the set of peer IDs to unchoke for this round.
pub fn ChokeScheduler::select_unchoked(
  self : ChokeScheduler,
  peers : Array[PeerStats],
  now_ms : Int64,
  is_seeding~ : Bool = false,
) -> Array[Int32] {
  self.last_unchoke_ms = now_ms
  let interested : Array[PeerStats] = []
  for i = 0; i < peers.length(); i = i + 1 {
    if peers[i].interested {
      interested.push(peers[i])
    }
  }
  interested.sort_by(fn(a, b) {
    let ra = if is_seeding { a.up_bps } else { a.down_bps }
    let rb = if is_seeding { b.up_bps } else { b.down_bps }
    if rb < ra {
      -1
    } else if rb > ra {
      1
    } else {
      0
    }
  })
  let chosen : Array[Int32] = []
  let mut i = 0
  while i < interested.length() && chosen.length() < self.regular_slots {
    if is_seeding || !interested[i].is_snubbed {
      chosen.push(interested[i].peer_id)
    }
    i = i + 1
  }
  if self.optimistic_slots > 0 {
    let rotate = self.optimistic_peer is None ||
      now_ms - self.last_optimistic_ms >= 30_000L
    if rotate {
      self.last_optimistic_ms = now_ms
      self.optimistic_peer = None
      for j = 0; j < interested.length(); j = j + 1 {
        let pid = interested[j].peer_id
        let mut already = false
        for k = 0; k < chosen.length(); k = k + 1 {
          if chosen[k] == pid {
            already = true
            break
          }
        }
        if !already {
          self.optimistic_peer = Some(pid)
          break
        }
      }
    }
    match self.optimistic_peer {
      Some(op) => {
        let mut present = false
        for k = 0; k < chosen.length(); k = k + 1 {
          if chosen[k] == op {
            present = true
            break
          }
        }
        if !present {
          chosen.push(op)
        }
      }
      None => ()
    }
  }
  chosen
}

///|
/// BEP-40 canonical peer priority computed via CRC32C over sorted masked IPv4/IPv6 pairs.
pub fn canonical_peer_priority(
  a : @moonip.AddrPort,
  b : @moonip.AddrPort,
) -> UInt32 {
  let mask_addr = fn(addr : @moonip.Addr) -> Bytes {
    let raw = addr.encode()
    if addr.is_v4() {
      let out = Array::make(4, b'\x00')
      out[0] = raw[0]
      out[1] = raw[1]
      out[2] = (raw[2].to_int() & 0x55).to_byte()
      out[3] = (raw[3].to_int() & 0x55).to_byte()
      Bytes::from_array(out)
    } else {
      let out = Array::make(16, b'\x00')
      for i = 0; i < 6; i = i + 1 {
        out[i] = raw[i]
      }
      for i = 6; i < 16; i = i + 1 {
        out[i] = (raw[i].to_int() & 0x55).to_byte()
      }
      Bytes::from_array(out)
    }
  }
  let ma = mask_addr(a.addr)
  let mb = mask_addr(b.addr)
  let same_ip = a.addr == b.addr
  let buf = Buffer(capacity=32)
  if same_ip {
    let (p1, p2) = if a.port < b.port {
      (a.port, b.port)
    } else {
      (b.port, a.port)
    }
    buf.write_byte(((p1 >> 8) & 0xff).to_byte())
    buf.write_byte((p1 & 0xff).to_byte())
    buf.write_byte(((p2 >> 8) & 0xff).to_byte())
    buf.write_byte((p2 & 0xff).to_byte())
  } else {
    let mut a_less = false
    for i = 0; i < ma.length() && i < mb.length(); i = i + 1 {
      if ma[i].to_int() < mb[i].to_int() {
        a_less = true
        break
      } else if ma[i].to_int() > mb[i].to_int() {
        break
      }
    }
    if a_less {
      buf.write_bytesview(ma)
      buf.write_bytesview(mb)
    } else {
      buf.write_bytesview(mb)
      buf.write_bytesview(ma)
    }
  }
  @crc32.crc32(buf.to_bytes()[:], kind=@crc32.Kind::Castagnoli)
}

///|
/// Token bucket rate limiter for global and per-torrent bandwidth shaping.
pub struct TokenBucket {
  rate_bps : Int64
  capacity : Int64
  mut tokens : Int64
  mut last_ms : Int64
}

///|
/// Create a rate limiter allowing `rate_bps` bytes/sec (`0` = unlimited).
pub fn TokenBucket::new(
  rate_bps : Int64,
  burst~ : Int64 = 0L,
  now_ms~ : Int64 = 0L,
) -> TokenBucket {
  let cap = if burst > 0L { burst } else { rate_bps }
  { rate_bps, capacity: cap, tokens: cap, last_ms: now_ms, }
}

///|
/// Attempt to consume `bytes` tokens at `now_ms`. Returns true if allowed.
pub fn TokenBucket::allow(
  self : TokenBucket,
  bytes : Int64,
  now_ms : Int64,
) -> Bool {
  if self.rate_bps <= 0L {
    return true
  }
  if now_ms > self.last_ms {
    let dt = now_ms - self.last_ms
    let added = self.rate_bps * dt / 1000L
    let next = self.tokens + added
    self.tokens = if next > self.capacity { self.capacity } else { next }
    self.last_ms = now_ms
  }
  if self.tokens >= bytes {
    self.tokens = self.tokens - bytes
    true
  } else {
    false
  }
}
