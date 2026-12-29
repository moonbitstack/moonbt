///|
/// Three-mode piece selection policy for BitTorrent downloading.
#derive(Eq, @debug.Debug)
pub(all) enum PickMode {
  Rarest
  Sequential
  Endgame
}

///|
/// Sub-block download request descriptor produced by `PiecePicker`.
#derive(Eq, @debug.Debug)
pub(all) struct BlockReq {
  index : Int32
  begin : Int32
  length : Int32
}

///|
/// Open strategy contract enabling custom media seek or priority curves.
pub(open) trait PieceStrategy {
  fn pick_piece(Self, @wire.Bitfield, Array[@wire.Bitfield]) -> Int32?
}

///|
/// Three-mode adaptive piece & 16 KiB block picker supporting:
/// - Rarest-first swarm health mode
/// - Sequential streaming mode with head/tail priority (e.g. MP4 `moov` atoms)
/// - Endgame duplicate-request mode with `Cancel` fan-out tracking
pub struct PiecePicker {
  piece_count : Int32
  piece_length : Int32
  total_length : Int64
  block_size : Int32
  mut mode : PickMode
  have : @wire.Bitfield
  requested : Map[String, Array[Int32]]
  received : Map[String, Bool]
  mut stream_cursor : Int32
  head_priority : Int32
  tail_priority : Int32
}

///|
/// Create a `PiecePicker` for a torrent of `total_length` bytes.
pub fn PiecePicker::new(
  piece_count : Int32,
  piece_length : Int32,
  total_length : Int64,
  block_size~ : Int32 = 16384,
  mode~ : PickMode = PickMode::Rarest,
) -> PiecePicker {
  {
    piece_count,
    piece_length,
    total_length,
    block_size,
    mode,
    have: @wire.Bitfield::new(piece_count),
    requested: {},
    received: {},
    stream_cursor: 0,
    head_priority: 1,
    tail_priority: 1,
  }
}

///|
fn block_key(index : Int32, begin : Int32) -> String {
  "\{index}:\{begin}"
}

///|
/// Return the byte length of piece `index` (handles shorter final piece).
pub fn PiecePicker::piece_len(self : PiecePicker, index : Int32) -> Int32 {
  if index < 0 || index >= self.piece_count {
    return 0
  }
  let start = index.to_int64() * self.piece_length.to_int64()
  let rem = self.total_length - start
  if rem < self.piece_length.to_int64() {
    rem.to_int()
  } else {
    self.piece_length
  }
}

///|
/// Return the number of sub-blocks in piece `index`.
pub fn PiecePicker::block_count(self : PiecePicker, index : Int32) -> Int32 {
  let plen = self.piece_len(index)
  if plen <= 0 {
    0
  } else {
    (plen + self.block_size - 1) / self.block_size
  }
}

///|
/// Switch selection mode (`Rarest`, `Sequential`, or `Endgame`).
pub fn PiecePicker::set_mode(self : PiecePicker, mode : PickMode) -> Unit {
  self.mode = mode
}

///|
/// Advance the sequential streaming playback cursor.
pub fn PiecePicker::seek(self : PiecePicker, piece_index : Int32) -> Unit {
  if piece_index >= 0 && piece_index < self.piece_count {
    self.stream_cursor = piece_index
  }
}

///|
/// Mark a piece as verified and complete.
pub fn PiecePicker::mark_have(self : PiecePicker, index : Int32) -> Unit {
  self.have.set(index)
  let bc = self.block_count(index)
  for b = 0; b < bc; b = b + 1 {
    let k = block_key(index, b * self.block_size)
    self.requested.remove(k)
    self.received.set(k, true)
  }
}

///|
/// Record a received block and return peer IDs that should receive `Cancel` (endgame fan-out).
pub fn PiecePicker::mark_block_received(
  self : PiecePicker,
  index : Int32,
  begin : Int32,
  from_peer : Int32,
) -> Array[Int32] {
  let k = block_key(index, begin)
  self.received.set(k, true)
  let cancels : Array[Int32] = []
  match self.requested.get(k) {
    Some(peers) => {
      for i = 0; i < peers.length(); i = i + 1 {
        if peers[i] != from_peer {
          cancels.push(peers[i])
        }
      }
      self.requested.remove(k)
    }
    None => ()
  }
  cancels
}

///|
/// Pick the next piece index for `peer_have` according to active mode or custom strategy.
pub fn PiecePicker::pick_piece(
  self : PiecePicker,
  peer_have : @wire.Bitfield,
  all_peers : Array[@wire.Bitfield],
  custom? : &PieceStrategy,
) -> Int32? {
  match custom {
    Some(s) => return s.pick_piece(self.have, all_peers)
    None => ()
  }
  match self.mode {
    Rarest => {
      let mut best_idx = -1
      let mut best_freq = 2147483647
      for i = 0; i < self.piece_count; i = i + 1 {
        if self.have.has(i) || !peer_have.has(i) {
          continue
        }
        let mut freq = 0
        for j = 0; j < all_peers.length(); j = j + 1 {
          if all_peers[j].has(i) {
            freq = freq + 1
          }
        }
        if freq < best_freq {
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
    Sequential => {
      // Head/tail critical metadata pieces first (MP4 moov/ftyp)
      let head_end = if self.head_priority < self.piece_count {
        self.head_priority
      } else {
        self.piece_count
      }
      for i = 0; i < head_end; i = i + 1 {
        if !self.have.has(i) && peer_have.has(i) {
          return Some(i)
        }
      }
      let tail_start = if self.piece_count > self.tail_priority {
        self.piece_count - self.tail_priority
      } else {
        0
      }
      for i = tail_start; i < self.piece_count; i = i + 1 {
        if !self.have.has(i) && peer_have.has(i) {
          return Some(i)
        }
      }
      // Sliding window forward from playback cursor
      for offset = 0; offset < self.piece_count; offset = offset + 1 {
        let idx = (self.stream_cursor + offset) % self.piece_count
        if !self.have.has(idx) && peer_have.has(idx) {
          return Some(idx)
        }
      }
      None
    }
    Endgame => {
      for i = 0; i < self.piece_count; i = i + 1 {
        if !self.have.has(i) && peer_have.has(i) {
          return Some(i)
        }
      }
      None
    }
  }
}

///|
/// Pick the next sub-block request for `peer_id`. In `Endgame` mode, allows
/// duplicate in-flight requests to race slow peers.
pub fn PiecePicker::next_block(
  self : PiecePicker,
  peer_id : Int32,
  peer_have : @wire.Bitfield,
  all_peers : Array[@wire.Bitfield],
) -> BlockReq? {
  // Prefer any unreceived block in Endgame mode
  if self.mode == PickMode::Endgame {
    for i = 0; i < self.piece_count; i = i + 1 {
      if self.have.has(i) || !peer_have.has(i) {
        continue
      }
      let plen = self.piece_len(i)
      let mut begin = 0
      while begin < plen {
        let len = if begin + self.block_size < plen {
          self.block_size
        } else {
          plen - begin
        }
        let k = block_key(i, begin)
        if !self.received.contains(k) {
          let list = match self.requested.get(k) {
            Some(a) => a
            None => {
              let a : Array[Int32] = []
              self.requested.set(k, a)
              a
            }
          }
          let mut already = false
          for p = 0; p < list.length(); p = p + 1 {
            if list[p] == peer_id {
              already = true
              break
            }
          }
          if !already {
            list.push(peer_id)
            return Some({ index: i, begin, length: len, })
          }
        }
        begin = begin + self.block_size
      }
    }
    return None
  }
  match self.pick_piece(peer_have, all_peers) {
    Some(i) => {
      let plen = self.piece_len(i)
      let mut begin = 0
      while begin < plen {
        let len = if begin + self.block_size < plen {
          self.block_size
        } else {
          plen - begin
        }
        let k = block_key(i, begin)
        if !self.received.contains(k) && !self.requested.contains(k) {
          self.requested.set(k, [peer_id])
          return Some({ index: i, begin, length: len, })
        }
        begin = begin + self.block_size
      }
      None
    }
    None => None
  }
}

///|
/// Return true when all pieces are verified complete.
pub fn PiecePicker::is_complete(self : PiecePicker) -> Bool {
  self.have.is_complete()
}
