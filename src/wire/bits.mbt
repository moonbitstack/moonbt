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
/// Subscript alias for `Bitfield::has`.
#alias("_[_]")
pub fn Bitfield::at(self : Bitfield, idx : Int32) -> Bool {
  self.has(idx)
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
