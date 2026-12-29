///|
/// Rotating HMAC-SHA1 secret key generator for BEP-5 `announce_peer` tokens.
pub struct TokenKey {
  secret : Bytes
}

///|
/// Create a `TokenKey` from arbitrary secret bytes.
pub fn TokenKey::new(secret : Bytes) -> TokenKey {
  { secret, }
}

///|
/// Derive a 20-byte anti-spoofing token bound to peer IP and time slot.
pub fn TokenKey::generate(
  self : TokenKey,
  ip : @moonip.Addr,
  slot : Int64,
) -> Bytes {
  let buf = Buffer()
  buf.write_bytesview(ip.encode())
  @fixed.write_i64(buf, slot, order=@fixed.Order::Big)
  @hmac.mac(self.secret[:], buf.to_bytes()[:], fn() { @sha1.Hasher::new() })
}

///|
/// Verify an `announce_peer` token against current or previous time slot.
pub fn TokenKey::verify(
  self : TokenKey,
  ip : @moonip.Addr,
  token : BytesView,
  slot : Int64,
) -> Bool {
  if token.length() != 20 {
    return false
  }
  let cur = self.generate(ip, slot)
  let prev = self.generate(ip, slot - 1L)
  let mut eq_cur = true
  let mut eq_prev = true
  for i = 0; i < 20; i = i + 1 {
    if cur[i] != token[i] {
      eq_cur = false
    }
    if prev[i] != token[i] {
      eq_prev = false
    }
  }
  eq_cur || eq_prev
}

///|
/// BEP-33 256-byte (2048-bit) Bloom filter used for DHT scrape cardinality estimates.
pub struct BloomFilter {
  bits : FixedArray[Byte]
}

///|
/// Create an empty 256-byte BEP-33 Bloom filter.
pub fn BloomFilter::new() -> BloomFilter {
  { bits: FixedArray::make(256, b'\x00'), }
}

///|
/// Load a 256-byte BEP-33 Bloom filter from wire bytes.
pub fn BloomFilter::from_bytes(
  raw : BytesView,
) -> BloomFilter raise @spec.Refused {
  if raw.length() != 256 {
    raise @spec.Refused::OutOfBounds(offset=0, need=256, avail=raw.length())
  }
  let bits = FixedArray::make(256, b'\x00')
  for i = 0; i < 256; i = i + 1 {
    bits[i] = raw[i]
  }
  { bits, }
}

///|
/// Export the 256-byte wire representation.
pub fn BloomFilter::to_bytes(self : BloomFilter) -> Bytes {
  Bytes::from_array(self.bits[:].to_owned())
}

///|
/// Insert an IP address into the filter using the BEP-33 SHA-1 double-hash rule.
pub fn BloomFilter::insert_ip(self : BloomFilter, ip : @moonip.Addr) -> Unit {
  let h = @sha1.hash(ip.encode())
  let i1 = (h[0].to_int() | (h[1].to_int() << 8)) & 0x7ff
  let i2 = (h[2].to_int() | (h[3].to_int() << 8)) & 0x7ff
  self.bits[i1 >> 3] = (self.bits[i1 >> 3].to_int() | (1 << (i1 & 7))).to_byte()
  self.bits[i2 >> 3] = (self.bits[i2 >> 3].to_int() | (1 << (i2 & 7))).to_byte()
}

///|
/// Estimate distinct peer cardinality using the BEP-33 formula:
/// `ln(c / m) / (k * ln(1 - 1/m))` with `m = 2048`, `k = 2`.
pub fn BloomFilter::estimate(self : BloomFilter) -> Double {
  let mut zeros = 0
  for i = 0; i < 256; i = i + 1 {
    let b = self.bits[i].to_int()
    for bit = 0; bit < 8; bit = bit + 1 {
      if ((b >> bit) & 1) == 0 {
        zeros = zeros + 1
      }
    }
  }
  let m = 2048.0
  let c = if zeros == 0 { 1.0 } else { zeros.to_double() }
  let num = @math.ln(c / m)
  let den = 2.0 * @math.ln(1.0 - 1.0 / m)
  num / den
}

///|
/// Sans-I/O iterative Kademlia lookup coordinator (`alpha` concurrent queries).
pub struct DhtLookup {
  target : NodeId
  alpha : Int32
  k : Int32
  candidates : Array[CompactNode]
  queried : Map[String, Bool]
}

///|
/// Start an iterative lookup for `target` seeded from `initial`.
pub fn DhtLookup::new(
  target : NodeId,
  initial : Array[CompactNode],
  alpha~ : Int32 = 3,
  k~ : Int32 = 8,
) -> DhtLookup {
  let copy = initial.copy()
  copy.sort_by(fn(a, b) {
    @bencode.compare_bytes(
      target.xor_distance(a.id)[:],
      target.xor_distance(b.id)[:],
    )
  })
  { target, alpha, k, candidates: copy, queried: {}, }
}

///|
/// Return the next batch of up to `alpha` unqueried nodes closest to `target`.
pub fn DhtLookup::next_batch(self : DhtLookup) -> Array[CompactNode] {
  let batch : Array[CompactNode] = []
  for i = 0; i < self.candidates.length(); i = i + 1 {
    if batch.length() >= self.alpha {
      break
    }
    let n = self.candidates[i]
    let hex = n.id.hex()
    if !self.queried.contains(hex) {
      self.queried.set(hex, true)
      batch.push(n)
    }
  }
  batch
}

///|
/// Merge newly discovered nodes from a KRPC reply and keep candidates sorted by XOR distance.
pub fn DhtLookup::add_nodes(
  self : DhtLookup,
  nodes : Array[CompactNode],
) -> Unit {
  for i = 0; i < nodes.length(); i = i + 1 {
    let n = nodes[i]
    let mut exists = false
    for j = 0; j < self.candidates.length(); j = j + 1 {
      if self.candidates[j].id == n.id {
        exists = true
        break
      }
    }
    if !exists {
      self.candidates.push(n)
    }
  }
  self.candidates.sort_by(fn(a, b) {
    @bencode.compare_bytes(
      self.target.xor_distance(a.id)[:],
      self.target.xor_distance(b.id)[:],
    )
  })
}

///|
/// Return the `k` closest discovered nodes.
pub fn DhtLookup::closest(self : DhtLookup) -> Array[CompactNode] {
  let n = if self.k < self.candidates.length() {
    self.k
  } else {
    self.candidates.length()
  }
  self.candidates[:n].to_owned()
}
