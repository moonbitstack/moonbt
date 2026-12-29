///|
/// 20-byte Mainline Kademlia DHT node identifier (BEP-5).
#derive(Eq, @debug.Debug)
pub struct NodeId {
  bytes : Bytes
}

///|
/// Construct a `NodeId` from exactly 20 bytes.
pub fn NodeId::from_bytes(raw : Bytes) -> NodeId raise @spec.Refused {
  if raw.length() != 20 {
    raise @spec.Refused::InvalidHash("NodeId must be 20 bytes")
  }
  { bytes: raw, }
}

///|
/// Compute the 20-byte XOR distance between two node IDs.
pub fn NodeId::xor_distance(self : NodeId, other : NodeId) -> Bytes {
  let out : Array[Byte] = Array(capacity=20)
  for i = 0; i < 20; i = i + 1 {
    out.push((self.bytes[i].to_int() ^ other.bytes[i].to_int()).to_byte())
  }
  Bytes::from_array(out)
}

///|
/// Return the Kademlia bucket index (0..159), or -1 if IDs are identical.
pub fn NodeId::bucket_index(self : NodeId, other : NodeId) -> Int32 {
  for i = 0; i < 20; i = i + 1 {
    let diff = self.bytes[i].to_int() ^ other.bytes[i].to_int()
    if diff != 0 {
      for bit = 7; bit >= 0; bit = bit - 1 {
        if ((diff >> bit) & 1) != 0 {
          return (19 - i) * 8 + bit
        }
      }
    }
  }
  -1
}

///|
/// Format the node ID as lowercase 40-char hex.
pub fn NodeId::hex(self : NodeId) -> String {
  @spec.bytes_to_hex(self.bytes[:])
}

///|
fn bep42_crc(ip : @moonip.Addr, rand : Byte) -> UInt32 {
  let r = rand.to_int() & 0x07
  let input : Array[Byte] = []
  if ip.is_v4() {
    let raw = ip.encode()
    input.push(((raw[0].to_int() & 0x03) | (r << 5)).to_byte())
    input.push((raw[1].to_int() & 0x0f).to_byte())
    input.push((raw[2].to_int() & 0x3f).to_byte())
    input.push((raw[3].to_int() & 0xff).to_byte())
  } else {
    let raw = ip.encode()
    let masks = [0x01, 0x03, 0x07, 0x0f, 0x1f, 0x3f, 0x7f, 0xff]
    input.push(((raw[0].to_int() & masks[0]) | (r << 5)).to_byte())
    for i = 1; i < 8; i = i + 1 {
      input.push((raw[i].to_int() & masks[i]).to_byte())
    }
  }
  @crc32.crc32(Bytes::from_array(input)[:], kind=@crc32.Kind::Castagnoli)
}

///|
/// Generate a BEP-42 compliant DHT node ID for `ip` using `rand` and `tail`.
pub fn generate_node_id(
  ip : @moonip.Addr,
  rand : Byte,
  tail~ : BytesView = b"",
) -> NodeId {
  let crc = bep42_crc(ip, rand)
  let out : Array[Byte] = Array::make(20, b'\x00')
  out[0] = ((crc >> 24) & 0xffU).to_byte()
  out[1] = ((crc >> 16) & 0xffU).to_byte()
  out[2] = (((crc >> 8) & 0xf8U) | (rand.to_uint() & 0x07U)).to_byte()
  let copy_len = if tail.length() < 16 { tail.length() } else { 16 }
  for i = 0; i < copy_len; i = i + 1 {
    out[3 + i] = tail[i]
  }
  out[19] = rand
  { bytes: Bytes::from_array(out), }
}

///|
/// Verify a DHT node ID against the BEP-42 CRC32C IP binding rule.
pub fn verify_node_id(id : NodeId, ip : @moonip.Addr) -> Bool {
  if ip.is_loopback() || ip.is_private() || ip.is_link_local() {
    return true
  }
  let rand = id.bytes[19]
  let crc = bep42_crc(ip, rand)
  let b0 = ((crc >> 24) & 0xffU).to_byte()
  let b1 = ((crc >> 16) & 0xffU).to_byte()
  let b2_hi = (crc >> 8) & 0xf8U
  id.bytes[0] == b0 &&
  id.bytes[1] == b1 &&
  (id.bytes[2].to_uint() & 0xf8U) == b2_hi
}

///|
/// DHT node entry pairing a 20-byte ID with an IP/port endpoint.
#derive(Eq, @debug.Debug)
pub(all) struct CompactNode {
  id : NodeId
  addr : @moonip.AddrPort
}

///|
/// Encode IPv4 compact node entries (26 bytes each, BEP-5).
pub fn encode_compact_nodes_v4(nodes : Array[CompactNode]) -> Bytes {
  let buf = Buffer()
  for i = 0; i < nodes.length(); i = i + 1 {
    if nodes[i].addr.addr.is_v4() {
      buf.write_bytesview(nodes[i].id.bytes)
      buf.write_bytesview(nodes[i].addr.addr.encode())
      @fixed.write_u16(buf, nodes[i].addr.port, order=@fixed.Order::Big)
    }
  }
  buf.to_bytes()
}

///|
/// Decode IPv4 compact node entries (26 bytes each, BEP-5).
pub fn decode_compact_nodes_v4(
  raw : BytesView,
) -> Array[CompactNode] raise @spec.Refused {
  if raw.length() % 26 != 0 {
    raise @spec.Refused::Malformed(
      at=0,
      detail="compact v4 nodes length must be multiple of 26",
    )
  }
  let out : Array[CompactNode] = Array(capacity=raw.length() / 26)
  for i = 0; i < raw.length(); i = i + 26 {
    let id = NodeId::from_bytes(raw[i:i + 20].to_owned())
    let ip = @moonip.Addr::decode(raw[i + 20:i + 24]) catch {
      e => raise @spec.Refused::Malformed(at=i, detail=e.to_string())
    }
    let port = @fixed.read_u16(raw, at=i + 24, order=@fixed.Order::Big).unwrap_or(
      0,
    )
    let ep = @moonip.AddrPort::new(ip, port) catch {
      e => raise @spec.Refused::Malformed(at=i, detail=e.to_string())
    }
    out.push({ id, addr: ep, })
  }
  out
}

///|
/// Encode IPv6 compact node entries (38 bytes each, BEP-32).
pub fn encode_compact_nodes_v6(nodes : Array[CompactNode]) -> Bytes {
  let buf = Buffer()
  for i = 0; i < nodes.length(); i = i + 1 {
    if !nodes[i].addr.addr.is_v4() {
      buf.write_bytesview(nodes[i].id.bytes)
      buf.write_bytesview(nodes[i].addr.addr.encode())
      @fixed.write_u16(buf, nodes[i].addr.port, order=@fixed.Order::Big)
    }
  }
  buf.to_bytes()
}

///|
/// Decode IPv6 compact node entries (38 bytes each, BEP-32).
pub fn decode_compact_nodes_v6(
  raw : BytesView,
) -> Array[CompactNode] raise @spec.Refused {
  if raw.length() % 38 != 0 {
    raise @spec.Refused::Malformed(
      at=0,
      detail="compact v6 nodes length must be multiple of 38",
    )
  }
  let out : Array[CompactNode] = Array(capacity=raw.length() / 38)
  for i = 0; i < raw.length(); i = i + 38 {
    let id = NodeId::from_bytes(raw[i:i + 20].to_owned())
    let ip = @moonip.Addr::decode(raw[i + 20:i + 36]) catch {
      e => raise @spec.Refused::Malformed(at=i, detail=e.to_string())
    }
    let port = @fixed.read_u16(raw, at=i + 36, order=@fixed.Order::Big).unwrap_or(
      0,
    )
    let ep = @moonip.AddrPort::new(ip, port) catch {
      e => raise @spec.Refused::Malformed(at=i, detail=e.to_string())
    }
    out.push({ id, addr: ep, })
  }
  out
}

///|
/// Kademlia routing table with `k = 8` entries per bucket.
pub struct RoutingTable {
  self_id : NodeId
  k : Int32
  buckets : Array[Array[CompactNode]]
}

///|
/// Create an empty Kademlia routing table rooted at `self_id`.
pub fn RoutingTable::new(self_id : NodeId, k~ : Int32 = 8) -> RoutingTable {
  let buckets : Array[Array[CompactNode]] = []
  for _i = 0; _i < 160; _i = _i + 1 {
    buckets.push([])
  }
  { self_id, k, buckets, }
}

///|
/// Insert or refresh a node inside its XOR-distance bucket. Returns true if stored.
pub fn RoutingTable::upsert(self : RoutingTable, node : CompactNode) -> Bool {
  let bi = self.self_id.bucket_index(node.id)
  if bi < 0 {
    return false
  }
  let bucket = self.buckets[bi]
  for i = 0; i < bucket.length(); i = i + 1 {
    if bucket[i].id == node.id {
      let _ = bucket.remove(i)
      bucket.push(node)
      return true
    }
  }
  if bucket.length() < self.k {
    bucket.push(node)
    true
  } else {
    false
  }
}

///|
/// Return up to `count` stored nodes closest to `target` by XOR metric.
pub fn RoutingTable::closest(
  self : RoutingTable,
  target : NodeId,
  count : Int32,
) -> Array[CompactNode] {
  let all : Array[CompactNode] = []
  for i = 0; i < self.buckets.length(); i = i + 1 {
    let b = self.buckets[i]
    for j = 0; j < b.length(); j = j + 1 {
      all.push(b[j])
    }
  }
  all.sort_by(fn(a, b) {
    let da = target.xor_distance(a.id)
    let db = target.xor_distance(b.id)
    @bencode.compare_bytes(da[:], db[:])
  })
  let n = if count < all.length() { count } else { all.length() }
  all[:n].to_owned()
}

///|
/// Return the total number of nodes held across all buckets.
pub fn RoutingTable::len(self : RoutingTable) -> Int32 {
  let mut total = 0
  for i = 0; i < self.buckets.length(); i = i + 1 {
    total = total + self.buckets[i].length()
  }
  total
}
