///|
/// BEP-52 canonical leaf block size (16 KiB).
pub let merkle_block_size : Int32 = 16384

///|
fn hash_pair_sha256(left : Bytes, right : Bytes) -> Bytes {
  let pair : Array[Byte] = Array(capacity=64)
  for j = 0; j < 32; j = j + 1 {
    pair.push(left[j])
  }
  for j = 0; j < 32; j = j + 1 {
    pair.push(right[j])
  }
  @sha2.hash(Bytes::from_array(pair)[:], kind=@sha2.Kind::Sha256)
}

///|
/// Hash raw payload bytes into 16 KiB BEP-52 SHA-256 leaf block digests.
pub fn leaf_hashes_v2(
  data : BytesView,
  block_size~ : Int32 = merkle_block_size,
) -> Array[Bytes] {
  if data.length() == 0 {
    return []
  }
  let leaves : Array[Bytes] = []
  let mut off = 0
  while off < data.length() {
    let end = if off + block_size < data.length() {
      off + block_size
    } else {
      data.length()
    }
    leaves.push(@sha2.hash(data[off:end], kind=@sha2.Kind::Sha256))
    off = end
  }
  leaves
}

///|
/// Compute the BEP-52 SHA-256 Merkle root from leaf 32-byte block hashes.
pub fn merkle_root_v2(leaves : Array[Bytes]) -> Bytes raise @spec.Refused {
  if leaves.length() == 0 {
    raise @spec.Refused::InvalidHash("merkle tree requires at least one leaf")
  }
  for i = 0; i < leaves.length(); i = i + 1 {
    if leaves[i].length() != 32 {
      raise @spec.Refused::InvalidHash("merkle leaf must be 32 bytes")
    }
  }
  let zero = Bytes::make(32, b'\x00')
  let mut level = leaves.copy()
  while level.length() > 1 {
    if level.length() % 2 != 0 {
      level.push(zero)
    }
    let next : Array[Bytes] = Array(capacity=level.length() / 2)
    for i = 0; i < level.length(); i = i + 2 {
      next.push(hash_pair_sha256(level[i], level[i + 1]))
    }
    level = next
  }
  level[0]
}

///|
/// Build the sibling uncle audit path from `leaf_index` up to the Merkle root.
pub fn audit_path_v2(
  leaves : Array[Bytes],
  leaf_index : Int32,
) -> Array[Bytes] raise @spec.Refused {
  if leaves.length() == 0 {
    raise @spec.Refused::InvalidHash("merkle tree requires at least one leaf")
  }
  if leaf_index < 0 || leaf_index >= leaves.length() {
    raise @spec.Refused::OutOfBounds(
      offset=leaf_index,
      need=1,
      avail=leaves.length(),
    )
  }
  let zero = Bytes::make(32, b'\x00')
  let path : Array[Bytes] = []
  let mut level = leaves.copy()
  let mut idx = leaf_index
  while level.length() > 1 {
    if level.length() % 2 != 0 {
      level.push(zero)
    }
    let sib = if (idx & 1) == 0 { idx + 1 } else { idx - 1 }
    path.push(level[sib])
    let next : Array[Bytes] = Array(capacity=level.length() / 2)
    for i = 0; i < level.length(); i = i + 2 {
      next.push(hash_pair_sha256(level[i], level[i + 1]))
    }
    level = next
    idx = idx >> 1
  }
  path
}

///|
/// Verify a single 32-byte leaf digest against `root` using its uncle `audit_path`.
pub fn verify_leaf_v2(
  root : Bytes,
  leaf_hash : Bytes,
  leaf_index : Int32,
  audit_path : Array[Bytes],
) -> Bool {
  if root.length() != 32 || leaf_hash.length() != 32 || leaf_index < 0 {
    return false
  }
  let mut cur = leaf_hash
  let mut idx = leaf_index
  for i = 0; i < audit_path.length(); i = i + 1 {
    let sib = audit_path[i]
    if sib.length() != 32 {
      return false
    }
    cur = if (idx & 1) == 0 {
      hash_pair_sha256(cur, sib)
    } else {
      hash_pair_sha256(sib, cur)
    }
    idx = idx >> 1
  }
  cur == root
}

///|
/// Verify a BEP-52 piece block payload directly against the piece root hash.
pub fn verify_piece_v2(
  piece_root : Bytes,
  piece_data : BytesView,
  block_size~ : Int32 = merkle_block_size,
) -> Bool {
  if piece_root.length() != 32 {
    return false
  }
  let leaves = leaf_hashes_v2(piece_data, block_size~)
  if leaves.length() == 0 {
    return false
  }
  let got = merkle_root_v2(leaves) catch { _ => return false }
  got == piece_root
}

///|
/// Compute the BEP-52 `piece layers` concatenated 32-byte piece hashes for a file.
pub fn piece_layer_hashes(
  data : BytesView,
  piece_length : Int32,
) -> (Bytes, Bytes) raise @spec.Refused {
  if piece_length <= 0 {
    raise @spec.Refused::Malformed(at=0, detail="piece_length must be positive")
  }
  if data.length() == 0 {
    return (Bytes::make(32, b'\x00'), b"")
  }
  let piece_roots : Array[Bytes] = []
  let mut off = 0
  while off < data.length() {
    let end = if off + piece_length < data.length() {
      off + piece_length
    } else {
      data.length()
    }
    let leaves = leaf_hashes_v2(data[off:end])
    piece_roots.push(merkle_root_v2(leaves))
    off = end
  }
  let root = merkle_root_v2(piece_roots)
  let layer_buf : Array[Byte] = Array(capacity=piece_roots.length() * 32)
  for i = 0; i < piece_roots.length(); i = i + 1 {
    for j = 0; j < 32; j = j + 1 {
      layer_buf.push(piece_roots[i][j])
    }
  }
  (root, Bytes::from_array(layer_buf))
}

///|
/// Build a canonical BEP-52 BitTorrent v2 single-file `.torrent` document.
pub fn build_torrent_v2(
  name : String,
  data : BytesView,
  piece_length~ : Int32 = merkle_block_size,
  announce? : String,
  is_private~ : Bool = false,
) -> Bytes raise @spec.Refused {
  if piece_length < merkle_block_size {
    raise @spec.Refused::Malformed(
      at=0,
      detail="v2 piece_length must be >= 16384",
    )
  }
  let (pieces_root, layer_bytes) = piece_layer_hashes(data, piece_length)
  let leaf_dict : Array[(Bytes, @bencode.Value)] = [
    (b"length", @bencode.Value::Int(data.length().to_int64())),
  ]
  if data.length() > 0 {
    leaf_dict.push((b"pieces root", @bencode.Value::Str(pieces_root)))
  }
  let file_tree = @bencode.Value::Dict([
    (
      @utf8.encode(name),
      @bencode.Value::Dict([(b"", @bencode.Value::Dict(leaf_dict))]),
    ),
  ])
  let info_entries : Array[(Bytes, @bencode.Value)] = [
    (b"file tree", file_tree),
    (b"meta version", @bencode.Value::Int(2L)),
    (b"name", @bencode.Value::Str(@utf8.encode(name))),
    (b"piece length", @bencode.Value::Int(piece_length.to_int64())),
  ]
  if is_private {
    info_entries.push((b"private", @bencode.Value::Int(1L)))
  }
  let top : Array[(Bytes, @bencode.Value)] = [
    (b"info", @bencode.Value::Dict(info_entries)),
  ]
  if data.length() > piece_length {
    top.push(
      (
        b"piece layers",
        @bencode.Value::Dict([(pieces_root, @bencode.Value::Str(layer_bytes))]),
      ),
    )
  } else {
    top.push((b"piece layers", @bencode.Value::Dict([])))
  }
  match announce {
    Some(url) => top.push((b"announce", @bencode.Value::Str(@utf8.encode(url))))
    None => ()
  }
  @bencode.encode(@bencode.Value::Dict(top))
}

///|
/// Build a canonical BEP-52 Hybrid (v1 + v2) single-file `.torrent` document.
pub fn build_torrent_hybrid(
  name : String,
  data : BytesView,
  piece_length~ : Int32 = merkle_block_size,
  announce? : String,
  is_private~ : Bool = false,
) -> Bytes raise @spec.Refused {
  if piece_length < merkle_block_size {
    raise @spec.Refused::Malformed(
      at=0,
      detail="hybrid piece_length must be >= 16384",
    )
  }
  let pieces_v1 : Array[Byte] = []
  let mut off = 0
  while off < data.length() {
    let end = if off + piece_length < data.length() {
      off + piece_length
    } else {
      data.length()
    }
    let d = @sha1.hash(data[off:end])
    for i = 0; i < 20; i = i + 1 {
      pieces_v1.push(d[i])
    }
    off = end
  }
  let (pieces_root, layer_bytes) = piece_layer_hashes(data, piece_length)
  let leaf_dict : Array[(Bytes, @bencode.Value)] = [
    (b"length", @bencode.Value::Int(data.length().to_int64())),
  ]
  if data.length() > 0 {
    leaf_dict.push((b"pieces root", @bencode.Value::Str(pieces_root)))
  }
  let file_tree = @bencode.Value::Dict([
    (
      @utf8.encode(name),
      @bencode.Value::Dict([(b"", @bencode.Value::Dict(leaf_dict))]),
    ),
  ])
  let info_entries : Array[(Bytes, @bencode.Value)] = [
    (b"file tree", file_tree),
    (b"length", @bencode.Value::Int(data.length().to_int64())),
    (b"meta version", @bencode.Value::Int(2L)),
    (b"name", @bencode.Value::Str(@utf8.encode(name))),
    (b"piece length", @bencode.Value::Int(piece_length.to_int64())),
    (b"pieces", @bencode.Value::Str(Bytes::from_array(pieces_v1))),
  ]
  if is_private {
    info_entries.push((b"private", @bencode.Value::Int(1L)))
  }
  let top : Array[(Bytes, @bencode.Value)] = [
    (b"info", @bencode.Value::Dict(info_entries)),
  ]
  if data.length() > piece_length {
    top.push(
      (
        b"piece layers",
        @bencode.Value::Dict([(pieces_root, @bencode.Value::Str(layer_bytes))]),
      ),
    )
  } else {
    top.push((b"piece layers", @bencode.Value::Dict([])))
  }
  match announce {
    Some(url) => top.push((b"announce", @bencode.Value::Str(@utf8.encode(url))))
    None => ()
  }
  @bencode.encode(@bencode.Value::Dict(top))
}
