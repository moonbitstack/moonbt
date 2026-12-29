///|
/// BEP-6 Fast Extension messages (ids 0x0D..0x11).
#derive(Eq, @debug.Debug)
pub(all) enum FastMessage {
  SuggestPiece(Int32)
  HaveAll
  HaveNone
  RejectRequest(index~ : Int32, begin~ : Int32, length~ : Int32)
  AllowedFast(Int32)
}

///|
/// Encode a BEP-6 Fast Extension wire frame.
pub fn encode_fast(msg : FastMessage) -> Bytes {
  let buf = Buffer()
  match msg {
    SuggestPiece(idx) => {
      @fixed.write_u32(buf, 5U, order=@fixed.Order::Big)
      buf.write_byte(b'\x0d')
      @fixed.write_u32(buf, idx.reinterpret_as_uint(), order=@fixed.Order::Big)
    }
    HaveAll => {
      @fixed.write_u32(buf, 1U, order=@fixed.Order::Big)
      buf.write_byte(b'\x0e')
    }
    HaveNone => {
      @fixed.write_u32(buf, 1U, order=@fixed.Order::Big)
      buf.write_byte(b'\x0f')
    }
    RejectRequest(index~, begin~, length~) => {
      @fixed.write_u32(buf, 13U, order=@fixed.Order::Big)
      buf.write_byte(b'\x10')
      @fixed.write_u32(
        buf,
        index.reinterpret_as_uint(),
        order=@fixed.Order::Big,
      )
      @fixed.write_u32(
        buf,
        begin.reinterpret_as_uint(),
        order=@fixed.Order::Big,
      )
      @fixed.write_u32(
        buf,
        length.reinterpret_as_uint(),
        order=@fixed.Order::Big,
      )
    }
    AllowedFast(idx) => {
      @fixed.write_u32(buf, 5U, order=@fixed.Order::Big)
      buf.write_byte(b'\x11')
      @fixed.write_u32(buf, idx.reinterpret_as_uint(), order=@fixed.Order::Big)
    }
  }
  buf.to_bytes()
}

///|
/// Decode a BEP-6 Fast Extension frame from `raw`.
pub fn decode_fast(
  raw : BytesView,
) -> (FastMessage, Int32)? raise @spec.Refused {
  if raw.length() < 4 {
    return None
  }
  let len = @fixed.read_u32(raw, at=0, order=@fixed.Order::Big)
    .unwrap()
    .reinterpret_as_int()
  if len < 1 {
    raise @spec.Refused::Malformed(at=0, detail="fast message length < 1")
  }
  if raw.length() < 4 + len {
    return None
  }
  let id = raw[4].to_int()
  let body = raw[5:4 + len]
  let msg = match id {
    13 => {
      if body.length() != 4 {
        raise @spec.Refused::Malformed(at=4, detail="SuggestPiece requires 4B")
      }
      FastMessage::SuggestPiece(
        @fixed.read_u32(body, at=0, order=@fixed.Order::Big)
        .unwrap()
        .reinterpret_as_int(),
      )
    }
    14 => FastMessage::HaveAll
    15 => FastMessage::HaveNone
    16 => {
      if body.length() != 12 {
        raise @spec.Refused::Malformed(
          at=4,
          detail="RejectRequest requires 12B",
        )
      }
      FastMessage::RejectRequest(
        index=@fixed.read_u32(body, at=0, order=@fixed.Order::Big)
          .unwrap()
          .reinterpret_as_int(),
        begin=@fixed.read_u32(body, at=4, order=@fixed.Order::Big)
          .unwrap()
          .reinterpret_as_int(),
        length=@fixed.read_u32(body, at=8, order=@fixed.Order::Big)
          .unwrap()
          .reinterpret_as_int(),
      )
    }
    17 => {
      if body.length() != 4 {
        raise @spec.Refused::Malformed(at=4, detail="AllowedFast requires 4B")
      }
      FastMessage::AllowedFast(
        @fixed.read_u32(body, at=0, order=@fixed.Order::Big)
        .unwrap()
        .reinterpret_as_int(),
      )
    }
    _ => raise @spec.Refused::Unsupported("not a BEP-6 fast message id")
  }
  Some((msg, 4 + len))
}

///|
/// Deterministic BEP-6 `AllowedFast` piece index set generator using IPv4 `/24` prefix
/// and 20-byte info-hash SHA-1 chaining (exact spec algorithm).
pub fn allowed_fast_set(
  ip : @moonip.Addr,
  info_hash : Bytes,
  piece_count : Int32,
  set_size~ : Int32 = 10,
) -> Array[Int32] raise @spec.Refused {
  if !ip.is_v4() {
    raise @spec.Refused::Unsupported("BEP-6 allowed_fast_set requires IPv4")
  }
  if info_hash.length() != 20 {
    raise @spec.Refused::InvalidHash("info_hash must be 20 bytes")
  }
  if piece_count <= 0 || set_size <= 0 {
    return []
  }
  let target = if set_size < piece_count { set_size } else { piece_count }
  let ip_raw = ip.encode()
  let init : Array[Byte] = Array(capacity=24)
  init.push(ip_raw[0])
  init.push(ip_raw[1])
  init.push(ip_raw[2])
  init.push(b'\x00')
  for i = 0; i < 20; i = i + 1 {
    init.push(info_hash[i])
  }
  let mut x = @sha1.hash(Bytes::from_array(init)[:])
  let out : Array[Int32] = []
  let mut guard_loops = 0
  while out.length() < target && guard_loops < 64 {
    guard_loops = guard_loops + 1
    let mut i = 0
    while i < 5 && out.length() < target {
      let y = @fixed.read_u32(x[:], at=i * 4, order=@fixed.Order::Big).unwrap()
      let idx = (y % piece_count.reinterpret_as_uint()).reinterpret_as_int()
      let mut dup = false
      for j = 0; j < out.length(); j = j + 1 {
        if out[j] == idx {
          dup = true
          break
        }
      }
      if !dup {
        out.push(idx)
      }
      i = i + 1
    }
    x = @sha1.hash(x[:])
  }
  out
}

///|
/// BEP-52 v2 Merkle hash exchange wire messages (ids 21..23).
#derive(Eq, @debug.Debug)
pub(all) enum HashMsg {
  HashRequest(
    pieces_root~ : Bytes,
    base_layer~ : Int32,
    index~ : Int32,
    length~ : Int32,
    proof_layers~ : Int32,
  )
  Hashes(
    pieces_root~ : Bytes,
    base_layer~ : Int32,
    index~ : Int32,
    length~ : Int32,
    proof_layers~ : Int32,
    hashes~ : Bytes,
  )
  HashReject(
    pieces_root~ : Bytes,
    base_layer~ : Int32,
    index~ : Int32,
    length~ : Int32,
    proof_layers~ : Int32,
  )
}

///|
fn write_hash_header(
  buf : @buffer.Buffer,
  pieces_root : Bytes,
  base_layer : Int32,
  index : Int32,
  length : Int32,
  proof_layers : Int32,
) -> Unit {
  buf.write_bytesview(pieces_root)
  @fixed.write_u32(
    buf,
    base_layer.reinterpret_as_uint(),
    order=@fixed.Order::Big,
  )
  @fixed.write_u32(buf, index.reinterpret_as_uint(), order=@fixed.Order::Big)
  @fixed.write_u32(buf, length.reinterpret_as_uint(), order=@fixed.Order::Big)
  @fixed.write_u32(
    buf,
    proof_layers.reinterpret_as_uint(),
    order=@fixed.Order::Big,
  )
}

///|
/// Encode a BEP-52 `HashRequest`, `Hashes`, or `HashReject` frame.
pub fn encode_hash_msg(msg : HashMsg) -> Bytes {
  let buf = Buffer()
  match msg {
    HashRequest(pieces_root~, base_layer~, index~, length~, proof_layers~) => {
      @fixed.write_u32(buf, 49U, order=@fixed.Order::Big)
      buf.write_byte(b'\x15')
      write_hash_header(
        buf, pieces_root, base_layer, index, length, proof_layers,
      )
    }
    Hashes(pieces_root~, base_layer~, index~, length~, proof_layers~, hashes~) => {
      @fixed.write_u32(
        buf,
        (49 + hashes.length()).reinterpret_as_uint(),
        order=@fixed.Order::Big,
      )
      buf.write_byte(b'\x16')
      write_hash_header(
        buf, pieces_root, base_layer, index, length, proof_layers,
      )
      buf.write_bytesview(hashes)
    }
    HashReject(pieces_root~, base_layer~, index~, length~, proof_layers~) => {
      @fixed.write_u32(buf, 49U, order=@fixed.Order::Big)
      buf.write_byte(b'\x17')
      write_hash_header(
        buf, pieces_root, base_layer, index, length, proof_layers,
      )
    }
  }
  buf.to_bytes()
}

///|
/// Decode a BEP-52 `HashRequest`/`Hashes`/`HashReject` frame.
pub fn decode_hash_msg(
  raw : BytesView,
) -> (HashMsg, Int32)? raise @spec.Refused {
  if raw.length() < 4 {
    return None
  }
  let len = @fixed.read_u32(raw, at=0, order=@fixed.Order::Big)
    .unwrap()
    .reinterpret_as_int()
  if len < 49 {
    raise @spec.Refused::Malformed(at=0, detail="BEP-52 hash frame too short")
  }
  if raw.length() < 4 + len {
    return None
  }
  let id = raw[4].to_int()
  let body = raw[5:4 + len]
  let pieces_root = body[:32].to_owned()
  let base_layer = @fixed.read_u32(body, at=32, order=@fixed.Order::Big)
    .unwrap()
    .reinterpret_as_int()
  let index = @fixed.read_u32(body, at=36, order=@fixed.Order::Big)
    .unwrap()
    .reinterpret_as_int()
  let length = @fixed.read_u32(body, at=40, order=@fixed.Order::Big)
    .unwrap()
    .reinterpret_as_int()
  let proof_layers = @fixed.read_u32(body, at=44, order=@fixed.Order::Big)
    .unwrap()
    .reinterpret_as_int()
  let msg = match id {
    21 =>
      HashMsg::HashRequest(
        pieces_root~,
        base_layer~,
        index~,
        length~,
        proof_layers~,
      )
    22 =>
      HashMsg::Hashes(
        pieces_root~,
        base_layer~,
        index~,
        length~,
        proof_layers~,
        hashes=body[48:].to_owned(),
      )
    23 =>
      HashMsg::HashReject(
        pieces_root~,
        base_layer~,
        index~,
        length~,
        proof_layers~,
      )
    _ => raise @spec.Refused::Unsupported("not a BEP-52 hash message id")
  }
  Some((msg, 4 + len))
}
