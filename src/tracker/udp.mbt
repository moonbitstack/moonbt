///|
/// BEP-15 UDP tracker magic protocol identifier.
pub let udp_protocol_id : UInt64 = 0x41727101980UL

///|
/// Encode a BEP-15 UDP tracker connect request (16 bytes).
pub fn encode_udp_connect_req(tx_id : UInt32) -> Bytes {
  let buf = Buffer(capacity=16)
  @fixed.write_u64(buf, udp_protocol_id, order=@fixed.Order::Big)
  @fixed.write_u32(buf, 0U, order=@fixed.Order::Big)
  @fixed.write_u32(buf, tx_id, order=@fixed.Order::Big)
  buf.to_bytes()
}

///|
/// Decode a BEP-15 UDP tracker connect response (16 bytes), returning `(tx_id, connection_id)`.
pub fn decode_udp_connect_resp(
  raw : BytesView,
) -> (UInt32, UInt64) raise @spec.Refused {
  if raw.length() < 16 {
    raise @spec.Refused::OutOfBounds(offset=0, need=16, avail=raw.length())
  }
  let action = @fixed.read_u32(raw, at=0, order=@fixed.Order::Big).unwrap()
  if action != 0U {
    raise @spec.Refused::Malformed(at=0, detail="expected connect action 0")
  }
  let tx_id = @fixed.read_u32(raw, at=4, order=@fixed.Order::Big).unwrap()
  let conn_id = @fixed.read_u64(raw, at=8, order=@fixed.Order::Big).unwrap()
  (tx_id, conn_id)
}

///|
/// Encode a BEP-15 UDP tracker announce request (98 bytes).
pub fn encode_udp_announce_req(
  conn_id : UInt64,
  tx_id : UInt32,
  req : AnnounceReq,
) -> Bytes raise @spec.Refused {
  if req.info_hash.length() != 20 || req.peer_id.length() != 20 {
    raise @spec.Refused::InvalidHash("info_hash and peer_id must be 20 bytes")
  }
  let buf = Buffer(capacity=98)
  @fixed.write_u64(buf, conn_id, order=@fixed.Order::Big)
  @fixed.write_u32(buf, 1U, order=@fixed.Order::Big)
  @fixed.write_u32(buf, tx_id, order=@fixed.Order::Big)
  buf.write_bytesview(req.info_hash)
  buf.write_bytesview(req.peer_id)
  @fixed.write_i64(buf, req.downloaded, order=@fixed.Order::Big)
  @fixed.write_i64(buf, req.left, order=@fixed.Order::Big)
  @fixed.write_i64(buf, req.uploaded, order=@fixed.Order::Big)
  @fixed.write_u32(buf, req.event.udp_code(), order=@fixed.Order::Big)
  @fixed.write_u32(buf, 0U, order=@fixed.Order::Big)
  @fixed.write_u32(buf, req.key, order=@fixed.Order::Big)
  @fixed.write_i32(buf, req.numwant, order=@fixed.Order::Big)
  @fixed.write_u16(buf, req.port, order=@fixed.Order::Big)
  buf.to_bytes()
}

///|
/// Decode a BEP-15 UDP tracker announce response (20 + 6*N bytes).
pub fn decode_udp_announce_resp(
  raw : BytesView,
) -> (UInt32, AnnounceResp) raise @spec.Refused {
  if raw.length() < 20 {
    raise @spec.Refused::OutOfBounds(offset=0, need=20, avail=raw.length())
  }
  let action = @fixed.read_u32(raw, at=0, order=@fixed.Order::Big).unwrap()
  let tx_id = @fixed.read_u32(raw, at=4, order=@fixed.Order::Big).unwrap()
  if action == 3U {
    let msg = @utf8.decode_lossy(raw[8:])
    return (
      tx_id,
      {
        interval: 0,
        complete: 0,
        incomplete: 0,
        peers: [],
        failure_reason: Some(msg),
      },
    )
  }
  if action != 1U {
    raise @spec.Refused::Malformed(at=0, detail="expected announce action 1")
  }
  let interval = @fixed.read_i32(raw, at=8, order=@fixed.Order::Big).unwrap()
  let leechers = @fixed.read_i32(raw, at=12, order=@fixed.Order::Big).unwrap()
  let seeders = @fixed.read_i32(raw, at=16, order=@fixed.Order::Big).unwrap()
  let peers = decode_compact_v4(raw[20:])
  (
    tx_id,
    {
      interval,
      complete: seeders,
      incomplete: leechers,
      peers,
      failure_reason: None,
    },
  )
}

///|
/// Encode a BEP-15 UDP tracker scrape request (16 + 20*N bytes).
pub fn encode_udp_scrape_req(
  conn_id : UInt64,
  tx_id : UInt32,
  info_hashes : Array[Bytes],
) -> Bytes raise @spec.Refused {
  let buf = Buffer(capacity=16 + info_hashes.length() * 20)
  @fixed.write_u64(buf, conn_id, order=@fixed.Order::Big)
  @fixed.write_u32(buf, 2U, order=@fixed.Order::Big)
  @fixed.write_u32(buf, tx_id, order=@fixed.Order::Big)
  for i = 0; i < info_hashes.length(); i = i + 1 {
    if info_hashes[i].length() != 20 {
      raise @spec.Refused::InvalidHash("scrape info_hash must be 20 bytes")
    }
    buf.write_bytesview(info_hashes[i])
  }
  buf.to_bytes()
}

///|
/// Decode a BEP-15 UDP tracker scrape response (8 + 12*N bytes).
pub fn decode_udp_scrape_resp(
  raw : BytesView,
) -> (UInt32, Array[ScrapeEntry]) raise @spec.Refused {
  if raw.length() < 8 {
    raise @spec.Refused::OutOfBounds(offset=0, need=8, avail=raw.length())
  }
  let action = @fixed.read_u32(raw, at=0, order=@fixed.Order::Big).unwrap()
  let tx_id = @fixed.read_u32(raw, at=4, order=@fixed.Order::Big).unwrap()
  if action != 2U {
    raise @spec.Refused::Malformed(at=0, detail="expected scrape action 2")
  }
  let body = raw[8:]
  if body.length() % 12 != 0 {
    raise @spec.Refused::Malformed(
      at=8,
      detail="scrape payload must be multiple of 12 bytes",
    )
  }
  let out : Array[ScrapeEntry] = Array(capacity=body.length() / 12)
  for i = 0; i < body.length(); i = i + 12 {
    let complete = @fixed.read_i32(body, at=i, order=@fixed.Order::Big).unwrap()
    let downloaded = @fixed.read_i32(body, at=i + 4, order=@fixed.Order::Big).unwrap()
    let incomplete = @fixed.read_i32(body, at=i + 8, order=@fixed.Order::Big).unwrap()
    out.push({ complete, downloaded, incomplete, })
  }
  (tx_id, out)
}
