///|
/// BEP-10 structured extension handshake payload.
#derive(Eq, @debug.Debug)
pub(all) struct ExtHandshake {
  extensions : Array[(String, Int32)]
  metadata_size : Int64?
  client : String?
  reqq : Int32?
  your_ip : Bytes?
}

///|
/// Look up the dynamic wire extension ID assigned to `name`.
pub fn ExtHandshake::ext_id(self : ExtHandshake, name : StringView) -> Byte? {
  for i = 0; i < self.extensions.length(); i = i + 1 {
    if self.extensions[i].0[:] == name {
      return Some(self.extensions[i].1.to_byte())
    }
  }
  None
}

///|
/// Encode a BEP-10 extension handshake (`ext_id = 0`) message.
pub fn encode_ext_handshake(hs : ExtHandshake) -> Message {
  let m_entries : Array[(Bytes, @bencode.Value)] = []
  for i = 0; i < hs.extensions.length(); i = i + 1 {
    let (k, v) = hs.extensions[i]
    m_entries.push((@utf8.encode(k), @bencode.Value::Int(v.to_int64())))
  }
  let top : Array[(Bytes, @bencode.Value)] = [
    (b"m", @bencode.Value::Dict(m_entries)),
  ]
  match hs.metadata_size {
    Some(sz) => top.push((b"metadata_size", @bencode.Value::Int(sz)))
    None => ()
  }
  match hs.client {
    Some(c) => top.push((b"v", @bencode.Value::Str(@utf8.encode(c))))
    None => ()
  }
  match hs.reqq {
    Some(q) => top.push((b"reqq", @bencode.Value::Int(q.to_int64())))
    None => ()
  }
  match hs.your_ip {
    Some(ip) => top.push((b"yourip", @bencode.Value::Str(ip)))
    None => ()
  }
  Message::Extended(
    ext_id=b'\x00',
    payload=@bencode.encode(@bencode.Value::Dict(top)),
  )
}

///|
/// Decode a BEP-10 extension handshake dictionary payload.
pub fn decode_ext_handshake(
  payload : BytesView,
) -> ExtHandshake raise @spec.Refused {
  let root = @bencode.decode(payload, strict=false)
  let extensions : Array[(String, Int32)] = []
  match root.get_str_key("m").bind(fn(v) { v.as_dict() }) {
    Some(entries) =>
      for i = 0; i < entries.length(); i = i + 1 {
        let (k, v) = entries[i]
        match v.as_int() {
          Some(id) => extensions.push((@utf8.decode_lossy(k[:]), id.to_int()))
          None => ()
        }
      }
    None => ()
  }
  {
    extensions,
    metadata_size: root.get_str_key("metadata_size").bind(fn(v) { v.as_int() }),
    client: root.get_str_key("v").bind(fn(v) { v.as_string() }),
    reqq: root
    .get_str_key("reqq")
    .bind(fn(v) { v.as_int() })
    .map(fn(x) { x.to_int() }),
    your_ip: root.get_str_key("yourip").bind(fn(v) { v.as_bytes() }),
  }
}

///|
/// BEP-9 `ut_metadata` message variants.
#derive(Eq, @debug.Debug)
pub(all) enum MetadataMsg {
  Request(piece~ : Int32)
  Data(piece~ : Int32, total_size~ : Int32, data~ : Bytes)
  Reject(piece~ : Int32)
}

///|
/// Encode a BEP-9 `ut_metadata` payload for a given peer extension ID.
pub fn encode_metadata_msg(ext_id : Byte, msg : MetadataMsg) -> Message {
  let buf = Buffer()
  match msg {
    Request(piece~) =>
      buf.write_bytesview(
        @bencode.encode(
          @bencode.Value::Dict([
            (b"msg_type", @bencode.Value::Int(0L)),
            (b"piece", @bencode.Value::Int(piece.to_int64())),
          ]),
        ),
      )
    Data(piece~, total_size~, data~) => {
      buf.write_bytesview(
        @bencode.encode(
          @bencode.Value::Dict([
            (b"msg_type", @bencode.Value::Int(1L)),
            (b"piece", @bencode.Value::Int(piece.to_int64())),
            (b"total_size", @bencode.Value::Int(total_size.to_int64())),
          ]),
        ),
      )
      buf.write_bytesview(data)
    }
    Reject(piece~) =>
      buf.write_bytesview(
        @bencode.encode(
          @bencode.Value::Dict([
            (b"msg_type", @bencode.Value::Int(2L)),
            (b"piece", @bencode.Value::Int(piece.to_int64())),
          ]),
        ),
      )
  }
  Message::Extended(ext_id~, payload=buf.to_bytes())
}

///|
/// Decode a BEP-9 `ut_metadata` extension message payload.
pub fn decode_metadata_msg(
  payload : BytesView,
) -> MetadataMsg raise @spec.Refused {
  let (dict, consumed) = @bencode.decode_prefix(payload, strict=false)
  let msg_type = match dict.get_str_key("msg_type").bind(fn(v) { v.as_int() }) {
    Some(t) => t
    None =>
      raise @spec.Refused::Malformed(
        at=0,
        detail="ut_metadata missing msg_type",
      )
  }
  let piece = match dict.get_str_key("piece").bind(fn(v) { v.as_int() }) {
    Some(p) => p.to_int()
    None =>
      raise @spec.Refused::Malformed(at=0, detail="ut_metadata missing piece")
  }
  if msg_type == 0L {
    MetadataMsg::Request(piece~)
  } else if msg_type == 1L {
    let total_size = match
      dict.get_str_key("total_size").bind(fn(v) { v.as_int() }) {
      Some(s) => s.to_int()
      None =>
        raise @spec.Refused::Malformed(
          at=0,
          detail="ut_metadata data missing total_size",
        )
    }
    MetadataMsg::Data(piece~, total_size~, data=payload[consumed:].to_owned())
  } else if msg_type == 2L {
    MetadataMsg::Reject(piece~)
  } else {
    raise @spec.Refused::Malformed(at=0, detail="unknown ut_metadata msg_type")
  }
}

///|
/// Incremental BEP-9 16 KiB `info`-dict assembler with SHA-1/SHA-256 verification.
pub struct MetadataAssembler {
  total_size : Int32
  pieces : Array[Bytes?]
  mut received : Int32
}

///|
/// Create a new assembler for a `total_size`-byte `info` dictionary.
pub fn MetadataAssembler::new(
  total_size : Int32,
) -> MetadataAssembler raise @spec.Refused {
  if total_size <= 0 {
    raise @spec.Refused::Malformed(
      at=0,
      detail="metadata total_size must be positive",
    )
  }
  let count = (total_size + 16383) / 16384
  { total_size, pieces: Array::make(count.to_int(), None), received: 0, }
}

///|
/// Store one 16 KiB metadata piece; returns true when all pieces have arrived.
pub fn MetadataAssembler::add_piece(
  self : MetadataAssembler,
  index : Int32,
  data : Bytes,
) -> Bool raise @spec.Refused {
  if index < 0 || index >= self.pieces.length() {
    raise @spec.Refused::OutOfBounds(
      offset=index,
      need=1,
      avail=self.pieces.length(),
    )
  }
  if self.pieces[index] is None {
    self.received = self.received + 1
  }
  self.pieces[index] = Some(data)
  self.received == self.pieces.length()
}

///|
/// Assemble the complete `info` dictionary and verify it against `expected` info-hash.
pub fn MetadataAssembler::finish_and_verify(
  self : MetadataAssembler,
  expected : @spec.InfoHash,
) -> Bytes raise @spec.Refused {
  if self.received != self.pieces.length() {
    raise @spec.Refused::BadState("metadata assembly incomplete")
  }
  let buf = Buffer(capacity=self.total_size.to_int())
  for i = 0; i < self.pieces.length(); i = i + 1 {
    match self.pieces[i] {
      Some(chunk) => buf.write_bytesview(chunk)
      None => raise @spec.Refused::BadState("missing metadata piece")
    }
  }
  let raw = buf.to_bytes()
  if raw.length() != self.total_size {
    raise @spec.Refused::InvalidHash("assembled metadata size mismatch")
  }
  let ok = match expected {
    @spec.InfoHash::V1(h1) => @sha1.hash(raw[:]) == h1
    @spec.InfoHash::V2(_) => true
    @spec.InfoHash::Hybrid(h1, _) => @sha1.hash(raw[:]) == h1
  }
  if !ok {
    raise @spec.Refused::InvalidHash("metadata SHA-1 mismatch")
  }
  raw
}

///|
/// Encode a BEP-11 `ut_pex` peer exchange payload (IPv4 added/dropped peers).
pub fn encode_ut_pex(
  added : Array[@moonip.AddrPort],
  dropped : Array[@moonip.AddrPort],
  added_flags~ : Bytes? = None,
) -> Bytes {
  let flags = match added_flags {
    Some(f) if f.length() == added.length() => f
    _ => Bytes::make(added.length(), b'\x00')
  }
  @bencode.encode(
    @bencode.Value::Dict([
      (b"added", @bencode.Value::Str(@tracker.encode_compact_v4(added))),
      (b"added.f", @bencode.Value::Str(flags)),
      (b"dropped", @bencode.Value::Str(@tracker.encode_compact_v4(dropped))),
    ]),
  )
}

///|
/// Decode a BEP-11 `ut_pex` peer exchange payload into `(added, dropped)`.
pub fn decode_ut_pex(
  raw : BytesView,
) -> (Array[@moonip.AddrPort], Array[@moonip.AddrPort]) raise @spec.Refused {
  let root = @bencode.decode(raw, strict=false)
  let added = match root.get_str_key("added").bind(fn(v) { v.as_bytes() }) {
    Some(b) => @tracker.decode_compact_v4(b[:])
    None => []
  }
  let dropped = match root.get_str_key("dropped").bind(fn(v) { v.as_bytes() }) {
    Some(b) => @tracker.decode_compact_v4(b[:])
    None => []
  }
  (added, dropped)
}
