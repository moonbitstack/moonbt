///|
/// Encode a BEP-5 KRPC `ping` query.
pub fn encode_krpc_ping(tx_id : Bytes, sender_id : NodeId) -> Bytes {
  @bencode.encode(
    @bencode.Value::Dict([
      (
        b"a",
        @bencode.Value::Dict([(b"id", @bencode.Value::Str(sender_id.bytes))]),
      ),
      (b"q", @bencode.Value::Str(b"ping")),
      (b"t", @bencode.Value::Str(tx_id)),
      (b"y", @bencode.Value::Str(b"q")),
    ]),
  )
}

///|
/// Encode a BEP-5 / BEP-32 KRPC `find_node` query with optional `want` list (`n4`/`n6`).
pub fn encode_krpc_find_node(
  tx_id : Bytes,
  sender_id : NodeId,
  target : NodeId,
  want~ : Array[String] = [],
) -> Bytes {
  let args : Array[(Bytes, @bencode.Value)] = [
    (b"id", @bencode.Value::Str(sender_id.bytes)),
    (b"target", @bencode.Value::Str(target.bytes)),
  ]
  if want.length() > 0 {
    let wv : Array[@bencode.Value] = []
    for i = 0; i < want.length(); i = i + 1 {
      wv.push(@bencode.Value::Str(@utf8.encode(want[i])))
    }
    args.push((b"want", @bencode.Value::List(wv)))
  }
  @bencode.encode(
    @bencode.Value::Dict([
      (b"a", @bencode.Value::Dict(args)),
      (b"q", @bencode.Value::Str(b"find_node")),
      (b"t", @bencode.Value::Str(tx_id)),
      (b"y", @bencode.Value::Str(b"q")),
    ]),
  )
}

///|
/// Encode a BEP-5 / BEP-33 KRPC `get_peers` query.
pub fn encode_krpc_get_peers(
  tx_id : Bytes,
  sender_id : NodeId,
  info_hash : Bytes,
  scrape~ : Bool = false,
) -> Bytes {
  let args : Array[(Bytes, @bencode.Value)] = [
    (b"id", @bencode.Value::Str(sender_id.bytes)),
    (b"info_hash", @bencode.Value::Str(info_hash)),
  ]
  if scrape {
    args.push((b"scrape", @bencode.Value::Int(1L)))
  }
  @bencode.encode(
    @bencode.Value::Dict([
      (b"a", @bencode.Value::Dict(args)),
      (b"q", @bencode.Value::Str(b"get_peers")),
      (b"t", @bencode.Value::Str(tx_id)),
      (b"y", @bencode.Value::Str(b"q")),
    ]),
  )
}

///|
/// Encode a BEP-5 KRPC `announce_peer` query with rotating `token`.
pub fn encode_krpc_announce_peer(
  tx_id : Bytes,
  sender_id : NodeId,
  info_hash : Bytes,
  port : Int32,
  token : Bytes,
  implied_port~ : Bool = false,
) -> Bytes {
  let args : Array[(Bytes, @bencode.Value)] = [
    (b"id", @bencode.Value::Str(sender_id.bytes)),
    (b"implied_port", @bencode.Value::Int(if implied_port { 1L } else { 0L })),
    (b"info_hash", @bencode.Value::Str(info_hash)),
    (b"port", @bencode.Value::Int(port.to_int64())),
    (b"token", @bencode.Value::Str(token)),
  ]
  @bencode.encode(
    @bencode.Value::Dict([
      (b"a", @bencode.Value::Dict(args)),
      (b"q", @bencode.Value::Str(b"announce_peer")),
      (b"t", @bencode.Value::Str(tx_id)),
      (b"y", @bencode.Value::Str(b"q")),
    ]),
  )
}

///|
/// Encode a BEP-5 / BEP-32 KRPC `find_node` response carrying compact IPv4 and/or IPv6 nodes.
pub fn encode_krpc_nodes_resp(
  tx_id : Bytes,
  sender_id : NodeId,
  nodes : Array[CompactNode],
  nodes6~ : Array[CompactNode] = [],
) -> Bytes {
  let r : Array[(Bytes, @bencode.Value)] = [
    (b"id", @bencode.Value::Str(sender_id.bytes)),
    (b"nodes", @bencode.Value::Str(encode_compact_nodes_v4(nodes))),
  ]
  if nodes6.length() > 0 {
    r.push((b"nodes6", @bencode.Value::Str(encode_compact_nodes_v6(nodes6))))
  }
  @bencode.encode(
    @bencode.Value::Dict([
      (b"r", @bencode.Value::Dict(r)),
      (b"t", @bencode.Value::Str(tx_id)),
      (b"y", @bencode.Value::Str(b"r")),
    ]),
  )
}

///|
/// Encode a BEP-51 `sample_infohashes` query.
pub fn encode_krpc_sample_infohashes(
  tx_id : Bytes,
  sender_id : NodeId,
  target : NodeId,
) -> Bytes {
  @bencode.encode(
    @bencode.Value::Dict([
      (
        b"a",
        @bencode.Value::Dict([
          (b"id", @bencode.Value::Str(sender_id.bytes)),
          (b"target", @bencode.Value::Str(target.bytes)),
        ]),
      ),
      (b"q", @bencode.Value::Str(b"sample_infohashes")),
      (b"t", @bencode.Value::Str(tx_id)),
      (b"y", @bencode.Value::Str(b"q")),
    ]),
  )
}

///|
/// Encode a BEP-44 `get` query.
pub fn encode_krpc_get(
  tx_id : Bytes,
  sender_id : NodeId,
  target : Bytes,
  seq? : Int64,
) -> Bytes {
  let args : Array[(Bytes, @bencode.Value)] = [
    (b"id", @bencode.Value::Str(sender_id.bytes)),
    (b"target", @bencode.Value::Str(target)),
  ]
  match seq {
    Some(s) => args.push((b"seq", @bencode.Value::Int(s)))
    None => ()
  }
  @bencode.encode(
    @bencode.Value::Dict([
      (b"a", @bencode.Value::Dict(args)),
      (b"q", @bencode.Value::Str(b"get")),
      (b"t", @bencode.Value::Str(tx_id)),
      (b"y", @bencode.Value::Str(b"q")),
    ]),
  )
}

///|
/// Decoded KRPC envelope kind (`q`, `r`, or `e`).
#derive(Eq, @debug.Debug)
pub(all) enum KrpcMessage {
  Query(tx_id~ : Bytes, method_name~ : String, args~ : @bencode.Value)
  Response(tx_id~ : Bytes, body~ : @bencode.Value)
  Error(tx_id~ : Bytes, code~ : Int64, message~ : String)
}

///|
/// Decode a raw KRPC UDP datagram.
pub fn decode_krpc(raw : BytesView) -> KrpcMessage raise @spec.Refused {
  let root = @bencode.decode(raw, strict=false)
  let tx_id = match root.get_str_key("t").bind(fn(v) { v.as_bytes() }) {
    Some(t) => t
    None => raise @spec.Refused::Malformed(at=0, detail="KRPC missing t")
  }
  let y = match root.get_str_key("y").bind(fn(v) { v.as_string() }) {
    Some(s) => s
    None => raise @spec.Refused::Malformed(at=0, detail="KRPC missing y")
  }
  if y == "q" {
    let q = match root.get_str_key("q").bind(fn(v) { v.as_string() }) {
      Some(s) => s
      None => raise @spec.Refused::Malformed(at=0, detail="KRPC missing q")
    }
    let a = match root.get_str_key("a") {
      Some(v) => v
      None => raise @spec.Refused::Malformed(at=0, detail="KRPC missing a")
    }
    KrpcMessage::Query(tx_id~, method_name=q, args=a)
  } else if y == "r" {
    let r = match root.get_str_key("r") {
      Some(v) => v
      None => raise @spec.Refused::Malformed(at=0, detail="KRPC missing r")
    }
    KrpcMessage::Response(tx_id~, body=r)
  } else if y == "e" {
    match root.get_str_key("e").bind(fn(v) { v.as_list() }) {
      Some(items) if items.length() >= 2 =>
        KrpcMessage::Error(
          tx_id~,
          code=items[0].as_int().unwrap_or(0L),
          message=items[1].as_string().unwrap_or(""),
        )
      _ => raise @spec.Refused::Malformed(at=0, detail="invalid KRPC error")
    }
  } else {
    raise @spec.Refused::Malformed(at=0, detail="unknown KRPC message type")
  }
}
