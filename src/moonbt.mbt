///|
pub using @spec {
  type InfoHash,
  type Limits,
  type MemPieceStore,
  type Refused,
  type VfsPieceStore,
  trait DhtTransport,
  trait PeerListener,
  trait PieceStore,
  trait SwarmTransport,
  build_tracker_net_request,
  bytes_to_hex,
  hex_to_bytes,
  is_peer_ip_literal,
  limits,
  parse_peer_host,
}

///|
pub type BencodeValue = @bencode.Value

///|
pub using @meta {
  type FileEntry,
  type MagnetUri,
  type TorrentMeta,
  build_torrent_v1,
  merkle_root_v2,
  parse_magnet,
  parse_torrent,
}

///|
pub using @tracker {
  type AnnounceReq,
  type AnnounceResp,
  type Event,
  decode_http_announce_wire,
  encode_http_announce_request,
}

///|
pub using @dht {
  type CompactNode,
  type KrpcMessage,
  type NodeId,
  type RoutingTable,
}

///|
pub using @wire {type Bitfield, type Handshake, type Message, type PeerSession}

///|
pub using @utp {
  type ConnState,
  type LedbatController,
  type Packet,
  type PacketType,
  type UtpConn,
}
