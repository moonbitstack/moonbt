///|
pub using @spec {
  type InfoHash,
  type Limits,
  type MemPieceStore,
  type Refused,
  trait DhtTransport,
  trait PeerListener,
  trait PieceStore,
  trait SwarmTransport,
  bytes_to_hex,
  hex_to_bytes,
  limits,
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
pub using @tracker {type AnnounceReq, type AnnounceResp, type Event}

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
