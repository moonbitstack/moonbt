///|
pub using @spec {
  type BtConfig,
  type FileSpan,
  type InfoHash,
  type Limits,
  type MemPieceStore,
  type Refused,
  type VfsPieceStore,
  trait DhtTransport,
  trait PeerListener,
  trait PieceStore,
  trait SwarmTransport,
  bt_config,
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
  type SelectRange,
  type TorrentMeta,
  audit_path_v2,
  build_torrent_hybrid,
  build_torrent_v1,
  build_torrent_v2,
  leaf_hashes_v2,
  merkle_root_v2,
  parse_magnet,
  parse_torrent,
  verify_leaf_v2,
  verify_piece_v2,
}

///|
pub using @tracker {
  type AnnounceReq,
  type AnnounceResp,
  type Event,
  type LsdAnnounce,
  type ScrapeEntry,
  type TrackerTier,
  decode_http_announce_wire,
  decode_lsd_announce,
  decode_udp_scrape_resp,
  encode_http_announce_request,
  encode_lsd_announce,
  encode_udp_scrape_req,
}

///|
pub using @dht {
  type BloomFilter,
  type CompactNode,
  type DhtLookup,
  type DhtStore,
  type KrpcMessage,
  type MutableItem,
  type NodeId,
  type RoutingTable,
  type TokenKey,
  sign_mutable_item,
  verify_mutable_item,
}

///|
pub using @wire {
  type Bitfield,
  type ExtHandshake,
  type FastMessage,
  type Handshake,
  type HashMsg,
  type HolepunchError,
  type HolepunchKind,
  type HolepunchMsg,
  type Message,
  type MetadataAssembler,
  type MetadataMsg,
  type MseStream,
  type PeerSession,
  allowed_fast_set,
  mse_pair_streams,
}

///|
pub using @utp {
  type ConnState,
  type LedbatController,
  type Packet,
  type PacketType,
  type UtpConn,
}

///|
pub using @swarm {
  type BlockReq,
  type ChokeScheduler,
  type PeerStats,
  type PickMode,
  type PiecePicker,
  type TokenBucket,
  type TorrentEngine,
  type WebRangeReq,
  type WebSeed,
  type WebSeedPool,
  trait PieceStrategy,
  canonical_peer_priority,
}

///|
pub using @net {type SwarmRunner}
