///|
/// Sans-I/O BitTorrent session engine unifying metadata, tracker tiers, DHT routing,
/// three-mode piece picking, Tit-for-Tat choking, WebSeeds, and verified `&PieceStore` I/O.
pub struct TorrentEngine {
  config : @spec.BtConfig
  meta : @meta.TorrentMeta
  picker : PiecePicker
  choker : ChokeScheduler
  trackers : @tracker.TrackerTier
  routing : @dht.RoutingTable
  webseeds : WebSeedPool
  down_limit : TokenBucket
  up_limit : TokenBucket
  store : &@spec.PieceStore
  listeners : Array[&@spec.PeerListener]
}

///|
/// Construct a `TorrentEngine` for a parsed torrent, local node ID, and storage backend.
pub fn TorrentEngine::new(
  meta : @meta.TorrentMeta,
  self_node_id : @dht.NodeId,
  store : &@spec.PieceStore,
  config~ : @spec.BtConfig = @spec.bt_config,
  web_seeds~ : Array[String] = [],
) -> TorrentEngine {
  let count = meta.piece_count()
  let tiers = if meta.announce_list.length() > 0 {
    meta.announce_list
  } else {
    match meta.announce {
      Some(u) => [[u]]
      None => []
    }
  }
  {
    config,
    meta,
    picker: PiecePicker::new(
      count,
      meta.piece_length.to_int(),
      meta.total_length,
      block_size=config.block_size,
    ),
    choker: ChokeScheduler::new(regular_slots=config.unchoke_slots),
    trackers: @tracker.TrackerTier::new(tiers),
    routing: @dht.RoutingTable::new(self_node_id),
    webseeds: WebSeedPool::new(web_seeds),
    down_limit: TokenBucket::new(config.max_down_bps),
    up_limit: TokenBucket::new(config.max_up_bps),
    store,
    listeners: [],
  }
}

///|
/// Attach a `PeerListener` observer for piece verification and choke events.
pub fn TorrentEngine::add_listener(
  self : TorrentEngine,
  listener : &@spec.PeerListener,
) -> Unit {
  self.listeners.push(listener)
}

///|
/// Verify a complete piece payload against v1 SHA-1 metadata and persist it to `store`.
/// Returns true on success and notifies attached listeners.
pub fn TorrentEngine::commit_piece(
  self : TorrentEngine,
  index : Int32,
  data : Bytes,
) -> Bool raise @spec.Refused {
  if !self.meta.verify_piece_v1(index, data[:]) {
    return false
  }
  self.store.write_piece(index, data)
  self.picker.mark_have(index)
  for i = 0; i < self.listeners.length(); i = i + 1 {
    self.listeners[i].on_piece_verified(index)
  }
  true
}

///|
/// Return true when every torrent piece has been verified and stored.
pub fn TorrentEngine::is_complete(self : TorrentEngine) -> Bool {
  self.picker.is_complete()
}
