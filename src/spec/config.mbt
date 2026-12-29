///|
/// Bounded resource limits enforced while decoding untrusted wire data.
#derive(Eq, @debug.Debug)
pub(all) struct Limits {
  max_depth : Int32
  max_bytes : Int32
  max_items : Int32
  max_pieces : Int32
  max_packet : Int32
}

///|
/// Conservative default protocol decoding limits.
pub let limits : Limits = {
  max_depth: 64,
  max_bytes: 16 * 1024 * 1024,
  max_items: 100_000,
  max_pieces: 1_000_000,
  max_packet: 65536,
}

///|
/// Resolve `Limits` via `@moonknob.Merge` across base, override record, and flat fields.
#callsite(autofill(loc))
pub fn Limits::resolve(
  base? : Limits,
  max_depth? : Int32,
  max_bytes? : Int32,
  max_items? : Int32,
  max_pieces? : Int32,
  max_packet? : Int32,
  wins~ : @moonknob.Wins = @moonknob.Wins::Extra,
  loc~ : SourceLoc,
) -> Limits {
  ignore(loc)
  let b = base.unwrap_or(limits)
  let m = @moonknob.Merge::new(wins)
  {
    max_depth: m.pick("max_depth", b.max_depth, max_depth),
    max_bytes: m.pick("max_bytes", b.max_bytes, max_bytes),
    max_items: m.pick("max_items", b.max_items, max_items),
    max_pieces: m.pick("max_pieces", b.max_pieces, max_pieces),
    max_packet: m.pick("max_packet", b.max_packet, max_packet),
  }
}

///|
/// Engine-level BitTorrent configuration governed by `@moonknob.Merge`.
#derive(Eq, @debug.Debug)
pub(all) struct BtConfig {
  max_peers : Int32
  max_in_flight : Int32
  block_size : Int32
  ledbat_target_us : Int64
  max_down_bps : Int64
  max_up_bps : Int64
  unchoke_slots : Int32
  limits : Limits
}

///|
/// Standard default BitTorrent engine configuration.
pub let bt_config : BtConfig = {
  max_peers: 64,
  max_in_flight: 16,
  block_size: 16384,
  ledbat_target_us: 100_000L,
  max_down_bps: 0L,
  max_up_bps: 0L,
  unchoke_slots: 4,
  limits,
}

///|
/// Resolve `BtConfig` via `@moonknob.Merge` three-layer arbitration.
#callsite(autofill(loc))
pub fn BtConfig::resolve(
  base? : BtConfig,
  max_peers? : Int32,
  max_in_flight? : Int32,
  block_size? : Int32,
  ledbat_target_us? : Int64,
  max_down_bps? : Int64,
  max_up_bps? : Int64,
  unchoke_slots? : Int32,
  limits? : Limits,
  wins~ : @moonknob.Wins = @moonknob.Wins::Extra,
  loc~ : SourceLoc,
) -> BtConfig {
  ignore(loc)
  let b = base.unwrap_or(bt_config)
  let m = @moonknob.Merge::new(wins)
  {
    max_peers: m.pick("max_peers", b.max_peers, max_peers),
    max_in_flight: m.pick("max_in_flight", b.max_in_flight, max_in_flight),
    block_size: m.pick("block_size", b.block_size, block_size),
    ledbat_target_us: m.pick(
      "ledbat_target_us",
      b.ledbat_target_us,
      ledbat_target_us,
    ),
    max_down_bps: m.pick("max_down_bps", b.max_down_bps, max_down_bps),
    max_up_bps: m.pick("max_up_bps", b.max_up_bps, max_up_bps),
    unchoke_slots: m.pick("unchoke_slots", b.unchoke_slots, unchoke_slots),
    limits: m.pick("limits", b.limits, limits),
  }
}
