///|
/// Runtime health state for a single tracker URL inside a BEP-12 tier.
#derive(Eq, @debug.Debug)
pub(all) struct TierEntry {
  url : String
  mut fails : Int32
  mut next_at_ms : Int64
}

///|
/// BEP-12 multi-tier tracker failover scheduler with success promotion
/// and exponential backoff per URL.
pub struct TrackerTier {
  tiers : Array[Array[TierEntry]]
  base_backoff_ms : Int64
  max_backoff_ms : Int64
}

///|
/// Build a `TrackerTier` from an `announce-list` (copying tier order).
pub fn TrackerTier::new(
  announce_list : Array[Array[String]],
  base_backoff_ms~ : Int64 = 5_000L,
  max_backoff_ms~ : Int64 = 1_800_000L,
) -> TrackerTier {
  let tiers : Array[Array[TierEntry]] = []
  for i = 0; i < announce_list.length(); i = i + 1 {
    let src = announce_list[i]
    let dst : Array[TierEntry] = []
    for j = 0; j < src.length(); j = j + 1 {
      dst.push({ url: src[j], fails: 0, next_at_ms: 0L, })
    }
    if dst.length() > 0 {
      tiers.push(dst)
    }
  }
  { tiers, base_backoff_ms, max_backoff_ms, }
}

///|
/// Return the highest-priority tracker URL eligible at `now_ms`.
pub fn TrackerTier::next_eligible(
  self : TrackerTier,
  now_ms : Int64,
) -> String? {
  for i = 0; i < self.tiers.length(); i = i + 1 {
    let tier = self.tiers[i]
    for j = 0; j < tier.length(); j = j + 1 {
      if tier[j].next_at_ms <= now_ms {
        return Some(tier[j].url)
      }
    }
  }
  None
}

///|
/// Record a successful announce: reset failures and promote URL to head of its tier (BEP-12).
pub fn TrackerTier::mark_ok(
  self : TrackerTier,
  url : StringView,
  next_at_ms : Int64,
) -> Unit {
  for i = 0; i < self.tiers.length(); i = i + 1 {
    let tier = self.tiers[i]
    for j = 0; j < tier.length(); j = j + 1 {
      if tier[j].url[:] == url {
        let entry = tier.remove(j)
        entry.fails = 0
        entry.next_at_ms = next_at_ms
        tier.insert(0, entry)
        return
      }
    }
  }
}

///|
/// Record a failed announce and apply capped exponential backoff.
pub fn TrackerTier::mark_fail(
  self : TrackerTier,
  url : StringView,
  now_ms : Int64,
) -> Int64 {
  for i = 0; i < self.tiers.length(); i = i + 1 {
    let tier = self.tiers[i]
    for j = 0; j < tier.length(); j = j + 1 {
      if tier[j].url[:] == url {
        tier[j].fails = tier[j].fails + 1
        let shift = if tier[j].fails - 1 < 16 { tier[j].fails - 1 } else { 16 }
        let raw = self.base_backoff_ms << shift
        let wait = if raw > self.max_backoff_ms {
          self.max_backoff_ms
        } else {
          raw
        }
        tier[j].next_at_ms = now_ms + wait
        return wait
      }
    }
  }
  0L
}

///|
/// Total number of tracker URLs across all tiers.
pub fn TrackerTier::len(self : TrackerTier) -> Int32 {
  let mut total = 0
  for i = 0; i < self.tiers.length(); i = i + 1 {
    total = total + self.tiers[i].length()
  }
  total
}
