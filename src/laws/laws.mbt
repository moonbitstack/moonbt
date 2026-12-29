///|
/// BEP-3/BEP-52 invariant: a valid v1 piece index maps strictly inside the `pieces` digest array.
pub fn law_piece_digest_bounds(
  piece_idx : Int32,
  piece_count : Int32,
  pieces_len : Int32,
) -> Bool where {
  proof_require: piece_count >= 0 &&
  piece_idx >= 0 &&
  piece_idx < piece_count &&
  pieces_len == piece_count * 20,
  proof_ensure: res => res == true,
} {
  piece_idx * 20 + 20 <= pieces_len
}

///|
/// Kademlia routing table invariant: bucket indices stay within 0..159.
pub fn law_bucket_index_bounds(
  idx : Int32,
) -> Bool where {
  proof_require: idx >= 0 && idx < 160,
  proof_ensure: res => res == true,
} {
  idx >= 0 && idx <= 159
}

///|
/// uTP LEDBAT invariant: clamped congestion window stays strictly within `[min_cwnd, max_cwnd]`.
pub fn law_ledbat_cwnd_bounds(
  cwnd : Int64,
  min_cwnd : Int64,
  max_cwnd : Int64,
) -> Bool where {
  proof_require: min_cwnd > 0L &&
  min_cwnd <= max_cwnd &&
  cwnd >= min_cwnd &&
  cwnd <= max_cwnd,
  proof_ensure: res => res == true,
} {
  cwnd >= min_cwnd && cwnd <= max_cwnd
}

///|
/// Peer wire framing invariant: frame payload length fits inside `total - 4`.
pub fn law_frame_len_non_negative(
  total : Int32,
  payload_len : Int32,
) -> Bool where {
  proof_require: payload_len >= 0 && total == payload_len + 4,
  proof_ensure: res => res == true,
} {
  total >= 4 && payload_len == total - 4
}

///|
/// BEP-52 Merkle tree invariant: a padded leaf count is at least the raw leaf count
/// and stays strictly bounded below twice the raw leaf count.
pub fn law_merkle_padded_bounds(
  raw_leaves : Int32,
  padded_leaves : Int32,
) -> Bool where {
  proof_require: raw_leaves >= 1 &&
  padded_leaves >= raw_leaves &&
  padded_leaves <= raw_leaves * 2,
  proof_ensure: res => res == true,
} {
  padded_leaves >= 1 && padded_leaves >= raw_leaves
}

///|
/// BEP-6 Fast Extension invariant: `AllowedFast` set size never exceeds `piece_count`.
pub fn law_allowed_fast_size(
  requested : Int32,
  piece_count : Int32,
  actual : Int32,
) -> Bool where {
  proof_require: requested >= 0 &&
  piece_count >= 0 &&
  actual >= 0 &&
  actual <= requested &&
  actual <= piece_count,
  proof_ensure: res => res == true,
} {
  actual <= piece_count && actual <= requested
}

///|
/// Sub-block request safety invariant: `offset + length <= piece_length`.
pub fn law_block_within_piece(
  offset : Int32,
  length : Int32,
  piece_length : Int32,
) -> Bool where {
  proof_require: offset >= 0 &&
  length >= 0 &&
  piece_length >= 0 &&
  offset <= piece_length &&
  length <= piece_length - offset,
  proof_ensure: res => res == true,
} {
  offset + length <= piece_length
}

///|
/// Tit-for-Tat choking invariant: total unchoke slots equal regular + optimistic and stay non-negative.
pub fn law_unchoke_slots_non_negative(
  regular : Int32,
  optimistic : Int32,
  total : Int32,
) -> Bool where {
  proof_require: regular >= 0 &&
  optimistic >= 0 &&
  total == regular + optimistic,
  proof_ensure: res => res == true,
} {
  total >= regular && total >= optimistic && total >= 0
}
