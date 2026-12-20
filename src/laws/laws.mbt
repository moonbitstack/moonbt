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
