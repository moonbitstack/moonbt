///|
test "laws runtime sanity" {
  assert_true(@laws.law_piece_digest_bounds(0, 4, 80))
  assert_true(@laws.law_bucket_index_bounds(0))
  assert_true(@laws.law_bucket_index_bounds(159))
  assert_true(@laws.law_ledbat_cwnd_bounds(3000L, 150L, 65536L))
  assert_true(@laws.law_frame_len_non_negative(17, 13))
  assert_true(@laws.law_merkle_padded_bounds(3, 4))
  assert_true(@laws.law_allowed_fast_size(10, 5, 5))
  assert_true(@laws.law_block_within_piece(0, 16384, 32768))
  assert_true(@laws.law_unchoke_slots_non_negative(4, 1, 5))
}
