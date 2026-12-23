///|
test "moonbt formal laws" {
  assert_true(@laws.law_piece_digest_bounds(0, 4, 80))
  assert_true(@laws.law_bucket_index_bounds(80))
  assert_true(@laws.law_ledbat_cwnd_bounds(2048L, 1024L, 65536L))
  assert_true(@laws.law_frame_len_non_negative(20, 16))
}
