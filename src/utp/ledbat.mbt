///|
/// LEDBAT congestion control state (RFC 6817 / BEP-29) with a 2-minute rolling
/// minimum base-delay history filter to compensate for peer clock drift.
pub struct LedbatController {
  target_us : Int64
  mut base_delay_us : Int64
  base_history : Array[(Int64, Int64)]
  history_window_us : Int64
  mut cwnd : Int64
  min_cwnd : Int64
  max_cwnd : Int64
}

///|
/// Create a LEDBAT controller with standard BEP-29 defaults (`target = 100 ms`).
pub fn LedbatController::new(
  initial_cwnd~ : Int64 = 3000L,
  min_cwnd~ : Int64 = 150L,
  max_cwnd~ : Int64 = 1_048_576L,
  target_us~ : Int64 = 100_000L,
  history_window_us~ : Int64 = 120_000_000L,
) -> LedbatController {
  {
    target_us,
    base_delay_us: 9_223_372_036_854_775_807L,
    base_history: [],
    history_window_us,
    cwnd: initial_cwnd,
    min_cwnd,
    max_cwnd,
  }
}

///|
fn LedbatController::update_base_delay(
  self : LedbatController,
  delay_us : Int64,
  now_us : Int64,
) -> Int64 {
  if now_us <= 0L {
    if delay_us < self.base_delay_us {
      self.base_delay_us = delay_us
    }
    return self.base_delay_us
  }
  let cutoff = now_us - self.history_window_us
  while self.base_history.length() > 0 && self.base_history[0].0 < cutoff {
    let _ = self.base_history.remove(0)
  }
  self.base_history.push((now_us, delay_us))
  let mut min_d = delay_us
  for i = 0; i < self.base_history.length(); i = i + 1 {
    if self.base_history[i].1 < min_d {
      min_d = self.base_history[i].1
    }
  }
  self.base_delay_us = min_d
  min_d
}

///|
/// Apply a single ACK delay sample and update `cwnd` according to RFC 6817 LEDBAT.
pub fn LedbatController::on_ack(
  self : LedbatController,
  delay_us : Int64,
  bytes_acked : Int64,
  now_us~ : Int64 = 0L,
) -> Int64 {
  let base = self.update_base_delay(delay_us, now_us)
  let queuing_delay = delay_us - base
  let off_target = (self.target_us - queuing_delay).to_double() /
    self.target_us.to_double()
  let safe_cwnd = if self.cwnd > 0L { self.cwnd.to_double() } else { 1.0 }
  let gain = 3000.0
  let delta = (gain * off_target * bytes_acked.to_double() / safe_cwnd).to_int64()
  let next = self.cwnd + delta
  self.cwnd = if next < self.min_cwnd {
    self.min_cwnd
  } else if next > self.max_cwnd {
    self.max_cwnd
  } else {
    next
  }
  self.cwnd
}

///|
/// Return the current estimated queuing delay relative to the rolling baseline.
pub fn LedbatController::queuing_delay_us(
  self : LedbatController,
  delay_us : Int64,
) -> Int64 {
  if self.base_delay_us == 9_223_372_036_854_775_807L {
    0L
  } else if delay_us > self.base_delay_us {
    delay_us - self.base_delay_us
  } else {
    0L
  }
}

///|
/// Collapse `cwnd` back to `min_cwnd` on packet loss timeout.
pub fn LedbatController::on_timeout(self : LedbatController) -> Int64 {
  self.cwnd = self.min_cwnd
  self.cwnd
}
