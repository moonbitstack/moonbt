///|
/// Asynchronous multi-protocol swarm coordinator wrapping `TorrentEngine`
/// and implementing `@moonsync.AsyncClosable` for structured lifecycle shutdown.
pub struct SwarmRunner {
  engine : @swarm.TorrentEngine
  transports : Array[&@spec.SwarmTransport]
  mut closed : Bool
}

///|
/// Create a new `SwarmRunner` bound to `engine`.
pub fn SwarmRunner::new(engine : @swarm.TorrentEngine) -> SwarmRunner {
  { engine, transports: [], closed: false, }
}

///|
/// Register a peer stream transport (TCP, uTP, MSE, or DataChannel) for lifecycle tracking.
pub fn SwarmRunner::attach(
  self : SwarmRunner,
  transport : &@spec.SwarmTransport,
) -> Unit {
  self.transports.push(transport)
}

///|
/// Broadcast a peer wire frame to all registered peer transports.
pub fn SwarmRunner::broadcast(
  self : SwarmRunner,
  frame : Bytes,
) -> Unit raise @spec.Refused {
  if self.closed {
    raise @spec.Refused::BadState("swarm runner is closed")
  }
  for i = 0; i < self.transports.length(); i = i + 1 {
    self.transports[i].send_bytes(frame)
  }
}

///|
/// Return true if the underlying torrent download is complete.
pub fn SwarmRunner::is_complete(self : SwarmRunner) -> Bool {
  self.engine.is_complete()
}

///|
/// Return true once `close_async` has been invoked.
pub fn SwarmRunner::is_closed(self : SwarmRunner) -> Bool {
  self.closed
}

///|
pub impl @moonsync.AsyncClosable for SwarmRunner with fn close_async(self) {
  if self.closed {
    return
  }
  self.closed = true
  for i = 0; i < self.transports.length(); i = i + 1 {
    self.transports[i].close()
  }
  self.transports.clear()
}
