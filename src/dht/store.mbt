///|
/// BEP-44 signed mutable DHT item stored under `SHA-1(k || salt)`.
#derive(Eq, @debug.Debug)
pub(all) struct MutableItem {
  pub_key : Bytes
  salt : Bytes
  seq : Int64
  value : @bencode.Value
  sig : Bytes
}

///|
/// Construct the exact BEP-44 canonical Bencode byte slice covered by Ed25519 signing:
/// `[4:salt<len>:<salt>]3:seqi<seq>e1:v<encoded value>`.
pub fn bep44_signable_bytes(
  value : @bencode.Value,
  seq : Int64,
  salt~ : BytesView = b"",
) -> Bytes {
  let buf = Buffer()
  if salt.length() > 0 {
    buf.write_bytesview(b"4:salt")
    let sl = salt.length().to_string()
    for i = 0; i < sl.length(); i = i + 1 {
      buf.write_byte(sl[i].to_int().to_byte())
    }
    buf.write_byte(b':')
    buf.write_bytesview(salt)
  }
  buf.write_bytesview(b"3:seqi")
  let ss = seq.to_string()
  for i = 0; i < ss.length(); i = i + 1 {
    buf.write_byte(ss[i].to_int().to_byte())
  }
  buf.write_bytesview(b"e1:v")
  @bencode.encode_to(buf, value)
  buf.to_bytes()
}

///|
/// Compute the 20-byte BEP-44 target hash: `SHA-1(pub_key || salt)` for mutable items.
pub fn mutable_target(pub_key : BytesView, salt~ : BytesView = b"") -> Bytes {
  let buf = Buffer(capacity=pub_key.length() + salt.length())
  buf.write_bytesview(pub_key)
  buf.write_bytesview(salt)
  @sha1.hash(buf.to_bytes()[:])
}

///|
/// Compute the 20-byte BEP-44 target hash for immutable items: `SHA-1(bencode(v))`.
pub fn immutable_target(value : @bencode.Value) -> Bytes {
  @sha1.hash(@bencode.encode(value)[:])
}

///|
/// Sign a BEP-44 mutable item using a 32-byte Ed25519 private seed via `@mooncrypt/sign/ed25519`.
pub fn sign_mutable_item(
  secret_seed : BytesView,
  value : @bencode.Value,
  seq : Int64,
  salt~ : Bytes = b"",
) -> MutableItem raise @spec.Refused {
  if salt.length() > 64 {
    raise @spec.Refused::LimitExceeded(limit=64, got=salt.length())
  }
  let sk = @ed25519.PrivateKey::new(secret_seed) catch {
    e => raise @spec.Refused::InvalidHash(@debug.to_string(e))
  }
  let msg = bep44_signable_bytes(value, seq, salt=salt[:])
  let sig = sk.sign(msg[:])
  { pub_key: sk.public().bytes(), salt, seq, value, sig, }
}

///|
/// Verify a BEP-44 mutable item's Ed25519 signature.
pub fn verify_mutable_item(item : MutableItem) -> Bool {
  if item.pub_key.length() != 32 ||
    item.sig.length() != 64 ||
    item.salt.length() > 64 {
    return false
  }
  let pk = @ed25519.PublicKey::new(item.pub_key[:]) catch { _ => return false }
  let msg = bep44_signable_bytes(item.value, item.seq, salt=item.salt[:])
  pk.verify(msg[:], item.sig[:])
}

///|
/// In-memory BEP-44 & BEP-51 DHT storage supporting immutable items,
/// monotonic-sequence Ed25519 mutable items (with CAS), and infohash sampling.
pub struct DhtStore {
  immutable : Map[String, @bencode.Value]
  mutable_items : Map[String, MutableItem]
  infohashes : Array[Bytes]
}

///|
/// Create an empty DHT value and infohash store.
pub fn DhtStore::new() -> DhtStore {
  { immutable: {}, mutable_items: {}, infohashes: [], }
}

///|
/// Store a BEP-44 immutable value, returning its 20-byte SHA-1 target key.
pub fn DhtStore::put_immutable(
  self : DhtStore,
  value : @bencode.Value,
) -> Bytes {
  let target = immutable_target(value)
  self.immutable.set(@spec.bytes_to_hex(target[:]), value)
  target
}

///|
/// Look up a BEP-44 immutable value by 20-byte target key.
pub fn DhtStore::get_immutable(
  self : DhtStore,
  target : BytesView,
) -> @bencode.Value? {
  self.immutable.get(@spec.bytes_to_hex(target))
}

///|
/// Validate and store a BEP-44 mutable item with monotonic `seq` and optional `cas`.
pub fn DhtStore::put_mutable(
  self : DhtStore,
  item : MutableItem,
  cas? : Int64,
) -> Bytes raise @spec.Refused {
  if !verify_mutable_item(item) {
    raise @spec.Refused::CheckFailed("BEP-44 Ed25519 signature invalid")
  }
  let target = mutable_target(item.pub_key[:], salt=item.salt[:])
  let key = @spec.bytes_to_hex(target[:])
  match self.mutable_items.get(key) {
    Some(prev) => {
      match cas {
        Some(expected) =>
          if prev.seq != expected {
            raise @spec.Refused::BadState("BEP-44 CAS mismatch")
          }
        None => ()
      }
      if item.seq <= prev.seq {
        raise @spec.Refused::BadState("BEP-44 seq rollback rejected")
      }
    }
    None => ()
  }
  self.mutable_items.set(key, item)
  target
}

///|
/// Look up a BEP-44 mutable item by 20-byte target hash.
pub fn DhtStore::get_mutable(
  self : DhtStore,
  target : BytesView,
) -> MutableItem? {
  self.mutable_items.get(@spec.bytes_to_hex(target))
}

///|
/// Register a 20-byte infohash for BEP-51 `sample_infohashes` crawler replies.
pub fn DhtStore::record_infohash(self : DhtStore, ih : Bytes) -> Unit {
  if ih.length() == 20 {
    self.infohashes.push(ih)
  }
}

///|
/// Sample up to `max_samples` 20-byte infohashes closest to `target` (BEP-51).
pub fn DhtStore::sample_infohashes(
  self : DhtStore,
  target : NodeId,
  max_samples~ : Int32 = 20,
) -> Array[Bytes] {
  let copy = self.infohashes.copy()
  copy.sort_by(fn(a, b) {
    let na = NodeId::from_bytes(a) catch { _ => return 0 }
    let nb = NodeId::from_bytes(b) catch { _ => return 0 }
    @bencode.compare_bytes(
      target.xor_distance(na)[:],
      target.xor_distance(nb)[:],
    )
  })
  let n = if max_samples < copy.length() { max_samples } else { copy.length() }
  copy[:n].to_owned()
}
