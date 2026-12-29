///|
/// Standard MSE/PE 768-bit safe prime `P` (96 bytes, big-endian).
pub let mse_prime : Bytes = b"\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xC9\x0F\xDA\xA2\x21\x68\xC2\x34\xC4\xC6\x62\x8B\x80\xDC\x1C\xD1\x29\x02\x4E\x08\x8A\x67\xCC\x74\x02\x0B\xBE\xA6\x3B\x13\x9B\x22\x51\x4A\x08\x79\x8E\x34\x04\xDD\xEF\x95\x19\xB3\xCD\x3A\x43\x1B\x30\x2B\x0A\x6D\xF2\x5F\x14\x37\x4F\xE1\x35\x6D\x6D\x51\xC2\x45\xE4\x85\xB5\x76\x62\x5E\x7E\xC6\xF4\x4C\x42\xE9\xA6\x3A\x36\x21\x00\x00\x00\x00\x00\x09\x05\x63"

///|
/// Standard MSE/PE generator `G = 2`.
pub let mse_generator : Bytes = b"\x02"

///|
/// Standard MSE/PE 8-byte verification constant `VC`.
pub let mse_vc : Bytes = b"\x00\x00\x00\x00\x00\x00\x00\x00"

///|
/// Compute the 768-bit MSE/PE Diffie-Hellman public key `2^priv mod P`.
pub fn mse_public_key(priv_key : BytesView) -> Bytes raise @spec.Refused {
  @dh.public_with(mse_prime[:], mse_generator[:], priv_key) catch {
    e => raise @spec.Refused::InvalidHash(@debug.to_string(e))
  }
}

///|
/// Compute the 768-bit MSE/PE Diffie-Hellman shared secret `peer_pub^priv mod P`.
pub fn mse_shared_secret(
  priv_key : BytesView,
  peer_pub : BytesView,
) -> Bytes raise @spec.Refused {
  @dh.shared_with(mse_prime[:], priv_key, peer_pub) catch {
    e => raise @spec.Refused::InvalidHash(@debug.to_string(e))
  }
}

///|
/// Derive RC4-drop1024 initiator and responder stream keys:
/// `keyA = SHA1("keyA" || S || SKEY)`, `keyB = SHA1("keyB" || S || SKEY)`.
pub fn mse_derive_keys(
  shared_secret : BytesView,
  info_hash : BytesView,
) -> (Bytes, Bytes) {
  let ba = Buffer(capacity=4 + shared_secret.length() + info_hash.length())
  ba.write_bytesview(b"keyA")
  ba.write_bytesview(shared_secret)
  ba.write_bytesview(info_hash)
  let bb = Buffer(capacity=4 + shared_secret.length() + info_hash.length())
  bb.write_bytesview(b"keyB")
  bb.write_bytesview(shared_secret)
  bb.write_bytesview(info_hash)
  (@sha1.hash(ba.to_bytes()[:]), @sha1.hash(bb.to_bytes()[:]))
}

///|
/// MSE/PE bidirectional RC4-drop1024 stream wrapper.
pub struct MseStream {
  enc : @rc4.Cipher
  dec : @rc4.Cipher
}

///|
/// Construct an `MseStream` with standard RC4-drop1024 keystream discard.
pub fn MseStream::new(
  send_key : BytesView,
  recv_key : BytesView,
) -> MseStream raise @spec.Refused {
  let enc = @rc4.Cipher::new(send_key) catch {
    e => raise @spec.Refused::InvalidHash(@debug.to_string(e))
  }
  let dec = @rc4.Cipher::new(recv_key) catch {
    e => raise @spec.Refused::InvalidHash(@debug.to_string(e))
  }
  ignore(enc.keystream(1024))
  ignore(dec.keystream(1024))
  { enc, dec, }
}

///|
/// Encrypt outbound peer wire bytes.
pub fn MseStream::encrypt(self : MseStream, plain : BytesView) -> Bytes {
  self.enc.xor(plain)
}

///|
/// Decrypt inbound peer wire bytes.
pub fn MseStream::decrypt(self : MseStream, cipher : BytesView) -> Bytes {
  self.dec.xor(cipher)
}

///|
/// Build an MSE/PE paired `(initiator, responder)` RC4 stream from DH private keys
/// and shared torrent `info_hash`.
pub fn mse_pair_streams(
  init_priv : BytesView,
  resp_priv : BytesView,
  info_hash : BytesView,
) -> (MseStream, MseStream) raise @spec.Refused {
  let init_pub = mse_public_key(init_priv)
  let resp_pub = mse_public_key(resp_priv)
  let s_init = mse_shared_secret(init_priv, resp_pub[:])
  let s_resp = mse_shared_secret(resp_priv, init_pub[:])
  let (ka_i, kb_i) = mse_derive_keys(s_init[:], info_hash)
  let (ka_r, kb_r) = mse_derive_keys(s_resp[:], info_hash)
  (MseStream::new(ka_i[:], kb_i[:]), MseStream::new(kb_r[:], ka_r[:]))
}

///|
/// Compute the MSE/PE `HASH("req1" || S)` synchronization marker.
pub fn mse_req1_hash(shared_secret : BytesView) -> Bytes {
  let b = Buffer(capacity=4 + shared_secret.length())
  b.write_bytesview(b"req1")
  b.write_bytesview(shared_secret)
  @sha1.hash(b.to_bytes()[:])
}

///|
/// Compute the MSE/PE `HASH("req2" || SKEY) XOR HASH("req3" || S)` token.
pub fn mse_req2_xor_req3(
  shared_secret : BytesView,
  info_hash : BytesView,
) -> Bytes {
  let b2 = Buffer(capacity=4 + info_hash.length())
  b2.write_bytesview(b"req2")
  b2.write_bytesview(info_hash)
  let h2 = @sha1.hash(b2.to_bytes()[:])
  let b3 = Buffer(capacity=4 + shared_secret.length())
  b3.write_bytesview(b"req3")
  b3.write_bytesview(shared_secret)
  let h3 = @sha1.hash(b3.to_bytes()[:])
  let out : Array[Byte] = Array(capacity=20)
  for i = 0; i < 20; i = i + 1 {
    out.push((h2[i].to_int() ^ h3[i].to_int()).to_byte())
  }
  Bytes::from_array(out)
}
