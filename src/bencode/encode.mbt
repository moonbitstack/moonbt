///|
/// Encode a Bencode value canonically into `buf`, sorting dictionary keys by unsigned byte order.
pub fn encode_to(buf : @buffer.Buffer, val : Value) -> Unit {
  match val {
    Int(n) => {
      buf.write_byte(b'i')
      let s = n.to_string()
      for i = 0; i < s.length(); i = i + 1 {
        buf.write_byte(s[i].to_int().to_byte())
      }
      buf.write_byte(b'e')
    }
    Str(b) => {
      let s = b.length().to_string()
      for i = 0; i < s.length(); i = i + 1 {
        buf.write_byte(s[i].to_int().to_byte())
      }
      buf.write_byte(b':')
      buf.write_bytesview(b)
    }
    List(xs) => {
      buf.write_byte(b'l')
      for i = 0; i < xs.length(); i = i + 1 {
        encode_to(buf, xs[i])
      }
      buf.write_byte(b'e')
    }
    Dict(entries) => {
      let sorted = entries.copy()
      sorted.sort_by(fn(a, b) { compare_bytes(a.0[:], b.0[:]) })
      buf.write_byte(b'd')
      for i = 0; i < sorted.length(); i = i + 1 {
        let (k, v) = sorted[i]
        let ks = k.length().to_string()
        for j = 0; j < ks.length(); j = j + 1 {
          buf.write_byte(ks[j].to_int().to_byte())
        }
        buf.write_byte(b':')
        buf.write_bytesview(k)
        encode_to(buf, v)
      }
      buf.write_byte(b'e')
    }
  }
}

///|
/// Encode a Bencode value into canonical bytes.
pub fn encode(val : Value) -> Bytes {
  let buf = Buffer()
  encode_to(buf, val)
  buf.to_bytes()
}
