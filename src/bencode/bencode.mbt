///|
/// Bencode value tree (BEP-3). Dictionary keys are raw unsigned byte strings.
#derive(Eq, @debug.Debug)
pub(all) enum Value {
  Int(Int64)
  Str(Bytes)
  List(Array[Value])
  Dict(Array[(Bytes, Value)])
}

///|
/// Compare two byte strings in unsigned lexicographical order (BEP-3 dict ordering).
pub fn compare_bytes(a : BytesView, b : BytesView) -> Int32 {
  let n = if a.length() < b.length() { a.length() } else { b.length() }
  for i = 0; i < n; i = i + 1 {
    let x = a[i].to_int()
    let y = b[i].to_int()
    if x < y {
      return -1
    } else if x > y {
      return 1
    }
  }
  if a.length() < b.length() {
    -1
  } else if a.length() > b.length() {
    1
  } else {
    0
  }
}

///|
/// Look up a key inside a Bencode dictionary.
pub fn Value::get(self : Value, key : BytesView) -> Value? {
  match self {
    Dict(entries) => {
      for i = 0; i < entries.length(); i = i + 1 {
        let (k, v) = entries[i]
        if compare_bytes(k[:], key) == 0 {
          return Some(v)
        }
      }
      None
    }
    _ => None
  }
}

///|
/// Look up a UTF-8 key inside a Bencode dictionary.
pub fn Value::get_str_key(self : Value, key : StringView) -> Value? {
  self.get(@utf8.encode(key)[:])
}

///|
/// Extract raw bytes if this value is a `Str`.
pub fn Value::as_bytes(self : Value) -> Bytes? {
  match self {
    Str(b) => Some(b)
    _ => None
  }
}

///|
/// Extract a UTF-8 string if this value is a `Str`.
pub fn Value::as_string(self : Value) -> String? {
  match self {
    Str(b) => Some(@utf8.decode_lossy(b[:]))
    _ => None
  }
}

///|
/// Extract an integer if this value is an `Int`.
pub fn Value::as_int(self : Value) -> Int64? {
  match self {
    Int(n) => Some(n)
    _ => None
  }
}

///|
/// Extract a list if this value is a `List`.
pub fn Value::as_list(self : Value) -> Array[Value]? {
  match self {
    List(xs) => Some(xs)
    _ => None
  }
}

///|
/// Extract dictionary entries if this value is a `Dict`.
pub fn Value::as_dict(self : Value) -> Array[(Bytes, Value)]? {
  match self {
    Dict(entries) => Some(entries)
    _ => None
  }
}

///|
priv struct Decoder {
  src : BytesView
  mut pos : Int32
  limits : @spec.Limits
  strict : Bool
  mut items : Int32
}

///|
fn Decoder::fail(self : Decoder, detail : String) -> @spec.Refused {
  @spec.Refused::Malformed(at=self.pos, detail~)
}

///|
fn Decoder::bump_item(self : Decoder) -> Unit raise @spec.Refused {
  self.items = self.items + 1
  if self.items > self.limits.max_items {
    raise @spec.Refused::LimitExceeded(
      limit=self.limits.max_items,
      got=self.items,
    )
  }
}

///|
fn Decoder::parse_int(self : Decoder) -> Int64 raise @spec.Refused {
  self.pos = self.pos + 1
  if self.pos >= self.src.length() {
    raise self.fail("unterminated integer")
  }
  let start = self.pos
  let neg = if self.src[self.pos] == b'-' {
    self.pos = self.pos + 1
    true
  } else {
    false
  }
  let digit_start = self.pos
  if self.pos >= self.src.length() {
    raise self.fail("empty integer")
  }
  if self.strict && neg && self.src[self.pos] == b'0' {
    raise self.fail("negative zero or leading zero")
  }
  if self.strict &&
    !neg &&
    self.src[self.pos] == b'0' &&
    self.pos + 1 < self.src.length() &&
    self.src[self.pos + 1] != b'e' {
    raise self.fail("leading zero in integer")
  }
  let mut acc : Int64 = 0L
  let min_int : Int64 = -9223372036854775808L
  while self.pos < self.src.length() && self.src[self.pos] != b'e' {
    let ch = self.src[self.pos].to_int()
    if ch < '0'.to_int() || ch > '9'.to_int() {
      raise self.fail("invalid integer digit")
    }
    let d = (ch - '0'.to_int()).to_int64()
    if acc < (min_int + d) / 10L {
      raise @spec.Refused::Overflow("integer overflows Int64")
    }
    acc = acc * 10L - d
    self.pos = self.pos + 1
  }
  if self.pos == digit_start {
    raise self.fail("empty integer body")
  }
  if self.pos >= self.src.length() || self.src[self.pos] != b'e' {
    raise self.fail("missing integer terminator 'e'")
  }
  self.pos = self.pos + 1
  if neg {
    if self.strict && acc == 0L {
      raise @spec.Refused::Malformed(at=start, detail="negative zero forbidden")
    }
    acc
  } else {
    if acc == min_int {
      raise @spec.Refused::Overflow("integer overflows positive Int64")
    }
    -acc
  }
}

///|
fn Decoder::parse_bytes(self : Decoder) -> Bytes raise @spec.Refused {
  let start = self.pos
  if self.strict &&
    self.src[self.pos] == b'0' &&
    self.pos + 1 < self.src.length() &&
    self.src[self.pos + 1] != b':' {
    raise self.fail("leading zero in string length")
  }
  let mut len : Int32 = 0
  while self.pos < self.src.length() && self.src[self.pos] != b':' {
    let ch = self.src[self.pos].to_int()
    if ch < '0'.to_int() || ch > '9'.to_int() {
      raise self.fail("invalid string length digit")
    }
    let d = ch - '0'.to_int()
    if len > (self.limits.max_bytes - d) / 10 {
      raise @spec.Refused::LimitExceeded(limit=self.limits.max_bytes, got=len)
    }
    len = len * 10 + d
    self.pos = self.pos + 1
  }
  if self.pos == start ||
    self.pos >= self.src.length() ||
    self.src[self.pos] != b':' {
    raise self.fail("missing ':' in byte string")
  }
  self.pos = self.pos + 1
  if self.pos + len > self.src.length() {
    raise @spec.Refused::OutOfBounds(
      offset=self.pos,
      need=len,
      avail=self.src.length() - self.pos,
    )
  }
  let out = self.src[self.pos:self.pos + len].to_owned()
  self.pos = self.pos + len
  out
}

///|
fn Decoder::parse_value(
  self : Decoder,
  depth : Int32,
) -> Value raise @spec.Refused {
  if depth > self.limits.max_depth {
    raise @spec.Refused::LimitExceeded(limit=self.limits.max_depth, got=depth)
  }
  self.bump_item()
  if self.pos >= self.src.length() {
    raise self.fail("unexpected end of input")
  }
  let b = self.src[self.pos]
  if b == b'i' {
    Value::Int(self.parse_int())
  } else if b == b'l' {
    self.pos = self.pos + 1
    let items : Array[Value] = []
    while self.pos < self.src.length() && self.src[self.pos] != b'e' {
      items.push(self.parse_value(depth + 1))
    }
    if self.pos >= self.src.length() {
      raise self.fail("unterminated list")
    }
    self.pos = self.pos + 1
    Value::List(items)
  } else if b == b'd' {
    self.pos = self.pos + 1
    let entries : Array[(Bytes, Value)] = []
    let mut prev_key : Bytes? = None
    while self.pos < self.src.length() && self.src[self.pos] != b'e' {
      let key_pos = self.pos
      let key_b = self.src[self.pos].to_int()
      if key_b < '0'.to_int() || key_b > '9'.to_int() {
        raise self.fail("dictionary key must be byte string")
      }
      let k = self.parse_bytes()
      if self.strict {
        match prev_key {
          Some(pk) =>
            if compare_bytes(pk[:], k[:]) >= 0 {
              raise @spec.Refused::InvalidKeyOrder(at=key_pos)
            }
          None => ()
        }
        prev_key = Some(k)
      }
      let v = self.parse_value(depth + 1)
      entries.push((k, v))
    }
    if self.pos >= self.src.length() {
      raise self.fail("unterminated dictionary")
    }
    self.pos = self.pos + 1
    Value::Dict(entries)
  } else if b >= b'0' && b <= b'9' {
    Value::Str(self.parse_bytes())
  } else {
    raise self.fail("unexpected Bencode prefix byte")
  }
}

///|
/// Decode a single Bencode value strictly (sorted keys, no leading zeros, no trailing bytes).
pub fn decode(
  src : BytesView,
  limits~ : @spec.Limits = @spec.limits,
  strict~ : Bool = true,
) -> Value raise @spec.Refused {
  let d : Decoder = { src, pos: 0, limits, strict, items: 0, }
  let val = d.parse_value(0)
  if d.pos != src.length() {
    raise @spec.Refused::Malformed(at=d.pos, detail="trailing bytes")
  }
  val
}

///|
/// Decode a Bencode value from the front of `src` and return `(value, consumed_len)`.
pub fn decode_prefix(
  src : BytesView,
  limits~ : @spec.Limits = @spec.limits,
  strict~ : Bool = true,
) -> (Value, Int32) raise @spec.Refused {
  let d : Decoder = { src, pos: 0, limits, strict, items: 0, }
  let val = d.parse_value(0)
  (val, d.pos)
}

///|
/// Extract the exact raw wire slice of a top-level dictionary key (e.g. `b"info"`).
pub fn slice_dict_value(
  src : BytesView,
  key : BytesView,
  limits~ : @spec.Limits = @spec.limits,
) -> BytesView? raise @spec.Refused {
  let d : Decoder = { src, pos: 0, limits, strict: false, items: 0, }
  if d.pos >= src.length() || src[d.pos] != b'd' {
    raise d.fail("expected top-level dictionary")
  }
  d.pos = d.pos + 1
  while d.pos < src.length() && src[d.pos] != b'e' {
    let k = d.parse_bytes()
    let val_start = d.pos
    let _ = d.parse_value(1)
    let val_end = d.pos
    if compare_bytes(k[:], key) == 0 {
      return Some(src[val_start:val_end])
    }
  }
  None
}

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
