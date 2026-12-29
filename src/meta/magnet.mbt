///|
/// Inclusive file index range for BEP-53 `so=` magnet selective downloads.
#derive(Eq, @debug.Debug)
pub(all) struct SelectRange {
  start : Int32
  end : Int32
}

///|
fn parse_uint_dec(s : StringView) -> Int32 raise @spec.Refused {
  if s.length() == 0 {
    raise @spec.Refused::InvalidUrl("empty BEP-53 file index")
  }
  let mut acc = 0
  for i = 0; i < s.length(); i = i + 1 {
    let c = s[i].to_int()
    if c < '0'.to_int() || c > '9'.to_int() {
      raise @spec.Refused::InvalidUrl("invalid digit in BEP-53 range")
    }
    acc = acc * 10 + (c - '0'.to_int())
  }
  acc
}

///|
/// Parse a BEP-53 `so=` value such as `"0-2,5"` into inclusive `SelectRange` spans.
pub fn parse_select_only(
  spec : StringView,
) -> Array[SelectRange] raise @spec.Refused {
  let out : Array[SelectRange] = []
  let mut pos = 0
  while pos < spec.length() {
    let mut comma = pos
    while comma < spec.length() && spec[comma] != ',' {
      comma = comma + 1
    }
    let part = spec[pos:comma]
    let mut dash = -1
    for i = 0; i < part.length(); i = i + 1 {
      if part[i] == '-' {
        dash = i
        break
      }
    }
    if dash >= 0 {
      let lo = parse_uint_dec(part[:dash])
      let hi = parse_uint_dec(part[dash + 1:])
      if hi < lo {
        raise @spec.Refused::InvalidUrl("BEP-53 range end < start")
      }
      out.push({ start: lo, end: hi, })
    } else {
      let idx = parse_uint_dec(part)
      out.push({ start: idx, end: idx, })
    }
    pos = comma + 1
  }
  out
}

///|
/// Format BEP-53 `SelectRange` items back to canonical `so=` syntax (e.g. `"0-2,5"`).
pub fn format_select_only(ranges : Array[SelectRange]) -> String {
  let buf = StringBuilder()
  for i = 0; i < ranges.length(); i = i + 1 {
    if i > 0 {
      buf.write_char(',')
    }
    let r = ranges[i]
    if r.start == r.end {
      buf.write_string(r.start.to_string())
    } else {
      buf.write_string("\{r.start}-\{r.end}")
    }
  }
  buf.to_string()
}

///|
/// Parsed BEP-9 / BEP-52 / BEP-53 `magnet:` URI.
#derive(Eq, @debug.Debug)
pub(all) struct MagnetUri {
  info_hash : @spec.InfoHash
  display_name : String?
  trackers : Array[String]
  web_seeds : Array[String]
  select_only : Array[SelectRange]
}

///|
/// Check whether file index `idx` is selected by BEP-53 `so=` (all selected if empty).
pub fn MagnetUri::selects_file(self : MagnetUri, idx : Int32) -> Bool {
  if self.select_only.length() == 0 {
    return true
  }
  for i = 0; i < self.select_only.length(); i = i + 1 {
    let r = self.select_only[i]
    if idx >= r.start && idx <= r.end {
      return true
    }
  }
  false
}

///|
/// Parse a `magnet:` URI using `@moonurl` query decoding and `@moonbase/base32`.
pub fn parse_magnet(uri : StringView) -> MagnetUri raise @spec.Refused {
  let u = @moonurl.Url::decode(uri) catch {
    e => raise @spec.Refused::InvalidUrl(@debug.to_string(e))
  }
  match u.scheme {
    Some("magnet") => ()
    _ => raise @spec.Refused::InvalidUrl("scheme must be magnet")
  }
  let q_str = match u.query {
    Some(s) => s
    None => raise @spec.Refused::InvalidUrl("magnet URI missing query")
  }
  let query = @moonurl.Query::decode(@utf8.encode(q_str)[:]) catch {
    e => raise @spec.Refused::InvalidUrl(@debug.to_string(e))
  }
  let mut v1 : Bytes? = None
  let mut v2 : Bytes? = None
  let xts = query.values("xt")
  for i = 0; i < xts.length(); i = i + 1 {
    let xt = xts[i]
    if xt.has_prefix("urn:btih:") {
      let body = xt[9:]
      let raw = if body.length() == 40 {
        @spec.hex_to_bytes(body)
      } else if body.length() == 32 {
        @base32.decode(body, kind=@base32.Kind::Std, padding=false) catch {
          e => raise @spec.Refused::InvalidHash(@debug.to_string(e))
        }
      } else {
        raise @spec.Refused::InvalidHash(
          "btih must be 40 hex or 32 base32 chars",
        )
      }
      v1 = Some(raw)
    } else if xt.has_prefix("urn:btmh:1220") {
      let body = xt[13:]
      if body.length() != 64 {
        raise @spec.Refused::InvalidHash("btmh sha256 must be 64 hex chars")
      }
      v2 = Some(@spec.hex_to_bytes(body))
    }
  }
  let info_hash = match (v1, v2) {
    (Some(h1), Some(h2)) => @spec.InfoHash::Hybrid(h1, h2)
    (Some(h1), None) => @spec.InfoHash::V1(h1)
    (None, Some(h2)) => @spec.InfoHash::V2(h2)
    (None, None) =>
      raise @spec.Refused::InvalidUrl("magnet URI missing xt=urn:btih/btmh")
  }
  let select_only : Array[SelectRange] = match query.get("so") {
    Some(so) => parse_select_only(so)
    None => []
  }
  {
    info_hash,
    display_name: query.get("dn"),
    trackers: query.values("tr"),
    web_seeds: query.values("ws"),
    select_only,
  }
}

///|
/// Format a `MagnetUri` back to its canonical URI string.
pub fn MagnetUri::to_string(self : MagnetUri) -> String {
  let buf = StringBuilder()
  buf.write_string("magnet:?")
  let mut first = true
  fn sep(b : StringBuilder, f : Bool) -> Bool {
    if !f {
      b.write_char('&')
    }
    false
  }
  match self.info_hash {
    V1(h) => {
      first = sep(buf, first)
      buf.write_string("xt=urn:btih:")
      buf.write_string(@spec.bytes_to_hex(h[:]))
    }
    V2(h) => {
      first = sep(buf, first)
      buf.write_string("xt=urn:btmh:1220")
      buf.write_string(@spec.bytes_to_hex(h[:]))
    }
    Hybrid(h1, h2) => {
      first = sep(buf, first)
      buf.write_string("xt=urn:btih:")
      buf.write_string(@spec.bytes_to_hex(h1[:]))
      first = sep(buf, first)
      buf.write_string("xt=urn:btmh:1220")
      buf.write_string(@spec.bytes_to_hex(h2[:]))
    }
  }
  match self.display_name {
    Some(dn) => {
      first = sep(buf, first)
      buf.write_string("dn=")
      buf.write_string(@moonurl.escape_text(dn, kind=@moonurl.Kind::Query))
    }
    None => ()
  }
  for i = 0; i < self.trackers.length(); i = i + 1 {
    first = sep(buf, first)
    buf.write_string("tr=")
    buf.write_string(
      @moonurl.escape_text(self.trackers[i], kind=@moonurl.Kind::Query),
    )
  }
  for i = 0; i < self.web_seeds.length(); i = i + 1 {
    first = sep(buf, first)
    buf.write_string("ws=")
    buf.write_string(
      @moonurl.escape_text(self.web_seeds[i], kind=@moonurl.Kind::Query),
    )
  }
  if self.select_only.length() > 0 {
    first = sep(buf, first)
    buf.write_string("so=")
    buf.write_string(format_select_only(self.select_only))
  }
  buf.to_string()
}
