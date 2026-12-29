///|
/// BEP-14 Local Service Discovery IPv4 multicast group (`239.192.152.143:6771`).
pub let lsd_multicast_v4 : String = "239.192.152.143:6771"

///|
/// BEP-14 Local Service Discovery IPv6 multicast group (`[ff15::efc0:988f]:6771`).
pub let lsd_multicast_v6 : String = "[ff15::efc0:988f]:6771"

///|
/// Parsed BEP-14 `BT-SEARCH * HTTP/1.1` LAN multicast announcement.
#derive(Eq, @debug.Debug)
pub(all) struct LsdAnnounce {
  host : String
  port : Int32
  info_hashes : Array[Bytes]
  cookie : String?
}

///|
/// Encode a BEP-14 LSD `BT-SEARCH * HTTP/1.1` datagram.
pub fn encode_lsd_announce(msg : LsdAnnounce) -> Bytes raise @spec.Refused {
  if msg.info_hashes.length() == 0 {
    raise @spec.Refused::Malformed(
      at=0,
      detail="LSD announce requires at least one infohash",
    )
  }
  let buf = StringBuilder()
  buf.write_string("BT-SEARCH * HTTP/1.1\r\n")
  buf.write_string("Host: \{msg.host}\r\n")
  buf.write_string("Port: \{msg.port}\r\n")
  for i = 0; i < msg.info_hashes.length(); i = i + 1 {
    let ih = msg.info_hashes[i]
    if ih.length() != 20 {
      raise @spec.Refused::InvalidHash("LSD infohash must be 20 bytes")
    }
    buf.write_string("Infohash: \{@spec.bytes_to_hex(ih[:])}\r\n")
  }
  match msg.cookie {
    Some(c) => buf.write_string("cookie: \{c}\r\n")
    None => ()
  }
  buf.write_string("\r\n\r\n")
  @utf8.encode(buf.to_string())
}

///|
/// Decode a BEP-14 LSD `BT-SEARCH * HTTP/1.1` datagram.
pub fn decode_lsd_announce(raw : BytesView) -> LsdAnnounce raise @spec.Refused {
  let text = @utf8.decode_lossy(raw)
  let lines = text.split("\r\n").collect()
  if lines.length() == 0 || lines[0] != "BT-SEARCH * HTTP/1.1" {
    raise @spec.Refused::Malformed(at=0, detail="expected BT-SEARCH * HTTP/1.1")
  }
  let mut host = ""
  let mut port = -1
  let info_hashes : Array[Bytes] = []
  let mut cookie : String? = None
  for i = 1; i < lines.length(); i = i + 1 {
    let line = lines[i]
    if line.length() == 0 {
      break
    }
    let mut colon = -1
    for j = 0; j < line.length(); j = j + 1 {
      if line[j] == ':' {
        colon = j
        break
      }
    }
    if colon < 0 {
      continue
    }
    let key = line[:colon].to_lower()
    let val = line[colon + 1:].trim()
    if key == "host" {
      host = val.to_owned()
    } else if key == "port" {
      let mut p = 0
      for j = 0; j < val.length(); j = j + 1 {
        let ch = val[j].to_int()
        if ch < '0'.to_int() || ch > '9'.to_int() {
          raise @spec.Refused::Malformed(at=0, detail="invalid LSD port")
        }
        p = p * 10 + (ch - '0'.to_int())
      }
      port = p
    } else if key == "infohash" {
      let ih = @spec.hex_to_bytes(val)
      if ih.length() != 20 {
        raise @spec.Refused::InvalidHash("LSD infohash must be 20 bytes")
      }
      info_hashes.push(ih)
    } else if key == "cookie" {
      cookie = Some(val.to_owned())
    }
  }
  if port <= 0 || port > 65535 || info_hashes.length() == 0 {
    raise @spec.Refused::Malformed(
      at=0,
      detail="LSD announce missing valid port or infohash",
    )
  }
  { host, port, info_hashes, cookie, }
}
