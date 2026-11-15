///|
/// Lenient CBOR decoder for COSE.
///
/// `2515050242/cbor` rejects non-shortest lengths. RFC 8949 allows those
/// encodings, and RFC 9052 requires verifiers to use the protected header
/// bytes as received. This decoder accepts every well-formed encoding and
/// still rejects truncation, reserved additional information, broken UTF-8,
/// indefinite-string chunks of the wrong type, and duplicate map keys.
let cbor_max_depth : Int32 = 64

///|
let cbor_max_items : Int32 = 100000

///|
fn cbor_byte(data : Bytes, offset : Array[Int32]) -> Byte raise CoseError {
  if offset[0] >= data.length() {
    raise MalformedCbor("truncated CBOR")
  }
  let byte = data[offset[0]]
  offset[0] = offset[0] + 1
  byte
}

///|
fn cbor_argument(
  data : Bytes,
  offset : Array[Int32],
  info : Int32,
) -> UInt64 raise CoseError {
  if info < 24 {
    info.to_uint64()
  } else if info == 24 {
    cbor_byte(data, offset).to_uint64()
  } else if info == 25 {
    let hi = cbor_byte(data, offset).to_uint64()
    let lo = cbor_byte(data, offset).to_uint64()
    (hi << 8) | lo
  } else if info == 26 {
    let mut value = 0UL
    for i = 0; i < 4; i = i + 1 {
      value = (value << 8) | cbor_byte(data, offset).to_uint64()
    }
    value
  } else if info == 27 {
    let mut value = 0UL
    for i = 0; i < 8; i = i + 1 {
      value = (value << 8) | cbor_byte(data, offset).to_uint64()
    }
    value
  } else {
    raise MalformedCbor("reserved CBOR additional information")
  }
}

///|
fn cbor_length(
  data : Bytes,
  offset : Array[Int32],
  info : Int32,
) -> Int32 raise CoseError {
  let value = cbor_argument(data, offset, info)
  let remaining = data.length() - offset[0]
  if value > remaining.to_uint64() || value > cbor_max_items.to_uint64() {
    raise MalformedCbor("CBOR length exceeds the remaining input")
  }
  value.to_int()
}

///|
fn cbor_unsigned(value : UInt64) -> @cbor.CborValue {
  if value > 9223372036854775807UL {
    @cbor.Unsigned(value)
  } else {
    @cbor.Integer(value.reinterpret_as_int64())
  }
}

///|
fn cbor_pow2(exp : Int32) -> Double {
  let mut result = 1.0
  let mut n = exp
  if n < 0 {
    n = -n
    for i = 0; i < n; i = i + 1 {
      ignore(i)
      result = result / 2.0
    }
  } else {
    for i = 0; i < n; i = i + 1 {
      ignore(i)
      result = result * 2.0
    }
  }
  result
}

///|
fn cbor_half(bits : Int32) -> Double {
  let sign = if (bits & 0x8000) == 0 { 1.0 } else { -1.0 }
  let exp = (bits >> 10) & 0x1F
  let frac = bits & 0x3FF
  if exp == 0 {
    if frac == 0 {
      sign * 0.0
    } else {
      sign * (frac.to_double() / 1024.0) * cbor_pow2(-14)
    }
  } else if exp == 31 {
    if frac == 0 {
      sign * (1.0 / 0.0)
    } else {
      0.0 / 0.0
    }
  } else {
    sign * (1.0 + frac.to_double() / 1024.0) * cbor_pow2(exp - 15)
  }
}

///|
fn cbor_copy(
  data : Bytes,
  offset : Array[Int32],
  len : Int32,
) -> Bytes raise CoseError {
  if offset[0] + len > data.length() {
    raise MalformedCbor("truncated CBOR")
  }
  let out = bytes_slice(data, offset[0], offset[0] + len)
  offset[0] = offset[0] + len
  out
}

///|
fn cbor_text(bytes : Bytes) -> String raise CoseError {
  @utf8.decode(bytes) catch {
    _ => raise MalformedCbor("CBOR text is not UTF-8")
  }
}

///|
fn cbor_same(left : @cbor.CborValue, right : @cbor.CborValue) -> Bool {
  match (left, right) {
    (@cbor.Integer(a), @cbor.Integer(b)) => a == b
    (@cbor.Unsigned(a), @cbor.Unsigned(b)) => a == b
    (@cbor.Integer(a), @cbor.Unsigned(b)) =>
      a >= 0L && a.reinterpret_as_uint64() == b
    (@cbor.Unsigned(a), @cbor.Integer(b)) =>
      b >= 0L && b.reinterpret_as_uint64() == a
    (@cbor.Bytes(a), @cbor.Bytes(b)) => bytes_eq(a, b)
    (@cbor.Text(a), @cbor.Text(b)) => a == b
    (@cbor.Simple(a), @cbor.Simple(b)) => a == b
    (@cbor.Float64(a), @cbor.Float64(b)) => a == b || (a != a && b != b)
    (@cbor.Tag(ta, va), @cbor.Tag(tb, vb)) => ta == tb && cbor_same(va, vb)
    (@cbor.Array(a), @cbor.Array(b)) => {
      if a.length() != b.length() {
        return false
      }
      for i = 0; i < a.length(); i = i + 1 {
        if !cbor_same(a[i], b[i]) {
          return false
        }
      }
      true
    }
    (@cbor.Map(a), @cbor.Map(b)) => {
      if a.length() != b.length() {
        return false
      }
      for i = 0; i < a.length(); i = i + 1 {
        if !cbor_same(a[i].0, b[i].0) || !cbor_same(a[i].1, b[i].1) {
          return false
        }
      }
      true
    }
    _ => false
  }
}

///|
fn cbor_value(
  data : Bytes,
  offset : Array[Int32],
  depth : Int32,
) -> @cbor.CborValue raise CoseError {
  if depth > cbor_max_depth {
    raise MalformedCbor("CBOR nesting is too deep")
  }
  let initial = cbor_byte(data, offset).to_int()
  let major = initial >> 5
  let info = initial & 0x1F
  if major == 0 {
    cbor_unsigned(cbor_argument(data, offset, info))
  } else if major == 1 {
    let arg = cbor_argument(data, offset, info)
    if arg > 9223372036854775807UL {
      raise MalformedCbor("negative integer exceeds Int64")
    }
    @cbor.Integer(-1L - arg.reinterpret_as_int64())
  } else if major == 2 {
    cbor_bytes(data, offset, info, depth)
  } else if major == 3 {
    cbor_text_value(data, offset, info, depth)
  } else if major == 4 {
    cbor_array(data, offset, info, depth)
  } else if major == 5 {
    cbor_map(data, offset, info, depth)
  } else if major == 6 {
    if info == 31 {
      raise MalformedCbor("indefinite-length tag")
    }
    let tag = cbor_argument(data, offset, info)
    @cbor.Tag(tag, cbor_value(data, offset, depth + 1))
  } else if info == 31 {
    raise MalformedCbor("unexpected CBOR break")
  } else if info < 24 {
    @cbor.Simple(info.to_byte())
  } else if info == 24 {
    let simple = cbor_byte(data, offset).to_int()
    if simple < 32 {
      raise MalformedCbor("invalid simple value")
    }
    @cbor.Simple(simple.to_byte())
  } else if info == 25 {
    let bits = cbor_argument(data, offset, 25).to_int()
    @cbor.Float64(cbor_half(bits))
  } else if info == 26 {
    let bits = cbor_argument(data, offset, 26).to_int()
    @cbor.Float64(Float::reinterpret_from_int(bits).to_double())
  } else if info == 27 {
    let bits = cbor_argument(data, offset, 27)
    @cbor.Float64(bits.reinterpret_as_int64().reinterpret_as_double())
  } else {
    raise MalformedCbor("reserved CBOR additional information")
  }
}

///|
fn cbor_bytes(
  data : Bytes,
  offset : Array[Int32],
  info : Int32,
  depth : Int32,
) -> @cbor.CborValue raise CoseError {
  if info == 31 {
    let mut acc = bytes_empty()
    while true {
      if offset[0] >= data.length() {
        raise MalformedCbor("truncated indefinite byte string")
      }
      if data[offset[0]] == b'\xff' {
        offset[0] = offset[0] + 1
        break
      }
      cbor_definite_chunk(data, offset, 2)
      let chunk = cbor_value(data, offset, depth + 1)
      match chunk {
        @cbor.Bytes(part) => acc = bytes_concat(acc, part)
        _ =>
          raise MalformedCbor(
            "indefinite byte string chunk is not a byte string",
          )
      }
    }
    @cbor.Bytes(acc)
  } else {
    @cbor.Bytes(cbor_copy(data, offset, cbor_length(data, offset, info)))
  }
}

///|
fn cbor_text_value(
  data : Bytes,
  offset : Array[Int32],
  info : Int32,
  depth : Int32,
) -> @cbor.CborValue raise CoseError {
  if info == 31 {
    let mut acc = ""
    while true {
      if offset[0] >= data.length() {
        raise MalformedCbor("truncated indefinite text string")
      }
      if data[offset[0]] == b'\xff' {
        offset[0] = offset[0] + 1
        break
      }
      cbor_definite_chunk(data, offset, 3)
      let chunk = cbor_value(data, offset, depth + 1)
      match chunk {
        @cbor.Text(part) => acc = acc + part
        _ => raise MalformedCbor("indefinite text chunk is not text")
      }
    }
    @cbor.Text(acc)
  } else {
    @cbor.Text(
      cbor_text(cbor_copy(data, offset, cbor_length(data, offset, info))),
    )
  }
}

///|
fn cbor_array(
  data : Bytes,
  offset : Array[Int32],
  info : Int32,
  depth : Int32,
) -> @cbor.CborValue raise CoseError {
  let items : Array[@cbor.CborValue] = []
  if info == 31 {
    while true {
      if offset[0] >= data.length() {
        raise MalformedCbor("truncated indefinite array")
      }
      if data[offset[0]] == b'\xff' {
        offset[0] = offset[0] + 1
        break
      }
      if items.length() >= cbor_max_items {
        raise MalformedCbor("CBOR array is too large")
      }
      items.push(cbor_value(data, offset, depth + 1))
    }
  } else {
    let len = cbor_length(data, offset, info)
    for i = 0; i < len; i = i + 1 {
      ignore(i)
      items.push(cbor_value(data, offset, depth + 1))
    }
  }
  @cbor.Array(items)
}

///|
fn cbor_map(
  data : Bytes,
  offset : Array[Int32],
  info : Int32,
  depth : Int32,
) -> @cbor.CborValue raise CoseError {
  let pairs : Array[(@cbor.CborValue, @cbor.CborValue)] = []
  if info == 31 {
    while true {
      if offset[0] >= data.length() {
        raise MalformedCbor("truncated indefinite map")
      }
      if data[offset[0]] == b'\xff' {
        offset[0] = offset[0] + 1
        break
      }
      if pairs.length() >= cbor_max_items {
        raise MalformedCbor("CBOR map is too large")
      }
      let key = cbor_value(data, offset, depth + 1)
      let item = cbor_value(data, offset, depth + 1)
      cbor_put(pairs, key, item)
    }
  } else {
    let len = cbor_length(data, offset, info)
    for i = 0; i < len; i = i + 1 {
      ignore(i)
      let key = cbor_value(data, offset, depth + 1)
      let item = cbor_value(data, offset, depth + 1)
      cbor_put(pairs, key, item)
    }
  }
  @cbor.Map(pairs)
}

///|
fn cbor_definite_chunk(
  data : Bytes,
  offset : Array[Int32],
  major : Int32,
) -> Unit raise CoseError {
  let head = data[offset[0]].to_int()
  if head >> 5 != major || (head & 0x1F) == 31 {
    raise MalformedCbor("indefinite string chunk must be a definite string")
  }
}

///|
fn cbor_put(
  pairs : Array[(@cbor.CborValue, @cbor.CborValue)],
  key : @cbor.CborValue,
  item : @cbor.CborValue,
) -> Unit raise CoseError {
  for i = 0; i < pairs.length(); i = i + 1 {
    if cbor_same(pairs[i].0, key) {
      raise BadStructure("duplicate CBOR map key")
    }
  }
  pairs.push((key, item))
}

///|
fn decode_cbor(bytes : Bytes) -> @cbor.CborValue raise CoseError {
  let offset = [0]
  let value = cbor_value(bytes, offset, 0)
  if offset[0] != bytes.length() {
    raise MalformedCbor("trailing bytes after CBOR value")
  }
  value
}

///|
fn cbor_unwrap(value : @cbor.CborValue) -> @cbor.CborValue {
  let mut current = value
  for i = 0; i < 8; i = i + 1 {
    ignore(i)
    match current {
      @cbor.Tag(_, inner) => current = inner
      _ => return current
    }
  }
  current
}
