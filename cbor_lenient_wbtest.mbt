///|
fn hex_nibble(byte : Byte) -> Int32 {
  let n = byte.to_int()
  if n >= 48 && n <= 57 {
    n - 48
  } else if n >= 97 && n <= 102 {
    n - 87
  } else if n >= 65 && n <= 70 {
    n - 55
  } else {
    abort("bad hex")
  }
}

///|
fn hx(text : String) -> Bytes {
  let raw = @utf8.encode(text)
  if raw.length() % 2 != 0 {
    abort("odd hex")
  }
  let out = Array::make(raw.length() / 2, b'\x00')
  let mut i = 0
  while i < raw.length() {
    let hi = hex_nibble(raw[i])
    let lo = hex_nibble(raw[i + 1])
    out[i / 2] = ((hi << 4) | lo).to_byte()
    i = i + 2
  }
  Bytes::from_array(out)
}

///|
fn same_bytes(left : Bytes, right : Bytes) -> Bool {
  if left.length() != right.length() {
    return false
  }
  for i = 0; i < left.length(); i = i + 1 {
    if left[i] != right[i] {
      return false
    }
  }
  true
}

///|
fn expect_int(text : String, want : Int64) -> Unit raise CoseError {
  match decode_cbor(hx(text)) {
    @cbor.Integer(got) => if got != want { abort("\{text} decoded as \{got}") }
    _ => abort("\{text} is not an integer")
  }
}

///|
fn expect_text(text : String, want : String) -> Unit raise CoseError {
  match decode_cbor(hx(text)) {
    @cbor.Text(got) => if got != want { abort("\{text} decoded as \{got}") }
    _ => abort("\{text} is not text")
  }
}

///|
fn expect_bstr(text : String, want : String) -> Unit raise CoseError {
  match decode_cbor(hx(text)) {
    @cbor.Bytes(got) =>
      if !same_bytes(got, hx(want)) {
        abort("\{text} byte string mismatch")
      }
    _ => abort("\{text} is not a byte string")
  }
}

///|
fn expect_simple(text : String, want : Int32) -> Unit raise CoseError {
  match decode_cbor(hx(text)) {
    @cbor.Simple(got) =>
      if got.to_int() != want {
        abort("\{text} decoded as simple \{got.to_int()}")
      }
    _ => abort("\{text} is not a simple value")
  }
}

///|
fn expect_malformed(run : () -> Unit raise CoseError) -> Unit {
  try {
    run()
    abort("expected MalformedCbor")
  } catch {
    MalformedCbor(_) => ()
    err => abort("unexpected \{err}")
  }
}

///|
fn expect_bad(run : () -> Unit raise CoseError) -> Unit {
  try {
    run()
    abort("expected BadStructure")
  } catch {
    BadStructure(_) => ()
    err => abort("unexpected \{err}")
  }
}

///|
fn map_has(value : @cbor.CborValue, key : Int64, item : Int64) -> Bool {
  match value {
    @cbor.Map(pairs) => {
      for i = 0; i < pairs.length(); i = i + 1 {
        match pairs[i] {
          (@cbor.Integer(k), @cbor.Integer(v)) =>
            if k == key && v == item {
              return true
            }
          _ => ()
        }
      }
      false
    }
    _ => false
  }
}

///|
fn nested_arrays(depth : Int32) -> Bytes {
  let out = Array::make(depth + 1, b'\x81')
  out[depth] = b'\x00'
  Bytes::from_array(out)
}

///|
fn xorshift(state : Array[UInt64]) -> UInt64 {
  let mut x = state[0]
  x = x ^ (x << 13)
  x = x ^ (x >> 7)
  x = x ^ (x << 17)
  state[0] = x
  x
}

///|
fn random_cbor(state : Array[UInt64], len : Int32) -> Bytes {
  let out : Array[Byte] = []
  for i = 0; i < len; i = i + 1 {
    ignore(i)
    out.push((xorshift(state) & 0xFFUL).to_int().to_byte())
  }
  Bytes::from_array(out)
}

///|
fn take_prefix(bytes : Bytes, len : Int32) -> Bytes {
  let out = Array::make(len, b'\x00')
  for i = 0; i < len; i = i + 1 {
    out[i] = bytes[i]
  }
  Bytes::from_array(out)
}

///|
test "RFC 8949 appendix A well-formed values decode" {
  expect_int("00", 0L)
  expect_int("01", 1L)
  expect_int("0a", 10L)
  expect_int("17", 23L)
  expect_int("1818", 24L)
  expect_int("1864", 100L)
  expect_int("1903e8", 1000L)
  expect_int("1a000f4240", 1000000L)
  expect_int("1b000000e8d4a51000", 1000000000000L)
  expect_int("20", -1L)
  expect_int("29", -10L)
  expect_int("3863", -100L)
  expect_int("3903e7", -1000L)
  match decode_cbor(hx("1bffffffffffffffff")) {
    @cbor.Unsigned(got) =>
      if got != 18446744073709551615UL {
        abort("uint64 max")
      }
    _ => abort("uint64 max type")
  }
  expect_bstr("40", "")
  expect_bstr("4401020304", "01020304")
  expect_text("60", "")
  expect_text("6161", "a")
  expect_text("6449455446", "IETF")
  expect_text("62225c", "\"\\")
  match decode_cbor(hx("80")) {
    @cbor.Array(items) => if items.length() != 0 { abort("empty array") }
    _ => abort("array")
  }
  match decode_cbor(hx("a0")) {
    @cbor.Map(pairs) => if pairs.length() != 0 { abort("empty map") }
    _ => abort("map")
  }
  let sample = decode_cbor(hx("a201020304"))
  if !map_has(sample, 1L, 2L) || !map_has(sample, 3L, 4L) {
    abort("map pairs")
  }
  expect_simple("f4", 20)
  expect_simple("f5", 21)
  expect_simple("f6", 22)
  expect_simple("f7", 23)
  match decode_cbor(hx("f93e00")) {
    @cbor.Float64(got) => if got != 1.5 { abort("half 1.5") }
    _ => abort("half")
  }
  match decode_cbor(hx("fa47c35000")) {
    @cbor.Float64(got) => if got != 100000.0 { abort("single 100000") }
    _ => abort("single")
  }
  match decode_cbor(hx("f97c00")) {
    @cbor.Float64(got) => if got != 1.0 / 0.0 { abort("infinity") }
    _ => abort("infinity type")
  }
  match decode_cbor(hx("f97e00")) {
    @cbor.Float64(got) => if got == got { abort("nan compared equal") }
    _ => abort("nan type")
  }
  match decode_cbor(hx("c074323031332d30332d32315432303a30343a30305a")) {
    @cbor.Tag(tag, @cbor.Text(text)) =>
      if tag != 0UL || text != "2013-03-21T20:04:00Z" {
        abort("tag 0")
      }
    _ => abort("tag")
  }
  expect_bstr("5f4101420203ff", "010203")
  expect_text("7f657374726561646d696e67ff", "streaming")
  match decode_cbor(hx("9f010203ff")) {
    @cbor.Array(items) => if items.length() != 3 { abort("indefinite array") }
    _ => abort("indefinite array type")
  }
  let indef = decode_cbor(hx("bf6161614161626142616361436164614461656145ff"))
  match indef {
    @cbor.Map(pairs) => if pairs.length() != 5 { abort("indefinite map") }
    _ => abort("indefinite map type")
  }
}

///|
test "non-shortest integers and lengths are accepted" {
  expect_int("1801", 1L)
  expect_int("190001", 1L)
  expect_int("1a00000001", 1L)
  expect_int("1b0000000000000001", 1L)
  expect_int("3800", -1L)
  expect_int("390000", -1L)
  expect_bstr("580161", "61")
  expect_bstr("59000161", "61")
  expect_text("780161", "a")
  expect_text("79000161", "a")
}

///|
test "indefinite strings, arrays, and maps are accepted" {
  expect_bstr("5fff", "")
  expect_bstr("5f41014102ff", "0102")
  expect_text("7fff", "")
  expect_text("7f61616162ff", "ab")
  match decode_cbor(hx("9fff")) {
    @cbor.Array(items) =>
      if items.length() != 0 {
        abort("empty indefinite array")
      }
    _ => abort("empty indefinite array type")
  }
  match decode_cbor(hx("9f018202039f0405ffff")) {
    @cbor.Array(items) =>
      if items.length() != 3 {
        abort("nested indefinite array")
      }
    _ => abort("nested indefinite array type")
  }
  let value = decode_cbor(hx("bf03040102ff"))
  if !map_has(value, 3L, 4L) || !map_has(value, 1L, 2L) {
    abort("indefinite map pairs")
  }
  expect_malformed(() => ignore(decode_cbor(hx("5f5f4101ffff"))))
  expect_malformed(() => ignore(decode_cbor(hx("5f6161ff"))))
  expect_malformed(() => ignore(decode_cbor(hx("7f4101ff"))))
}

///|
test "duplicate CBOR map key is rejected" {
  expect_bad(() => ignore(decode_cbor(hx("a201020103"))))
  expect_bad(() => ignore(decode_cbor(hx("a20102180103"))))
  expect_bad(() => ignore(decode_cbor(hx("bf01020103ff"))))
}

///|
test "truncated and huge CBOR is rejected" {
  expect_malformed(() => ignore(decode_cbor(hx("18"))))
  expect_malformed(() => ignore(decode_cbor(hx("4401"))))
  expect_malformed(() => ignore(decode_cbor(hx("5f4101"))))
  expect_malformed(() => ignore(decode_cbor(hx("9f01"))))
  expect_malformed(() => ignore(decode_cbor(hx("bf01"))))
  expect_malformed(() => ignore(decode_cbor(hx("0000"))))
  expect_malformed(() => ignore(decode_cbor(hx("1c"))))
  expect_malformed(() => ignore(decode_cbor(hx("f800"))))
  expect_malformed(() => ignore(decode_cbor(hx("61ff"))))
  expect_malformed(() => ignore(decode_cbor(hx("5bffffffffffffffff"))))
  expect_malformed(() => ignore(decode_cbor(hx("7bffffffffffffffff"))))
  expect_malformed(() => ignore(decode_cbor(hx("9bffffffffffffffff"))))
  expect_malformed(() => ignore(decode_cbor(hx("bbffffffffffffffff"))))
}

///|
test "deep nesting and huge lengths do not crash" {
  ignore(decode_cbor(nested_arrays(64)))
  expect_malformed(() => ignore(decode_cbor(nested_arrays(65))))
  expect_malformed(() => ignore(decode_cbor(nested_arrays(80))))
  expect_malformed(() => ignore(decode_cbor(hx("5affffffff"))))
  expect_malformed(() => ignore(decode_cbor(hx("9a7fffffff"))))
}

///|
test "random and truncated CBOR does not crash" {
  let state = [0x123456789abcdef0UL]
  for n = 0; n < 80; n = n + 1 {
    ignore(n)
    let len = (xorshift(state) & 31UL).to_int() + 1
    let raw = random_cbor(state, len)
    ignore(decode_cbor(raw)) catch {
      MalformedCbor(_) | BadStructure(_) => ()
      err => abort("unexpected \{err}")
    }
    if raw.length() > 1 {
      let cut = take_prefix(raw, raw.length() - 1)
      ignore(decode_cbor(cut)) catch {
        MalformedCbor(_) | BadStructure(_) => ()
        err => abort("unexpected \{err}")
      }
    }
  }
}
