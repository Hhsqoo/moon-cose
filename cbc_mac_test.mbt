///|
test "AES-CBC-MAC Mac0 round trip, truncation, and key_ops" {
  let key = @cose.CoseKey::Sym(
    @cose.SymKey::new(hex("DDDC08972DF9BE62855291A17A1B4CF7")),
  )
  let payload = @utf8.encode("This is the content.")
  let made = @cose.Mac0::mac(
    @cose.Header::with_alg(@cose.AesMac128_64),
    @cose.Header::empty(),
    Some(payload),
    b"",
    key,
  ) catch {
    err => abort("\{err}")
  }
  assert_eq(made.tag.length(), 8)
  let decoded = @cose.Mac0::decode(made.encode()) catch {
    err => abort("\{err}")
  }
  decoded.verify(b"", key) catch {
    err => abort("\{err}")
  }
  let bad = @cose.Mac0::{ ..decoded, tag: flip_last(decoded.tag), }
  expect_error("verify", () => bad.verify(b"", key))
  expect_error("structure", () => {
    ignore(
      @cose.Mac0::mac(
        @cose.Header::with_alg(@cose.AesMac128_64),
        @cose.Header::empty(),
        Some(payload),
        b"",
        @cose.CoseKey::Sym(
          @cose.SymKey::new(hex("00112233445566778899aabbccddeeff0011")),
        ),
      ),
    )
  })
  let ops = @cose.CoseKey::Sym({
    ..@cose.SymKey::new(hex("DDDC08972DF9BE62855291A17A1B4CF7")),
    key_ops: [1],
  })
  expect_error("structure", () => {
    ignore(
      @cose.Mac0::mac(
        @cose.Header::with_alg(@cose.AesMac128_128),
        @cose.Header::empty(),
        Some(b""),
        b"",
        ops,
      ),
    )
  })
  let allowed = @cose.CoseKey::Sym({
    ..@cose.SymKey::new(hex("DDDC08972DF9BE62855291A17A1B4CF7")),
    key_ops: [10],
  })
  let full = @cose.Mac0::mac(
    @cose.Header::with_alg(@cose.AesMac128_128),
    @cose.Header::empty(),
    Some(payload),
    hex("aa"),
    allowed,
  ) catch {
    err => abort("\{err}")
  }
  assert_eq(full.tag.length(), 16)
  full.verify(hex("aa"), allowed) catch {
    err => abort("\{err}")
  }
  expect_error("verify", () => full.verify(b"", allowed))
  let wide = @cose.CoseKey::Sym(
    @cose.SymKey::new(
      hex("DDDC08972DF9BE62855291A17A1B4CF7F32AB2CCC0FB84237E55B4280DCA5EA4"),
    ),
  )
  let mac256 = @cose.Mac0::mac(
    @cose.Header::with_alg(@cose.AesMac256_128),
    @cose.Header::empty(),
    Some(payload),
    b"",
    wide,
  ) catch {
    err => abort("\{err}")
  }
  assert_eq(mac256.tag.length(), 16)
  mac256.verify(b"", wide) catch {
    err => abort("\{err}")
  }
  expect_error("structure", () => {
    ignore(
      @cose.Mac0::mac(
        @cose.Header::with_alg(@cose.AesMac256_64),
        @cose.Header::empty(),
        Some(payload),
        b"",
        key,
      ),
    )
  })
}
