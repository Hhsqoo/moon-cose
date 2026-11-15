///|
fn join_bytes(left : Bytes, right : Bytes) -> Bytes {
  let out = Array::make(left.length() + right.length(), b'\x00')
  for i = 0; i < left.length(); i = i + 1 {
    out[i] = left[i]
  }
  for i = 0; i < right.length(); i = i + 1 {
    out[left.length() + i] = right[i]
  }
  Bytes::from_array(out)
}

///|
let sign1_noncanonical : String = "d812980444a1013807a04c6e6f6e63616e6f6e6963616c5840ee8c3d1ecb67bccc2bdc6418a225f24f73a6fc0088dfec64bbad16cd3797414c685c35c461f29b86ddbc365cb88522feaf398b750bc96d82d6394f3bdadc0e04"

///|
let mac0_noncanonical : String = "8444bf0105ffa0466d61632d6f6b58200960a672fc52e2c032288cc5d1e5f96a97d0e58c963cd690203707a882cba24c"

///|
test "map key order does not matter" {
  let header = @cose.Protected::from_raw(hex("a20441610127"))
  match header.header.alg {
    Some(alg) => if alg.normalize() != @cose.EdDSA { abort("alg") }
    None => abort("missing alg")
  }
  match header.header.kid {
    Some(kid) => if @hex.encode(kid) != "61" { abort("kid") }
    None => abort("missing kid")
  }
  let message = @cose.Sign1::decode(
    hex(
      "8446a20441610127a0456f726465725840ca84d072b4ab86ce9a9326e1bef597179118735a440dad7fbc1c369e6f2900ea7c975c24ae20e65b845e83f478c655597f8dde857399d1641476654233957203",
    ),
  )
  if message.tagged {
    abort("unsorted Sign1 is untagged")
  }
  message.verify(b"", ed25519_key())
  let resorted = @cose.Sign1::decode(
    hex(
      "8446a20127044161a0456f726465725840ca84d072b4ab86ce9a9326e1bef597179118735a440dad7fbc1c369e6f2900ea7c975c24ae20e65b845e83f478c655597f8dde857399d1641476654233957203",
    ),
  )
  expect_error("verify", () => resorted.verify(b"", ed25519_key()))
}

///|
test "half, single, and double floats are accepted" {
  let cases = [
    ("a11864f93e00", 1.5),
    ("a11864fa3fc00000", 1.5),
    ("a11864fb3ff8000000000000", 1.5),
  ]
  for i = 0; i < cases.length(); i = i + 1 {
    let header = @cose.Protected::from_raw(hex(cases[i].0))
    if header.header.rest.length() != 1 {
      abort("rest")
    }
    if header.header.rest[0].0 != @cose.Label::Int(100) {
      abort("label")
    }
    match header.header.rest[0].1 {
      @cbor.Float64(got) =>
        if got != cases[i].1 {
          abort("float \{cases[i].0}")
        }
      _ => abort("not a float")
    }
  }
}

///|
test "COSE tag may be present or absent" {
  let tagged = @cose.Sign1::decode(hex(sign1_noncanonical))
  if !tagged.tagged {
    abort("non-shortest tag 18 was dropped")
  }
  tagged.verify(b"", ed25519_key())
  let bare = @cose.Mac0::decode(hex(mac0_noncanonical))
  if bare.tagged {
    abort("untagged Mac0")
  }
  bare.verify(b"", sym_key())
}

///|
test "unrelated tag wrapping the COSE tag is accepted" {
  let signed = @cose.Sign1::sign(
    @cose.Header::with_alg(@cose.EdDSA),
    @cose.Header::empty(),
    Some(@utf8.encode("wrapped")),
    b"",
    ed25519_key(),
  )
  let wrapped = join_bytes(hex("d9d9f7"), signed.encode())
  let decoded = @cose.Sign1::decode(wrapped)
  decoded.verify(b"", ed25519_key())
}

///|
test "wrong COSE tag is rejected" {
  expect_error("structure", () => {
    ignore(@cose.Sign1::decode(join_bytes(hex("d862"), hex(mac0_noncanonical))))
  })
  expect_error("structure", () => {
    ignore(
      @cose.Sign1::decode(
        hex(
          "d903e68446a20441610127a0456f726465725840ca84d072b4ab86ce9a9326e1bef597179118735a440dad7fbc1c369e6f2900ea7c975c24ae20e65b845e83f478c655597f8dde857399d1641476654233957203",
        ),
      ),
    )
  })
}

///|
test "header label in both buckets is rejected" {
  expect_error("structure", () => {
    ignore(
      @cose.Sign1::sign(
        { ..@cose.Header::with_alg(@cose.EdDSA), kid: Some(hex("61")), },
        { ..@cose.Header::empty(), kid: Some(hex("62")), },
        Some(b"x"),
        b"",
        ed25519_key(),
      ),
    )
  })
  expect_error("structure", () => {
    ignore(@cose.Sign1::decode(hex("8443a10127a101274040")))
  })
}

///|
test "header type error is rejected" {
  expect_error("structure", () => {
    ignore(@cose.Sign1::decode(hex("844101a04040")))
  })
  expect_error("structure", () => ignore(@cose.CoseKey::decode(hex("a1016161"))))
}

///|
test "noncanonical protected Sign1 verifies and tamper fails" {
  let message = @cose.Sign1::decode(hex(sign1_noncanonical))
  if @hex.encode(message.protected_header.raw) != "a1013807" {
    abort("protected bytes were re-encoded")
  }
  message.verify(b"", ed25519_key())
  let again = @cose.Sign1::decode(message.encode())
  if @hex.encode(again.protected_header.raw) != "a1013807" {
    abort("encode dropped the received protected bytes")
  }
  again.verify(b"", ed25519_key())
  let canonical = @cose.Sign1::decode(
    hex(
      "d28443a10127a04c6e6f6e63616e6f6e6963616c5840ee8c3d1ecb67bccc2bdc6418a225f24f73a6fc0088dfec64bbad16cd3797414c685c35c461f29b86ddbc365cb88522feaf398b750bc96d82d6394f3bdadc0e04",
    ),
  )
  expect_error("verify", () => canonical.verify(b"", ed25519_key()))
  expect_error("verify", () => {
    let broken = @cose.Sign1::decode(flip_last(message.encode()))
    broken.verify(b"", ed25519_key())
  })
  let payload = @cose.Sign1::decode(
    hex(
      "d812980444a1013807a04c6e6f6e63616e6f6e6963616d5840ee8c3d1ecb67bccc2bdc6418a225f24f73a6fc0088dfec64bbad16cd3797414c685c35c461f29b86ddbc365cb88522feaf398b750bc96d82d6394f3bdadc0e04",
    ),
  )
  expect_error("verify", () => payload.verify(b"", ed25519_key()))
}

///|
test "noncanonical protected Mac0 verifies and tamper fails" {
  let message = @cose.Mac0::decode(hex(mac0_noncanonical))
  if @hex.encode(message.protected_header.raw) != "bf0105ff" {
    abort("mac protected bytes were re-encoded")
  }
  message.verify(b"", sym_key())
  let canonical = @cose.Mac0::decode(
    hex(
      "8443a10105a0466d61632d6f6b58200960a672fc52e2c032288cc5d1e5f96a97d0e58c963cd690203707a882cba24c",
    ),
  )
  expect_error("verify", () => canonical.verify(b"", sym_key()))
  expect_error("verify", () => {
    let broken = @cose.Mac0::decode(flip_last(message.encode()))
    broken.verify(b"", sym_key())
  })
}

///|
test "noncanonical protected Encrypt0 decrypts and tamper fails" {
  let wire = hex(
    "8344a1011801a1054c000102030405060708090a0b56288ee83820568852a1d484c1258723b27405ca53136a",
  )
  let message = @cose.Encrypt0::decode(wire)
  if @hex.encode(message.protected_header.raw) != "a1011801" {
    abort("encrypt protected bytes were re-encoded")
  }
  let plain = message.decrypt(b"", cek_key())
  if @utf8.decode_lossy(plain) != "enc-ok" {
    abort("plaintext")
  }
  let canonical = @cose.Encrypt0::decode(
    hex(
      "8343a10101a1054c000102030405060708090a0b56288ee83820568852a1d484c1258723b27405ca53136a",
    ),
  )
  expect_error("decrypt", () => ignore(canonical.decrypt(b"", cek_key())))
  expect_error("decrypt", () => {
    let broken = @cose.Encrypt0::decode(flip_last(wire))
    ignore(broken.decrypt(b"", cek_key()))
  })
}

///|
test "noncanonical signer protected COSE_Sign verifies" {
  let message = @cose.Sign::decode(
    hex(
      "8440a04c6e6f6e63616e6f6e6963616c9f8344a1013807a058408e2cec69d3c4ef2adbb15a582437f0b7d1ed266e97a55daf464914254f975e41e0dfe087cbf378f9c43fd543c5b40289cc08fd96635640cd31c29ad7244f1a03ff",
    ),
  )
  if @hex.encode(message.signatures[0].protected_header.raw) != "a1013807" {
    abort("signer protected bytes were re-encoded")
  }
  message.verify_signer(0, b"", ed25519_key())
  let canonical = @cose.Sign::decode(
    hex(
      "8440a04c6e6f6e63616e6f6e6963616c818343a10127a058408e2cec69d3c4ef2adbb15a582437f0b7d1ed266e97a55daf464914254f975e41e0dfe087cbf378f9c43fd543c5b40289cc08fd96635640cd31c29ad7244f1a03",
    ),
  )
  expect_error("verify", () => canonical.verify_signer(0, b"", ed25519_key()))
}

///|
test "generated messages stay deterministically encoded" {
  let signed = @cose.Sign1::sign(
    @cose.Header::with_alg(@cose.EdDSA),
    @cose.Header::empty(),
    Some(@utf8.encode("noncanonical")),
    b"",
    ed25519_key(),
  )
  if @hex.encode(signed.protected_header.raw) != "a10127" {
    abort("Sign1 protected was not deterministic")
  }
  let mac = @cose.Mac0::mac(
    @cose.Header::with_alg(@cose.HMAC_256_256),
    @cose.Header::empty(),
    Some(@utf8.encode("mac-ok")),
    b"",
    sym_key(),
  )
  if @hex.encode(mac.protected_header.raw) != "a10105" {
    abort("Mac0 protected was not deterministic")
  }
  let encrypted = @cose.Encrypt0::encrypt(
    @cose.Header::with_alg(@cose.A128GCM),
    { ..@cose.Header::empty(), iv: Some(hex("000102030405060708090a0b")), },
    @utf8.encode("enc-ok"),
    b"",
    cek_key(),
  )
  if @hex.encode(encrypted.protected_header.raw) != "a10101" {
    abort("Encrypt0 protected was not deterministic")
  }
}

///|
test "noncanonical COSE_Key is accepted" {
  let x = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
  let indefinite = @cose.CoseKey::decode(hex("bf01012006215820" + x + "ff"))
  let shortest = @cose.CoseKey::decode(hex("a318010138001806215820" + x))
  let reversed = @cose.CoseKey::decode(hex("a3215820" + x + "20060101"))
  if !bytes_eq_pub(indefinite.encode(), shortest.encode()) ||
    !bytes_eq_pub(shortest.encode(), reversed.encode()) {
    abort("COSE_Key canonical encode differs")
  }
  expect_error("structure", () => {
    ignore(@cose.CoseKey::decode(hex("a201010104")))
  })
}
