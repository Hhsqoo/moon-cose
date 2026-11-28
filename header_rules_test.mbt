///|
fn rules_payload() -> Bytes {
  @utf8.encode("rules")
}

///|
test "crit must be protected and must name a protected label" {
  let key = ed25519_key()
  let payload = rules_payload()
  let signed = @cose.Sign1::sign(
    {
      ..@cose.Header::with_alg(@cose.EdDSA),
      crit: [@cose.Label::Int(4)],
      kid: Some(@utf8.encode("k")),
    },
    @cose.Header::empty(),
    Some(payload),
    b"",
    key,
  ) catch {
    err => abort("\{err}")
  }
  signed.verify(b"", key) catch {
    err => abort("\{err}")
  }
  expect_error("structure", () => {
    ignore(
      @cose.Sign1::sign(
        @cose.Header::with_alg(@cose.EdDSA),
        {
          ..@cose.Header::empty(),
          crit: [@cose.Label::Int(4)],
          kid: Some(@utf8.encode("k")),
        },
        Some(payload),
        b"",
        key,
      ),
    )
  })
  expect_error("structure", () => {
    ignore(
      @cose.Sign1::sign(
        { ..@cose.Header::with_alg(@cose.EdDSA), crit: [@cose.Label::Int(4)], },
        { ..@cose.Header::empty(), kid: Some(@utf8.encode("k")), },
        Some(payload),
        b"",
        key,
      ),
    )
  })
}

///|
test "IV and partial IV cannot share a layer" {
  let key = @cose.CoseKey::Sym(
    @cose.SymKey::new(hex("849b57219dae48de646d07dbb533566e")),
  )
  expect_error("structure", () => {
    ignore(
      @cose.Encrypt0::encrypt(
        @cose.Header::with_alg(@cose.A128GCM),
        {
          ..@cose.Header::empty(),
          iv: Some(hex("02d1f7e6f26c43d4868d87ce")),
          partial_iv: Some(hex("61a7")),
        },
        rules_payload(),
        b"",
        key,
      ),
    )
  })
}

///|
test "direct partial IV uses the recipient Base IV" {
  let cek = hex("849b57219dae48de646d07dbb533566e")
  let base = hex("89f52f65a1c5809300000000")
  let partial = hex("61a7")
  let full = hex("89f52f65a1c58093000061a7")
  let key = @cose.CoseKey::Sym({
    ..@cose.SymKey::new(cek),
    base_iv: Some(base),
    kid: Some(@utf8.encode("cek")),
  })
  let plain = rules_payload()
  let input : @cose.RecipientInput = {
    prot: @cose.Header::empty(),
    unprotected: {
      ..@cose.Header::with_alg(@cose.Direct),
      kid: Some(@utf8.encode("cek")),
    },
    key,
    recipients: [],
    agreement: None,
    seed: None,
  }
  let from_partial = @cose.Encrypt::encrypt(
    @cose.Header::with_alg(@cose.A128GCM),
    { ..@cose.Header::empty(), partial_iv: Some(partial), },
    plain,
    b"",
    cek,
    [input],
  ) catch {
    err => abort("\{err}")
  }
  let from_full = @cose.Encrypt::encrypt(
    @cose.Header::with_alg(@cose.A128GCM),
    { ..@cose.Header::empty(), iv: Some(full), },
    plain,
    b"",
    cek,
    [input],
  ) catch {
    err => abort("\{err}")
  }
  match (from_partial.ciphertext, from_full.ciphertext) {
    (Some(left), Some(right)) =>
      assert_eq(@hex.encode(left), @hex.encode(right))
    _ => abort("missing ciphertext")
  }
  assert_eq(
    @utf8.decode_lossy(
      from_partial.decrypt(b"", key) catch {
        err => abort("\{err}")
      },
    ),
    "rules",
  )
}

///|
test "recipient alg in the protected header is used for HKDF" {
  let prot = @cose.Protected::from_header({
    ..@cose.Header::with_alg(@cose.DirectHkdfSha256),
    salt: Some(kdf_salt),
  }) catch {
    err => abort("\{err}")
  }
  assert_eq(@hex.encode(prot.raw), "a20129334d000102030405060708090a0b0c")
  let cek = hex("be59fb9701c023d1a01f734bf5bc949a")
  let message = @cose.Encrypt::encrypt(
    @cose.Header::with_alg(@cose.A128GCM),
    { ..@cose.Header::empty(), iv: Some(kdf_iv), },
    @utf8.encode("derived"),
    b"",
    cek,
    [
      {
        prot: prot.header,
        unprotected: {
          ..@cose.Header::empty(),
          kid: Some(@utf8.encode("ikm")),
        },
        key: ikm32(),
        recipients: [],
        agreement: None,
        seed: None,
      },
    ],
  ) catch {
    err => abort("\{err}")
  }
  assert_eq(
    @utf8.decode_lossy(
      message.decrypt(b"", ikm32()) catch {
        err => abort("\{err}")
      },
    ),
    "derived",
  )
}

///|
test "countersignature labels are rejected and other unknown labels are kept" {
  expect_error("unsupported", () => {
    ignore(@cose.Protected::from_raw(hex("a10740")))
  })
  expect_error("unsupported", () => {
    ignore(@cose.Protected::from_raw(hex("a10940")))
  })
  expect_error("unsupported", () => {
    ignore(@cose.Protected::from_raw(hex("a10b40")))
  })
  expect_error("unsupported", () => {
    ignore(@cose.Protected::from_raw(hex("a10c40")))
  })
  let key = ed25519_key()
  expect_error("unsupported", () => {
    ignore(
      @cose.Sign1::sign(
        @cose.Header::with_alg(@cose.EdDSA),
        {
          ..@cose.Header::empty(),
          rest: [(@cose.Label::Int(11), @cbor.Bytes(b""))],
        },
        Some(rules_payload()),
        b"",
        key,
      ),
    )
  })
  let kept = @cose.Sign1::sign(
    @cose.Header::with_alg(@cose.EdDSA),
    {
      ..@cose.Header::empty(),
      rest: [(@cose.Label::Int(99), @cbor.Integer(1L))],
    },
    Some(rules_payload()),
    b"",
    key,
  ) catch {
    err => abort("\{err}")
  }
  kept.verify(b"", key) catch {
    err => abort("\{err}")
  }
  if kept.unprotected.rest.length() != 1 {
    abort("unknown header was dropped")
  }
}

///|
test "ES384 and ES512 are rejected" {
  let payload = Some(rules_payload())
  expect_error("unsupported", () => {
    ignore(
      @cose.Sign1::sign(
        @cose.Header::with_alg(@cose.CoseAlg::Int(-35)),
        @cose.Header::empty(),
        payload,
        b"",
        p256_key(),
      ),
    )
  })
  expect_error("unsupported", () => {
    ignore(
      @cose.Sign1::sign(
        @cose.Header::with_alg(@cose.CoseAlg::Int(-36)),
        @cose.Header::empty(),
        payload,
        b"",
        p256_key(),
      ),
    )
  })
  expect_error("unsupported", () => {
    ignore(
      @cose.Sign1::sign(
        @cose.Header::with_alg(@cose.CoseAlg::Text("ES384")),
        @cose.Header::empty(),
        payload,
        b"",
        p256_key(),
      ),
    )
  })
}
