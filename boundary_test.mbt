///|
fn boundary_cek() -> Bytes {
  // HKDF-SHA-256, salt in the protected map together with crit [-20].
  // cryptography 41.0.7, COSE_KDF_Context over that protected bstr.
  hex("05be0ccc5a026c23c0a4f8c53e059f7c")
}

///|
fn boundary_secret() -> @cose.CoseKey {
  @cose.CoseKey::Sym({
    ..@cose.SymKey::new(
      hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
    ),
    kid: Some(@utf8.encode("ikm")),
  })
}

///|
fn boundary_message() -> @cose.Encrypt raise @cose.CoseError {
  @cose.Encrypt::encrypt(
    @cose.Header::with_alg(@cose.A128GCM),
    { ..@cose.Header::empty(), iv: Some(hex("02d1f7e6f26c43d4868d87ce")), },
    @utf8.encode("boundary"),
    b"",
    boundary_cek(),
    [
      {
        prot: {
          ..@cose.Header::empty(),
          crit: [@cose.Label::Int(-20)],
          salt: Some(hex("000102030405060708090a0b0c")),
        },
        unprotected: {
          ..@cose.Header::with_alg(@cose.DirectHkdfSha256),
          kid: Some(@utf8.encode("ikm")),
        },
        key: boundary_secret(),
        recipients: [],
        agreement: None,
        seed: None,
      },
    ],
  )
}

///|
test "critical salt is understood and a duplicate salt is rejected" {
  let message = boundary_message() catch { err => abort("\{err}") }
  assert_eq(
    @utf8.decode_lossy(
      message.decrypt(b"", boundary_secret()) catch {
        err => abort("\{err}")
      },
    ),
    "boundary",
  )
  let text = @cose.Encrypt::encrypt(
    @cose.Header::with_alg(@cose.A128GCM),
    { ..@cose.Header::empty(), iv: Some(hex("02d1f7e6f26c43d4868d87ce")), },
    @utf8.encode("boundary"),
    b"",
    hex("ec804547eaa7bfab53fdc90e2183da8f"),
    [
      {
        prot: @cose.Header::empty(),
        unprotected: {
          ..@cose.Header::empty(),
          alg: Some(@cose.CoseAlg::Text("direct+HKDF-SHA-256")),
          kid: Some(@utf8.encode("ikm")),
          salt: Some(hex("000102030405060708090a0b0c")),
        },
        key: boundary_secret(),
        recipients: [],
        agreement: None,
        seed: None,
      },
    ],
  ) catch {
    err => abort("\{err}")
  }
  ignore(text.decrypt(b"", boundary_secret()))
  expect_error("structure", () => {
    ignore(
      @cose.Encrypt::encrypt(
        @cose.Header::with_alg(@cose.A128GCM),
        { ..@cose.Header::empty(), iv: Some(hex("02d1f7e6f26c43d4868d87ce")), },
        @utf8.encode("boundary"),
        b"",
        boundary_cek(),
        [
          {
            prot: { ..@cose.Header::empty(), salt: Some(hex("aa")), },
            unprotected: {
              ..@cose.Header::with_alg(@cose.DirectHkdfSha256),
              salt: Some(hex("bb")),
            },
            key: boundary_secret(),
            recipients: [],
            agreement: None,
            seed: None,
          },
        ],
      ),
    )
  })
}

///|
test "a failed HKDF candidate does not block the next recipient" {
  let good = boundary_message() catch { err => abort("\{err}") }
  let bad_key = @cose.CoseKey::Sym({
    ..@cose.SymKey::new(
      hex("1111111111111111111111111111111111111111111111111111111111111111"),
    ),
    kid: Some(@utf8.encode("other")),
  })
  let bad = @cose.Recipient::{
    ..good.recipients[0],
    unprotected: {
      ..good.recipients[0].unprotected,
      kid: Some(@utf8.encode("other")),
    },
  }
  let both = @cose.Encrypt::{ ..good, recipients: [bad, good.recipients[0]], }
  assert_eq(
    @utf8.decode_lossy(
      both.decrypt_with(b"", [bad_key, boundary_secret()]) catch {
        err => abort("\{err}")
      },
    ),
    "boundary",
  )
  expect_error("decrypt", () => ignore(both.decrypt(b"", bad_key)))
}

///|
test "ECDH-SS can be opened from a static key id" {
  let alice = @cose.CoseKey::Okp({
    ..@cose.OkpKey::x25519(
      hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
      Some(
        hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
      ),
    ),
    kid: Some(@utf8.encode("alice")),
  })
  let bob = @cose.CoseKey::Okp({
    ..@cose.OkpKey::x25519(
      hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
      Some(
        hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"),
      ),
    ),
    kid: Some(@utf8.encode("bob")),
  })
  let message = @cose.Encrypt::encrypt(
    @cose.Header::with_alg(@cose.A128GCM),
    { ..@cose.Header::empty(), iv: Some(hex("02d1f7e6f26c43d4868d87ce")), },
    @utf8.encode("static"),
    b"",
    hex("a0e4dd02d384ea2abd8af0770143d0e6"),
    [
      {
        prot: @cose.Header::empty(),
        unprotected: {
          ..@cose.Header::with_alg(@cose.EcdhSsHkdf256),
          kid: Some(@utf8.encode("bob")),
          salt: Some(hex("000102030405060708090a0b0c")),
        },
        key: @cose.CoseKey::Okp(
          @cose.OkpKey::x25519(
            hex(
              "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            ),
            None,
          ),
        ),
        recipients: [],
        agreement: Some(alice),
        seed: None,
      },
    ],
  ) catch {
    err => abort("\{err}")
  }
  let stripped = @cose.Encrypt::{
    ..message,
    recipients: [
      {
        ..message.recipients[0],
        unprotected: {
          ..message.recipients[0].unprotected,
          static_key: None,
          static_kid: Some(@utf8.encode("alice")),
        },
      },
    ],
  }
  let alice_pub = @cose.CoseKey::Okp({
    ..@cose.OkpKey::x25519(
      hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
      None,
    ),
    kid: Some(@utf8.encode("alice")),
  })
  assert_eq(
    @utf8.decode_lossy(
      stripped.decrypt_with(b"", [bob, alice_pub]) catch {
        err => abort("\{err}")
      },
    ),
    "static",
  )
  expect_error("structure", () => ignore(stripped.decrypt(b"", bob)))
}

///|
test "HKDF key alg mismatch, short ciphertext, and Ed448 key round trip" {
  let restricted = @cose.CoseKey::Sym({
    ..@cose.SymKey::new(
      hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
    ),
    kid: Some(@utf8.encode("ikm")),
    alg: Some(@cose.DirectHkdfSha512),
  })
  expect_error("mismatch", () => {
    ignore(boundary_message().decrypt(b"", restricted))
  })
  let message = boundary_message() catch { err => abort("\{err}") }
  let short = @cose.Encrypt::{ ..message, ciphertext: Some(hex("00")), }
  expect_error("decrypt", () => ignore(short.decrypt(b"", boundary_secret())))
  let seed = hex(
    "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
  )
  let public = hex(
    "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
  )
  let key = @cose.CoseKey::Okp(@cose.OkpKey::ed448(public, Some(seed)))
  let decoded = @cose.CoseKey::decode(key.encode()) catch {
    err => abort("\{err}")
  }
  match decoded {
    @cose.CoseKey::Okp(okp) => {
      assert_eq(okp.crv, 7)
      assert_eq(@hex.encode(okp.x), @hex.encode(public))
    }
    _ => abort("Ed448 key did not round-trip")
  }
}
