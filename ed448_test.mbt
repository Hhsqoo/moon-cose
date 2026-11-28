///|
let ed448_seed_hex : String = "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b"

///|
let ed448_public_hex : String = "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180"

///|
/// RFC 8032 section 7.4, TEST 1. Empty context. cryptography 41.0.7
/// produces the same signature.
let ed448_empty_sig_hex : String = "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600"

///|
fn ed448_key(with_seed : Bool) -> @cose.CoseKey {
  let seed = if with_seed { Some(hex(ed448_seed_hex)) } else { None }
  @cose.CoseKey::Okp(@cose.OkpKey::ed448(hex(ed448_public_hex), seed))
}

///|
test "RFC 8032 Ed448 test 1 empty message" {
  let seed = hex(ed448_seed_hex)
  let pk = @lib.ed448_public_key(seed)
  assert_eq(@hex.encode(pk), ed448_public_hex)
  let sig = @lib.ed448_sign(seed, b"")
  assert_eq(@hex.encode(sig), ed448_empty_sig_hex)
  assert_true(@lib.ed448_verify(pk, b"", sig))
  assert_false(@lib.ed448_verify(pk, b"x", sig))
  assert_false(@lib.ed448_verify(pk, b"", flip_last(sig)))
}

///|
test "Ed448 Sign1 signs, verifies, and rejects tampering" {
  let payload = @utf8.encode("This is the content.")
  let signed = @cose.Sign1::sign(
    @cose.Header::with_alg(@cose.EdDSA),
    { ..@cose.Header::empty(), kid: Some(@utf8.encode("Ed448")), },
    Some(payload),
    b"",
    ed448_key(true),
  ) catch {
    err => abort("\{err}")
  }
  let decoded = @cose.Sign1::decode(signed.encode()) catch {
    err => abort("\{err}")
  }
  decoded.verify(b"", ed448_key(false)) catch {
    err => abort("\{err}")
  }
  let tampered = @cose.Sign1::decode(flip_last(signed.encode())) catch {
    err => abort("\{err}")
  }
  expect_error("verify", () => tampered.verify(b"", ed448_key(false)))
  expect_error("verify", () => {
    decoded.verify(@utf8.encode("aad"), ed448_key(false))
  })
}

///|
test "Ed448 rejects a short seed, a short signature, and the wrong curve" {
  expect_error("structure", () => {
    let bad = @cose.CoseKey::Okp(
      @cose.OkpKey::ed448(hex(ed448_public_hex), Some(hex("00"))),
    )
    ignore(
      @cose.Sign1::sign(
        @cose.Header::with_alg(@cose.EdDSA),
        @cose.Header::empty(),
        Some(b"m"),
        b"",
        bad,
      ),
    )
  })
  let signed = @cose.Sign1::sign(
    @cose.Header::with_alg(@cose.EdDSA),
    @cose.Header::empty(),
    Some(b"m"),
    b"",
    ed448_key(true),
  ) catch {
    err => abort("\{err}")
  }
  let cut = Array::make(113, b'\x00')
  for i = 0; i < 113; i = i + 1 {
    cut[i] = signed.signature[i]
  }
  let short = @cose.Sign1::{ ..signed, signature: Bytes::from_array(cut), }
  expect_error("verify", () => short.verify(b"", ed448_key(false)))
  let x25519 = @cose.CoseKey::Okp(
    @cose.OkpKey::x25519(
      Bytes::make(32, b'\x01'),
      Some(Bytes::make(32, b'\x02')),
    ),
  )
  expect_error("mismatch", () => {
    ignore(
      @cose.Sign1::sign(
        @cose.Header::with_alg(@cose.EdDSA),
        @cose.Header::empty(),
        Some(b"m"),
        b"",
        x25519,
      ),
    )
  })
}
