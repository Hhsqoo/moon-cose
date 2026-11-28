///|
test "RFC 5869 HKDF-SHA-256 test case 1" {
  let okm = @lib.hkdf_sha256(
    hx("000102030405060708090a0b0c"),
    hx("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
    hx("f0f1f2f3f4f5f6f7f8f9"),
    42,
  )
  assert_true(
    bytes_eq(
      okm,
      hx(
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
      ),
    ),
  )
}

///|
test "COSE_KDF_Context matches the definite-length encoding" {
  let info = cose_kdf_context(
    CoseAlg::A128GCM,
    Header::empty(),
    Header::empty(),
    b"",
    128,
    None,
    None,
  )
  assert_true(bytes_eq(info, hx("840183f6f6f683f6f6f682188040")))
  let wrap = cose_kdf_context(
    CoseAlg::A128KW,
    Header::empty(),
    Header::empty(),
    b"",
    128,
    None,
    None,
  )
  assert_true(bytes_eq(wrap, hx("842283f6f6f683f6f6f682188040")))
  let nonce = cose_kdf_context(
    CoseAlg::A128GCM,
    Header::empty(),
    { ..Header::empty(), party_u_nonce: Some(PartyNonce::Int(7)), },
    b"",
    128,
    None,
    None,
  )
  assert_true(bytes_eq(nonce, hx("840183f607f683f6f6f682188040")))
}

///|
test "X25519 shared secret matches RFC 7748 section 6.1" {
  let alice = CoseKey::Okp(
    OkpKey::x25519(
      hx("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
      Some(
        hx("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
      ),
    ),
  )
  let bob = CoseKey::Okp(
    OkpKey::x25519(
      hx("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
      Some(
        hx("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"),
      ),
    ),
  )
  let shared = ecdh_shared(alice, bob) catch { err => abort("\{err}") }
  assert_true(
    bytes_eq(
      shared,
      hx("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"),
    ),
  )
}
