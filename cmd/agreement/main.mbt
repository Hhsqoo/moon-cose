///|
fn hx(text : String) -> Bytes {
  @hex.decode(text) catch {
    _ => abort("bad hex")
  }
}

///|
fn main {
  let iv = hx("02d1f7e6f26c43d4868d87ce")
  let salt = hx("000102030405060708090a0b0c")
  let ikm = @cose.CoseKey::Sym({
    ..@cose.SymKey::new(
      hx("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
    ),
    kid: Some(@utf8.encode("ikm")),
  })
  // CEK from HKDF-SHA-256 over the COSE_KDF_Context for A128GCM.
  // cryptography 41.0.7 produces the same 16 bytes.
  let cek = hx("ec804547eaa7bfab53fdc90e2183da8f")
  let hkdf = @cose.Encrypt::encrypt(
    @cose.Header::with_alg(@cose.A128GCM),
    { ..@cose.Header::empty(), iv: Some(iv), },
    @utf8.encode("hkdf"),
    b"",
    cek,
    [
      {
        prot: @cose.Header::empty(),
        unprotected: {
          ..@cose.Header::with_alg(@cose.DirectHkdfSha256),
          kid: Some(@utf8.encode("ikm")),
          salt: Some(salt),
        },
        key: ikm,
        recipients: [],
        agreement: None,
        seed: None,
      },
    ],
  ) catch {
    err => abort("\{err}")
  }
  let hkdf_pt = hkdf.decrypt(b"", ikm) catch { err => abort("\{err}") }
  let alice = @cose.CoseKey::Okp(
    @cose.OkpKey::x25519(
      hx("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
      Some(
        hx("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
      ),
    ),
  )
  let bob_pub = @cose.CoseKey::Okp({
    ..@cose.OkpKey::x25519(
      hx("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
      None,
    ),
    kid: Some(@utf8.encode("bob")),
  })
  let bob = @cose.CoseKey::Okp({
    ..@cose.OkpKey::x25519(
      hx("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
      Some(
        hx("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"),
      ),
    ),
    kid: Some(@utf8.encode("bob")),
  })
  let ecdh_cek = hx("a0e4dd02d384ea2abd8af0770143d0e6")
  let ecdh = @cose.Encrypt::encrypt(
    @cose.Header::with_alg(@cose.A128GCM),
    { ..@cose.Header::empty(), iv: Some(iv), },
    @utf8.encode("ecdh"),
    b"",
    ecdh_cek,
    [
      {
        prot: @cose.Header::empty(),
        unprotected: {
          ..@cose.Header::with_alg(@cose.EcdhEsHkdf256),
          kid: Some(@utf8.encode("bob")),
          salt: Some(salt),
        },
        key: bob_pub,
        recipients: [],
        agreement: Some(alice),
        seed: None,
      },
    ],
  ) catch {
    err => abort("\{err}")
  }
  let ecdh_pt = ecdh.decrypt(b"", bob) catch { err => abort("\{err}") }
  println(@utf8.decode_lossy(hkdf_pt))
  println(@utf8.decode_lossy(ecdh_pt))
}
