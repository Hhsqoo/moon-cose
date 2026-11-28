///|
let kdf_salt : Bytes = hex("000102030405060708090a0b0c")

///|
let kdf_iv : Bytes = hex("02d1f7e6f26c43d4868d87ce")

///|
fn ikm32() -> @cose.CoseKey {
  @cose.CoseKey::Sym({
    ..@cose.SymKey::new(
      hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
    ),
    kid: Some(@utf8.encode("ikm")),
  })
}

///|
fn hkdf_header(alg : @cose.CoseAlg, salt : Bytes) -> @cose.Header {
  {
    ..@cose.Header::with_alg(alg),
    kid: Some(@utf8.encode("ikm")),
    salt: Some(salt),
  }
}

///|
fn hkdf_input(
  key : @cose.CoseKey,
  unprotected : @cose.Header,
) -> @cose.RecipientInput {
  {
    prot: @cose.Header::empty(),
    unprotected,
    key,
    recipients: [],
    agreement: None,
    seed: None,
  }
}

///|
fn seal_gcm(
  content : @cose.CoseAlg,
  cek : Bytes,
  recipient : @cose.RecipientInput,
) -> @cose.Encrypt raise @cose.CoseError {
  @cose.Encrypt::encrypt(
    @cose.Header::with_alg(content),
    { ..@cose.Header::empty(), iv: Some(kdf_iv), },
    @utf8.encode("derived"),
    b"",
    cek,
    [recipient],
  )
}

///|
test "direct+HKDF matches cryptography 41.0.7 and round-trips" {
  let cek256 = hex("ec804547eaa7bfab53fdc90e2183da8f")
  let message = seal_gcm(
    @cose.A128GCM,
    cek256,
    hkdf_input(ikm32(), hkdf_header(@cose.DirectHkdfSha256, kdf_salt)),
  ) catch {
    err => abort("\{err}")
  }
  let opened = message.decrypt(b"", ikm32()) catch { err => abort("\{err}") }
  assert_eq(@utf8.decode_lossy(opened), "derived")
  let cek512 = hex(
    "70216dade0f1cac70485f50058764ca085720208a7448b3e16157cfe5d749ea7",
  )
  let wide = seal_gcm(
    @cose.A256GCM,
    cek512,
    hkdf_input(ikm32(), hkdf_header(@cose.DirectHkdfSha512, kdf_salt)),
  ) catch {
    err => abort("\{err}")
  }
  let wide_pt = wide.decrypt(b"", ikm32()) catch { err => abort("\{err}") }
  assert_eq(@utf8.decode_lossy(wide_pt), "derived")
  let nonce_header = {
    ..hkdf_header(@cose.DirectHkdfSha256, kdf_salt),
    party_u_nonce: Some(@cose.PartyNonce::Int(7)),
  }
  let nonce_cek = hex("021904cfd8470ed004090f681004144f")
  let with_nonce = seal_gcm(
    @cose.A128GCM,
    nonce_cek,
    hkdf_input(ikm32(), nonce_header),
  ) catch {
    err => abort("\{err}")
  }
  assert_eq(
    @utf8.decode_lossy(
      with_nonce.decrypt(b"", ikm32()) catch {
        err => abort("\{err}")
      },
    ),
    "derived",
  )
  let id_header = {
    ..hkdf_header(@cose.DirectHkdfSha256, kdf_salt),
    party_u_id: Some(hex("0102")),
  }
  let id_cek = hex("1031b309e06dd10c2a4ebc8600b0e8cd")
  let with_id = seal_gcm(@cose.A128GCM, id_cek, hkdf_input(ikm32(), id_header)) catch {
    err => abort("\{err}")
  }
  assert_eq(
    @utf8.decode_lossy(
      with_id.decrypt(b"", ikm32()) catch {
        err => abort("\{err}")
      },
    ),
    "derived",
  )
  let flipped = @cose.Encrypt::{
    ..message,
    ciphertext: match message.ciphertext {
      Some(value) => Some(flip_last(value))
      None => None
    },
  }
  expect_error("decrypt", () => ignore(flipped.decrypt(b"", ikm32())))
  let other_salt = @cose.Encrypt::decode(message.encode()) catch {
    err => abort("\{err}")
  }
  let salted = @cose.Encrypt::{
    ..other_salt,
    recipients: [
      {
        ..other_salt.recipients[0],
        unprotected: {
          ..other_salt.recipients[0].unprotected,
          salt: Some(hex("ff")),
        },
      },
    ],
  }
  expect_error("decrypt", () => ignore(salted.decrypt(b"", ikm32())))
}

///|
test "direct+HKDF-AES skips extract and still requires a unique input" {
  let cek = hex("b87f3fba1c65fe4c9f91685ac477dfaf")
  let secret = @cose.CoseKey::Sym({
    ..@cose.SymKey::new(hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")),
    kid: Some(@utf8.encode("ikm")),
  })
  let first = seal_gcm(
    @cose.A128GCM,
    cek,
    hkdf_input(secret, hkdf_header(@cose.DirectHkdfAes128, kdf_salt)),
  ) catch {
    err => abort("\{err}")
  }
  let second = seal_gcm(
    @cose.A128GCM,
    cek,
    hkdf_input(secret, hkdf_header(@cose.DirectHkdfAes128, hex("aa"))),
  ) catch {
    err => abort("\{err}")
  }
  assert_eq(
    @utf8.decode_lossy(
      first.decrypt(b"", secret) catch {
        err => abort("\{err}")
      },
    ),
    "derived",
  )
  assert_eq(
    @utf8.decode_lossy(
      second.decrypt(b"", secret) catch {
        err => abort("\{err}")
      },
    ),
    "derived",
  )
  expect_error("structure", () => {
    ignore(
      seal_gcm(
        @cose.A128GCM,
        cek,
        hkdf_input(secret, {
          ..@cose.Header::with_alg(@cose.DirectHkdfAes128),
          kid: Some(@utf8.encode("ikm")),
        }),
      ),
    )
  })
  let wide = @cose.CoseKey::Sym(
    @cose.SymKey::new(
      hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
    ),
  )
  let cek256 = hex(
    "8a31232d15c931a70401b6897b8a39e4b5802a44b54fbca792180c8a762b634f",
  )
  let mac = @cose.Mac::mac(
    @cose.Header::with_alg(@cose.AesMac256_128),
    @cose.Header::empty(),
    Some(@utf8.encode("derived")),
    b"",
    cek256,
    [hkdf_input(wide, hkdf_header(@cose.DirectHkdfAes256, kdf_salt))],
  ) catch {
    err => abort("\{err}")
  }
  mac.verify(b"", wide) catch {
    err => abort("\{err}")
  }
}

///|
fn x_key(secret : String, public : String, with_d : Bool) -> @cose.CoseKey {
  let d = if with_d { Some(hex(secret)) } else { None }
  @cose.CoseKey::Okp({
    ..@cose.OkpKey::x25519(hex(public), d),
    kid: Some(@utf8.encode("bob")),
  })
}

///|
test "ECDH-ES and ECDH-SS with X25519 and X448" {
  let bob_s = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
  let bob_p = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
  let alice_s = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
  let alice_p = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
  let alice = @cose.CoseKey::Okp(
    @cose.OkpKey::x25519(hex(alice_p), Some(hex(alice_s))),
  )
  let cek = hex("a0e4dd02d384ea2abd8af0770143d0e6")
  let es = seal_gcm(@cose.A128GCM, cek, {
    prot: @cose.Header::empty(),
    unprotected: {
      ..@cose.Header::with_alg(@cose.EcdhEsHkdf256),
      kid: Some(@utf8.encode("bob")),
      salt: Some(kdf_salt),
    },
    key: x_key(bob_s, bob_p, false),
    recipients: [],
    agreement: Some(alice),
    seed: None,
  }) catch {
    err => abort("\{err}")
  }
  match es.recipients[0].unprotected.epk {
    Some(key) =>
      match key {
        @cose.CoseKey::Okp(okp) => assert_eq(@hex.encode(okp.x), alice_p)
        _ => abort("epk is not OKP")
      }
    None => abort("missing epk")
  }
  assert_true(es.recipients[0].unprotected.epk is Some(_))
  let pt = es.decrypt(b"", x_key(bob_s, bob_p, true)) catch {
    err => abort("\{err}")
  }
  assert_eq(@utf8.decode_lossy(pt), "derived")
  let ss = seal_gcm(@cose.A128GCM, cek, {
    prot: @cose.Header::empty(),
    unprotected: {
      ..@cose.Header::with_alg(@cose.EcdhSsHkdf256),
      kid: Some(@utf8.encode("bob")),
      salt: Some(kdf_salt),
    },
    key: x_key(bob_s, bob_p, false),
    recipients: [],
    agreement: Some(alice),
    seed: None,
  }) catch {
    err => abort("\{err}")
  }
  match ss.recipients[0].unprotected.static_key {
    None => abort("missing static key")
    Some(_) => ()
  }
  ignore(ss.decrypt(b"", x_key(bob_s, bob_p, true)))
  let wrapped = seal_gcm(
    @cose.A128GCM,
    hex("00112233445566778899aabbccddeeff"),
    {
      prot: @cose.Header::empty(),
      unprotected: {
        ..@cose.Header::with_alg(@cose.EcdhEsA128Kw),
        kid: Some(@utf8.encode("bob")),
        salt: Some(kdf_salt),
      },
      key: x_key(bob_s, bob_p, false),
      recipients: [],
      agreement: Some(alice),
      seed: None,
    },
  ) catch {
    err => abort("\{err}")
  }
  assert_eq(
    @utf8.decode_lossy(
      wrapped.decrypt(b"", x_key(bob_s, bob_p, true)) catch {
        err => abort("\{err}")
      },
    ),
    "derived",
  )
  let sender = @cose.CoseKey::Okp(
    @cose.OkpKey::x448(b"", Some(Bytes::make(56, b'\x11'))),
  )
  let receiver_pub = @lib.x448_public_key(Bytes::make(56, b'\x22'))
  let receiver = @cose.CoseKey::Okp({
    ..@cose.OkpKey::x448(receiver_pub, None),
    kid: Some(@utf8.encode("bob")),
  })
  let x448_cek = hex("abbc562340cf325ecf0c79a771603d4a")
  let x448_msg = seal_gcm(@cose.A128GCM, x448_cek, {
    prot: @cose.Header::empty(),
    unprotected: {
      ..@cose.Header::with_alg(@cose.EcdhEsHkdf512),
      kid: Some(@utf8.encode("bob")),
      salt: Some(kdf_salt),
    },
    key: receiver,
    recipients: [],
    agreement: Some(sender),
    seed: None,
  }) catch {
    err => abort("\{err}")
  }
  let receiver_priv = @cose.CoseKey::Okp({
    ..@cose.OkpKey::x448(receiver_pub, Some(Bytes::make(56, b'\x22'))),
    kid: Some(@utf8.encode("bob")),
  })
  assert_eq(
    @utf8.decode_lossy(
      x448_msg.decrypt(b"", receiver_priv) catch {
        err => abort("\{err}")
      },
    ),
    "derived",
  )
}

///|
test "HKDF and ECDH reject missing context, bad curves, and mixed modes" {
  expect_error("structure", () => {
    ignore(
      seal_gcm(
        @cose.A128GCM,
        hex("ec804547eaa7bfab53fdc90e2183da8f"),
        hkdf_input(ikm32(), {
          ..@cose.Header::with_alg(@cose.DirectHkdfSha256),
          kid: Some(@utf8.encode("ikm")),
        }),
      ),
    )
  })
  expect_error("structure", () => {
    ignore(
      seal_gcm(@cose.A128GCM, hex("00112233445566778899aabbccddeeff"), {
        prot: @cose.Header::empty(),
        unprotected: {
          ..@cose.Header::with_alg(@cose.EcdhSsHkdf256),
          kid: Some(@utf8.encode("bob")),
        },
        key: x_key(
          "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
          false,
        ),
        recipients: [],
        agreement: Some(
          @cose.CoseKey::Okp(
            @cose.OkpKey::x25519(
              hex(
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
              ),
              Some(
                hex(
                  "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
                ),
              ),
            ),
          ),
        ),
        seed: None,
      }),
    )
  })
  let bob_s = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
  let bob_p = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
  let alice = @cose.CoseKey::Okp(
    @cose.OkpKey::x25519(
      hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
      Some(
        hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
      ),
    ),
  )
  let es = seal_gcm(@cose.A128GCM, hex("a0e4dd02d384ea2abd8af0770143d0e6"), {
    prot: @cose.Header::empty(),
    unprotected: {
      ..@cose.Header::with_alg(@cose.EcdhEsHkdf256),
      kid: Some(@utf8.encode("bob")),
      salt: Some(kdf_salt),
    },
    key: x_key(bob_s, bob_p, false),
    recipients: [],
    agreement: Some(alice),
    seed: None,
  }) catch {
    err => abort("\{err}")
  }
  let zeroed = @cose.Encrypt::{
    ..es,
    recipients: [
      {
        ..es.recipients[0],
        unprotected: {
          ..es.recipients[0].unprotected,
          epk: Some(
            @cose.CoseKey::Okp(
              @cose.OkpKey::x25519(Bytes::make(32, b'\x00'), None),
            ),
          ),
        },
      },
    ],
  }
  expect_error("structure", () => {
    ignore(zeroed.decrypt(b"", x_key(bob_s, bob_p, true)))
  })
  let nist = @cose.Encrypt::{
    ..es,
    recipients: [
      {
        ..es.recipients[0],
        unprotected: {
          ..es.recipients[0].unprotected,
          epk: Some(
            @cose.CoseKey::Ec2(
              @cose.Ec2Key::p256(
                Bytes::make(32, b'\x02'),
                Some(Bytes::make(32, b'\x03')),
                None,
              ),
            ),
          ),
        },
      },
    ],
  }
  expect_error("unsupported", () => {
    ignore(nist.decrypt(b"", x_key(bob_s, bob_p, true)))
  })
  let stripped = @cose.Encrypt::{
    ..es,
    recipients: [
      {
        ..es.recipients[0],
        unprotected: { ..es.recipients[0].unprotected, epk: None, },
      },
    ],
  }
  expect_error("structure", () => {
    ignore(stripped.decrypt(b"", x_key(bob_s, bob_p, true)))
  })
  expect_error("structure", () => {
    ignore(
      seal_gcm(@cose.A128GCM, hex("00112233445566778899aabbccddeeff"), {
        prot: @cose.Header::empty(),
        unprotected: @cose.Header::with_alg(@cose.DirectHkdfSha256),
        key: ikm32(),
        recipients: [
          hkdf_input(ikm32(), hkdf_header(@cose.DirectHkdfSha256, kdf_salt)),
        ],
        agreement: None,
        seed: None,
      }),
    )
  })
  expect_error("structure", () => {
    ignore(
      @cose.Encrypt::encrypt(
        @cose.Header::with_alg(@cose.A128GCM),
        { ..@cose.Header::empty(), iv: Some(kdf_iv), },
        @utf8.encode("derived"),
        b"",
        hex("00112233445566778899aabbccddeeff"),
        [
          hkdf_input(ikm32(), hkdf_header(@cose.DirectHkdfSha256, kdf_salt)),
          {
            prot: @cose.Header::empty(),
            unprotected: @cose.Header::with_alg(@cose.A128KW),
            key: @cose.CoseKey::Sym(
              @cose.SymKey::new(hex("00112233445566778899aabbccddeeff")),
            ),
            recipients: [],
            agreement: None,
            seed: None,
          },
        ],
      ),
    )
  })
  let kek = hex("2c457866c37a8eecf6176e3c88cafccc")
  let nested = seal_gcm(
    @cose.A128GCM,
    hex("00112233445566778899aabbccddeeff"),
    {
      prot: @cose.Header::empty(),
      unprotected: @cose.Header::with_alg(@cose.A128KW),
      key: @cose.CoseKey::Sym(@cose.SymKey::new(kek)),
      recipients: [
        hkdf_input(ikm32(), hkdf_header(@cose.DirectHkdfSha256, kdf_salt)),
      ],
      agreement: None,
      seed: None,
    },
  ) catch {
    err => abort("\{err}")
  }
  assert_eq(
    @utf8.decode_lossy(
      nested.decrypt(b"", ikm32()) catch {
        err => abort("\{err}")
      },
    ),
    "derived",
  )
}
