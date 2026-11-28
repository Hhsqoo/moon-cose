///|
fn hx(text : String) -> Bytes {
  @hex.decode(text) catch {
    _ => abort("bad hex")
  }
}

///|
fn sample(batch : Int32, work : () -> Unit raise) -> Double {
  let start = @timing.monotonic_clock_start()
  for i = 0; i < batch; i = i + 1 {
    ignore(i)
    work() catch {
      err => abort("\{err}")
    }
  }
  @timing.monotonic_clock_end(start)
}

///|
fn emit(
  name : String,
  batch : Int32,
  samples : Int32,
  work : () -> Unit raise,
) -> Unit {
  let mut line = "{\"name\":\"\{name}\",\"batch\":\{batch},\"unit\":\"us\",\"samples\":["
  for i = 0; i < samples; i = i + 1 {
    if i > 0 {
      line = line + ","
    }
    let us = sample(batch, work)
    line = line + us.to_string()
  }
  println(line + "]}")
}

///|
fn main {
  let samples = 20
  let payload = @utf8.encode("benchmark payload for cose")
  let ed = @cose.CoseKey::Okp(
    @cose.OkpKey::ed25519(
      hx("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
      Some(
        hx("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
      ),
    ),
  )
  let ed448 = @cose.CoseKey::Okp(
    @cose.OkpKey::ed448(
      hx(
        "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
      ),
      Some(
        hx(
          "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
        ),
      ),
    ),
  )
  let p256 = @cose.CoseKey::Ec2(
    @cose.Ec2Key::p256(
      hx("bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff"),
      Some(
        hx("20138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e"),
      ),
      Some(
        hx("57c92077664146e876760c9520d054aa93c3afb04e306705db6090308507b4d3"),
      ),
    ),
  )
  let mac_key = @cose.CoseKey::Sym(
    @cose.SymKey::new(hx("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")),
  )
  let aes_key = @cose.CoseKey::Sym(
    @cose.SymKey::new(hx("DDDC08972DF9BE62855291A17A1B4CF7")),
  )
  let gcm_key = @cose.CoseKey::Sym(
    @cose.SymKey::new(hx("849b57219dae48de646d07dbb533566e")),
  )
  let iv = hx("02d1f7e6f26c43d4868d87ce")
  let sign1 = @cose.Sign1::sign(
    @cose.Header::with_alg(@cose.EdDSA),
    @cose.Header::empty(),
    Some(payload),
    b"",
    ed,
  ) catch {
    err => abort("\{err}")
  }
  let sign448 = @cose.Sign1::sign(
    @cose.Header::with_alg(@cose.EdDSA),
    @cose.Header::empty(),
    Some(payload),
    b"",
    ed448,
  ) catch {
    err => abort("\{err}")
  }
  let sign_p256 = @cose.Sign1::sign(
    @cose.Header::with_alg(@cose.ES256),
    @cose.Header::empty(),
    Some(payload),
    b"",
    p256,
  ) catch {
    err => abort("\{err}")
  }
  let mac0 = @cose.Mac0::mac(
    @cose.Header::with_alg(@cose.HMAC_256_256),
    @cose.Header::empty(),
    Some(payload),
    b"",
    mac_key,
  ) catch {
    err => abort("\{err}")
  }
  let cbc = @cose.Mac0::mac(
    @cose.Header::with_alg(@cose.AesMac128_64),
    @cose.Header::empty(),
    Some(payload),
    b"",
    aes_key,
  ) catch {
    err => abort("\{err}")
  }
  let enc0 = @cose.Encrypt0::encrypt(
    @cose.Header::with_alg(@cose.A128GCM),
    { ..@cose.Header::empty(), iv: Some(iv), },
    payload,
    b"",
    gcm_key,
  ) catch {
    err => abort("\{err}")
  }
  let kek = @cose.CoseKey::Sym({
    ..@cose.SymKey::new(hx("00112233445566778899aabbccddeeff")),
    kid: Some(@utf8.encode("kek")),
    alg: Some(@cose.A128KW),
  })
  let cek = hx("849b57219dae48de646d07dbb533566e")
  let nested = @cose.Encrypt::encrypt(
    @cose.Header::with_alg(@cose.A128GCM),
    { ..@cose.Header::empty(), iv: Some(iv), },
    payload,
    b"",
    cek,
    [
      {
        prot: @cose.Header::empty(),
        unprotected: {
          ..@cose.Header::with_alg(@cose.A128KW),
          kid: Some(@utf8.encode("kek")),
        },
        key: kek,
        recipients: [
          {
            prot: @cose.Header::empty(),
            unprotected: {
              ..@cose.Header::with_alg(@cose.A128KW),
              kid: Some(@utf8.encode("kek")),
            },
            key: kek,
            recipients: [],
            agreement: None,
            seed: None,
          },
        ],
        agreement: None,
        seed: None,
      },
    ],
  ) catch {
    err => abort("\{err}")
  }
  let ikm = @cose.CoseKey::Sym({
    ..@cose.SymKey::new(
      hx("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
    ),
    kid: Some(@utf8.encode("ikm")),
  })
  let hkdf_cek = hx("ec804547eaa7bfab53fdc90e2183da8f")
  let salt = hx("000102030405060708090a0b0c")
  let hkdf_msg = @cose.Encrypt::encrypt(
    @cose.Header::with_alg(@cose.A128GCM),
    { ..@cose.Header::empty(), iv: Some(iv), },
    payload,
    b"",
    hkdf_cek,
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
  let alice = @cose.CoseKey::Okp(
    @cose.OkpKey::x25519(
      hx("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
      Some(
        hx("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
      ),
    ),
  )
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
  let ecdh_msg = @cose.Encrypt::encrypt(
    @cose.Header::with_alg(@cose.A128GCM),
    { ..@cose.Header::empty(), iv: Some(iv), },
    payload,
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
        key: @cose.CoseKey::Okp(
          @cose.OkpKey::x25519(
            hx(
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
  let rsa = @cose.CoseKey::Rsa({
    ..@cose.RsaKey::new(
      hx(
        "993558cb58f2d2a2c9d81de556ce7544e55acce60d85cf8eb9c9ab41e75b9b76d083b128e78e43b2614a79969f9d560eb4c998abf608f62683d432500a51aa544c355a26d9ed8ef975529918b8474d8773b384b53db41801f1a5e2d20cac02a108eeefab3793030fca8fe0701b611961152f95bbddfa98cae3d4465aa89748c9",
      ),
      hx("010001"),
      Some(
        hx(
          "03c087b52b2f7f331768608b0e4e2e170adae76bb6e7110738cb94931f9c61b94e2ffb75b9fe04f0686b8f80bdd5f796929ce14d4cd0395f06197b45f48abd761b5836009a2ca0a1d0164b98d1044ad6c131bc55e6d148817ca2bff2a7a3b45bad99863cf47fe1b5f3ce45b522c1cf12fa91c7bfff9203ca0e710da8121565d5",
        ),
      ),
    ),
    kid: Some(@utf8.encode("rsa")),
  })
  let seed = {
    let out = Array::make(32, b'\x00')
    for i = 0; i < 32; i = i + 1 {
      out[i] = i.to_byte()
    }
    Bytes::from_array(out)
  }
  emit("ed25519-sign", 40, samples, () => {
    ignore(
      @cose.Sign1::sign(
        @cose.Header::with_alg(@cose.EdDSA),
        @cose.Header::empty(),
        Some(payload),
        b"",
        ed,
      ),
    )
  })
  emit("ed25519-verify", 40, samples, () => {
    sign1.verify(b"", ed) catch {
      err => abort("\{err}")
    }
  })
  emit("ed448-sign", 10, samples, () => {
    ignore(
      @cose.Sign1::sign(
        @cose.Header::with_alg(@cose.EdDSA),
        @cose.Header::empty(),
        Some(payload),
        b"",
        ed448,
      ),
    )
  })
  emit("ed448-verify", 10, samples, () => {
    sign448.verify(b"", ed448) catch {
      err => abort("\{err}")
    }
  })
  emit("es256-sign", 20, samples, () => {
    ignore(
      @cose.Sign1::sign(
        @cose.Header::with_alg(@cose.ES256),
        @cose.Header::empty(),
        Some(payload),
        b"",
        p256,
      ),
    )
  })
  emit("es256-verify", 20, samples, () => {
    sign_p256.verify(b"", p256) catch {
      err => abort("\{err}")
    }
  })
  emit("hmac-sha256-mac", 40, samples, () => {
    ignore(
      @cose.Mac0::mac(
        @cose.Header::with_alg(@cose.HMAC_256_256),
        @cose.Header::empty(),
        Some(payload),
        b"",
        mac_key,
      ),
    )
  })
  emit("hmac-sha256-verify", 40, samples, () => {
    mac0.verify(b"", mac_key) catch {
      err => abort("\{err}")
    }
  })
  emit("aes-cbc-mac", 40, samples, () => {
    ignore(
      @cose.Mac0::mac(
        @cose.Header::with_alg(@cose.AesMac128_64),
        @cose.Header::empty(),
        Some(payload),
        b"",
        aes_key,
      ),
    )
  })
  emit("aes-cbc-mac-verify", 40, samples, () => {
    cbc.verify(b"", aes_key) catch {
      err => abort("\{err}")
    }
  })
  emit("a128gcm-encrypt", 40, samples, () => {
    ignore(
      @cose.Encrypt0::encrypt(
        @cose.Header::with_alg(@cose.A128GCM),
        { ..@cose.Header::empty(), iv: Some(iv), },
        payload,
        b"",
        gcm_key,
      ),
    )
  })
  emit("a128gcm-decrypt", 40, samples, () => ignore(enc0.decrypt(b"", gcm_key)))
  emit("nested-kw-encrypt", 10, samples, () => {
    ignore(
      @cose.Encrypt::encrypt(
        @cose.Header::with_alg(@cose.A128GCM),
        { ..@cose.Header::empty(), iv: Some(iv), },
        payload,
        b"",
        cek,
        [
          {
            prot: @cose.Header::empty(),
            unprotected: {
              ..@cose.Header::with_alg(@cose.A128KW),
              kid: Some(@utf8.encode("kek")),
            },
            key: kek,
            recipients: [
              {
                prot: @cose.Header::empty(),
                unprotected: {
                  ..@cose.Header::with_alg(@cose.A128KW),
                  kid: Some(@utf8.encode("kek")),
                },
                key: kek,
                recipients: [],
                agreement: None,
                seed: None,
              },
            ],
            agreement: None,
            seed: None,
          },
        ],
      ),
    )
  })
  emit("nested-kw-decrypt", 10, samples, () => ignore(nested.decrypt(b"", kek)))
  emit("hkdf-sha256-encrypt", 20, samples, () => {
    ignore(
      @cose.Encrypt::encrypt(
        @cose.Header::with_alg(@cose.A128GCM),
        { ..@cose.Header::empty(), iv: Some(iv), },
        payload,
        b"",
        hkdf_cek,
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
      ),
    )
  })
  emit("hkdf-sha256-decrypt", 20, samples, () => {
    ignore(hkdf_msg.decrypt(b"", ikm))
  })
  emit("ecdh-es-x25519-encrypt", 10, samples, () => {
    ignore(
      @cose.Encrypt::encrypt(
        @cose.Header::with_alg(@cose.A128GCM),
        { ..@cose.Header::empty(), iv: Some(iv), },
        payload,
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
            key: @cose.CoseKey::Okp(
              @cose.OkpKey::x25519(
                hx(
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
      ),
    )
  })
  emit("ecdh-es-x25519-decrypt", 10, samples, () => {
    ignore(ecdh_msg.decrypt(b"", bob))
  })
  emit("rsa-oaep-sha256-encrypt", 4, samples, () => {
    ignore(
      @cose.Encrypt::encrypt(
        @cose.Header::with_alg(@cose.A128GCM),
        { ..@cose.Header::empty(), iv: Some(iv), },
        payload,
        b"",
        cek,
        [
          {
            prot: @cose.Header::empty(),
            unprotected: {
              ..@cose.Header::with_alg(@cose.RsaesOaepSha256),
              kid: Some(@utf8.encode("rsa")),
            },
            key: rsa,
            recipients: [],
            agreement: None,
            seed: Some(seed),
          },
        ],
      ),
    )
  })
  let rsa_msg = @cose.Encrypt::encrypt(
    @cose.Header::with_alg(@cose.A128GCM),
    { ..@cose.Header::empty(), iv: Some(iv), },
    payload,
    b"",
    cek,
    [
      {
        prot: @cose.Header::empty(),
        unprotected: {
          ..@cose.Header::with_alg(@cose.RsaesOaepSha256),
          kid: Some(@utf8.encode("rsa")),
        },
        key: rsa,
        recipients: [],
        agreement: None,
        seed: Some(seed),
      },
    ],
  ) catch {
    err => abort("\{err}")
  }
  emit("rsa-oaep-sha256-decrypt", 4, samples, () => {
    ignore(rsa_msg.decrypt(b"", rsa))
  })
}
