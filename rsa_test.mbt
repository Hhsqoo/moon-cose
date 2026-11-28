///|
/// 1024-bit RSA, e = 65537. Ciphertext is cryptography 41.0.7
/// RSAES-OAEP with SHA-256, MGF1-SHA-256, and an empty label.
/// `seed_ct` is the same CEK encrypted with seed 0..31 by a separate
/// SHA-256 / MGF1 OAEP implementation (hashlib and modular exponentiation).
/// `rsa_ct` was produced by cryptography 41.0.7 with its own seed.
let rsa_n : String = "993558cb58f2d2a2c9d81de556ce7544e55acce60d85cf8eb9c9ab41e75b9b76d083b128e78e43b2614a79969f9d560eb4c998abf608f62683d432500a51aa544c355a26d9ed8ef975529918b8474d8773b384b53db41801f1a5e2d20cac02a108eeefab3793030fca8fe0701b611961152f95bbddfa98cae3d4465aa89748c9"

///|
let rsa_d : String = "03c087b52b2f7f331768608b0e4e2e170adae76bb6e7110738cb94931f9c61b94e2ffb75b9fe04f0686b8f80bdd5f796929ce14d4cd0395f06197b45f48abd761b5836009a2ca0a1d0164b98d1044ad6c131bc55e6d148817ca2bff2a7a3b45bad99863cf47fe1b5f3ce45b522c1cf12fa91c7bfff9203ca0e710da8121565d5"

///|
let rsa_ct : String = "6011305c31b387075edd19cb13a7d4f4dab2490de59bcf1cb276d8eabe054c541be92d11348a549bc05a88e19a9bc317f7286d89557c3aac9b6c6346a10b694b1efe2a55b2b75634cfb0edb5f91a18f075c4b9134c162196b05ef17dd753cc0cc9ee4cd379ce2ea03c1825520c48683396859ead54b08c236200ec8fdb6e757d"

///|
let rsa_seed_ct : String = "048265d17715a7cc546acf498a7b01223b96385c26a9c34d0177e4e8cb3a4156ae304fd3e58d91bd07063d886ff9d9a7e24b7fe909a7cc089efe3d5fceb4bb4fd90c9ba2c12d5d124a2b15dc05dd04ee7a8ffc8e21ab1d12e6cf6da7e5a0c15e336450dd6470d0656a9c97cf672aaa6fdf2ee2cadacf1b5c8f58e9d38cf8b240"

///|
fn rsa_priv() -> @cose.CoseKey {
  @cose.CoseKey::Rsa({
    ..@cose.RsaKey::new(hex(rsa_n), hex("010001"), Some(hex(rsa_d))),
    kid: Some(@utf8.encode("rsa")),
  })
}

///|
fn rsa_pub() -> @cose.CoseKey {
  @cose.CoseKey::Rsa({
    ..@cose.RsaKey::new(hex(rsa_n), hex("010001"), None),
    kid: Some(@utf8.encode("rsa")),
  })
}

///|
fn rsa_seed() -> Bytes {
  let out = Array::make(32, b'\x00')
  for i = 0; i < 32; i = i + 1 {
    out[i] = i.to_byte()
  }
  Bytes::from_array(out)
}

///|
test "RSAES-OAEP SHA-256 decrypts a cryptography ciphertext and reseals" {
  let cek = hex("00112233445566778899aabbccddeeff")
  let iv = hex("02d1f7e6f26c43d4868d87ce")
  let oaep_msg = @cose.Encrypt::encrypt(
    @cose.Header::with_alg(@cose.A128GCM),
    { ..@cose.Header::empty(), iv: Some(iv), },
    @utf8.encode("rsa"),
    b"",
    cek,
    [
      {
        prot: @cose.Header::empty(),
        unprotected: {
          ..@cose.Header::with_alg(@cose.RsaesOaepSha256),
          kid: Some(@utf8.encode("rsa")),
        },
        key: rsa_pub(),
        recipients: [],
        agreement: None,
        seed: Some(rsa_seed()),
      },
    ],
  ) catch {
    err => abort("\{err}")
  }
  match oaep_msg.recipients[0].ciphertext {
    Some(ct) => assert_eq(@hex.encode(ct), rsa_seed_ct)
    None => abort("missing rsa ciphertext")
  }
  assert_eq(
    @utf8.decode_lossy(
      oaep_msg.decrypt(b"", rsa_priv()) catch {
        err => abort("\{err}")
      },
    ),
    "rsa",
  )
  let external = @cose.Encrypt::{
    ..oaep_msg,
    recipients: [{ ..oaep_msg.recipients[0], ciphertext: Some(hex(rsa_ct)), }],
  }
  assert_eq(
    @utf8.decode_lossy(
      external.decrypt(b"", rsa_priv()) catch {
        err => abort("\{err}")
      },
    ),
    "rsa",
  )
  expect_error("decrypt", () => {
    ignore(
      external.decrypt(
        b"",
        @cose.CoseKey::Rsa({
          ..@cose.RsaKey::new(hex(rsa_n), hex("010001"), Some(hex("03"))),
          kid: Some(@utf8.encode("rsa")),
        }),
      ),
    )
  })
  expect_error("structure", () => {
    ignore(
      @cose.Encrypt::encrypt(
        @cose.Header::with_alg(@cose.A128GCM),
        { ..@cose.Header::empty(), iv: Some(iv), },
        @utf8.encode("rsa"),
        b"",
        cek,
        [
          {
            prot: @cose.Header::empty(),
            unprotected: @cose.Header::with_alg(@cose.RsaesOaepSha256),
            key: rsa_pub(),
            recipients: [],
            agreement: None,
            seed: None,
          },
        ],
      ),
    )
  })
  let full_ct = hex(rsa_ct)
  let trimmed = Array::make(full_ct.length() - 1, b'\x00')
  for i = 0; i < trimmed.length(); i = i + 1 {
    trimmed[i] = full_ct[i]
  }
  let truncated = @cose.Encrypt::{
    ..external,
    recipients: [
      {
        ..external.recipients[0],
        ciphertext: Some(Bytes::from_array(trimmed)),
      },
    ],
  }
  expect_error("decrypt", () => ignore(truncated.decrypt(b"", rsa_priv())))
  expect_error("mismatch", () => {
    ignore(
      external.decrypt(
        b"",
        @cose.CoseKey::Rsa({
          ..@cose.RsaKey::new(hex(rsa_n), hex("010001"), Some(hex(rsa_d))),
          kid: Some(@utf8.encode("rsa")),
          alg: Some(@cose.RsaesOaepSha1),
        }),
      ),
    )
  })
}

///|
/// cryptography 41.0.7 RSAES-OAEP, empty label, MGF1 with the same hash.
/// SHA-1 uses the 1024-bit key above. SHA-512 needs a 2048-bit modulus:
/// a 1024-bit modulus is smaller than 2 * 64 + 2.
let rsa_sha1_ct : String = "5d3bc7c1b01194d7f00ceea3efcb3dc9fc64584f4277019e4deead5bcc19e5bc08bcb025bef02d3637e1d3a4ef5fa3b180abb7c288c69e72043c212dc7111bc460f351ccd76f3206f412b0889033fbe8657fabc119455970caa09792e1b9f9e877cc69136ed1ec082b75a4048a20f7b6dae3a97ec1b10d990781a37f828333a3"

///|
let rsa512_n : String = "e93b6161122f869373a141dbb8a716f744a96121447de08d64fb7cdbb39529d5e3d8865c07335b49596e253ba9ed8c7e9e3022b15e87195843217c26e681e9936ddac7f94c27694610488239ca0471e9f5fa0a7ab6e26b68795f964dcb98567c1f523b47ba311610c218305161cbc28fe0c1f669855f0cc6b957818bcc86feb375fe639fef4a72d59eefb05f78e357c7ec7ff75c7a15e975b042ac6c2866776b2488962ff5256e44f2d384e5942a242bdc4706b4a2426b57951a8eb591954f09503520f043ba9902f78121666eb9bd477e349a78060dba8b7267a9100569e412929a95a91faef712e95a8d94ae1f443e1b5f4c6c72148cea9fa06f95ebc9855b"

///|
let rsa512_d : String = "07f43176f902cbe91d69637095d484f0fbd376ef8681707601fa9da0747862cbdb9057ccada62fb7c9a7faf714ed77fc1d72f0cbf1b853c1f1d02386c417ac1a8e05870a567185a2910d97fb568b5e43275356a626b4840b35107074c8bbb23f5b66178573b116da8d73fbb9dac6f324aafa9267b8d7abfcdef74000bf81df0fb90cd227dc7744bd93c73020a2df03fa379ff9ba4b06eb21fcc2bcfb2375c2dc9b4e2884aced0889fc7ec393a5ae8ad107e0b7def3d041804df1649e323d0eb5c30420e8b4a5191a783417ff7b802ddb959f1c9ab70cefc510dc169bc305720e61e59b75e7a2250b62d7dd97f1c28a63951b68c73d6db12bb2fd64c566595529"

///|
let rsa512_ct : String = "79b0cea13230bcce7c08c2a81688f05110867c6c99fee62d726425cebebf2eff9b0da9e7731e98fdf27a8913075a5280ddd71c6578288a2d46010c36652cda5b133320a510ae227fc3b1a151bc38b1ba259fda050ddcd8ab4bc59a051150e451a6c93b9cb1dd730a67b93304ac3169f476f5d2cbe2f06bc11187353f1e8eb279ac6a702617e18e70d195008f6df2dbeabb403efbde7179b46a0cf4bc1417f00a6517eccfe1369601cf297b3c28827e297d4eb0887820cbcf5e3b3a31fd1a71f11e74e370917095a6595a5dad8bdbe84536314c0a4f8b5e0a1b40250e06baf70ed238f77183db6d2a273bb2a0238f10356737f33203aac88e22d27f133bde876e"

///|
fn rsa_hash_seed(alg : @cose.CoseAlg) -> Bytes {
  let n = match alg {
    @cose.RsaesOaepSha1 => 20
    @cose.RsaesOaepSha512 => 64
    _ => 32
  }
  let out = Array::make(n, b'\x00')
  for i = 0; i < n; i = i + 1 {
    out[i] = i.to_byte()
  }
  Bytes::from_array(out)
}

///|
fn rsa_open_hash(
  alg : @cose.CoseAlg,
  ciphertext : String,
  key : @cose.CoseKey,
) -> Bytes raise @cose.CoseError {
  let iv = hex("02d1f7e6f26c43d4868d87ce")
  let wrapped = @cose.Encrypt::encrypt(
    @cose.Header::with_alg(@cose.A128GCM),
    { ..@cose.Header::empty(), iv: Some(iv), },
    @utf8.encode("rsa"),
    b"",
    hex("00112233445566778899aabbccddeeff"),
    [
      {
        prot: @cose.Header::empty(),
        unprotected: {
          ..@cose.Header::with_alg(alg),
          kid: Some(@utf8.encode("rsa")),
        },
        key,
        recipients: [],
        agreement: None,
        seed: Some(rsa_hash_seed(alg)),
      },
    ],
  )
  let external = @cose.Encrypt::{
    ..wrapped,
    recipients: [
      { ..wrapped.recipients[0], ciphertext: Some(hex(ciphertext)), },
    ],
  }
  external.decrypt(b"", key)
}

///|
test "RSAES-OAEP SHA-1 and SHA-512 match cryptography and reject a short modulus" {
  assert_eq(
    @utf8.decode_lossy(
      rsa_open_hash(@cose.RsaesOaepSha1, rsa_sha1_ct, rsa_priv()) catch {
        err => abort("\{err}")
      },
    ),
    "rsa",
  )
  let wide = @cose.CoseKey::Rsa({
    ..@cose.RsaKey::new(hex(rsa512_n), hex("010001"), Some(hex(rsa512_d))),
    kid: Some(@utf8.encode("rsa")),
  })
  assert_eq(
    @utf8.decode_lossy(
      rsa_open_hash(@cose.RsaesOaepSha512, rsa512_ct, wide) catch {
        err => abort("\{err}")
      },
    ),
    "rsa",
  )
  expect_error("structure", () => {
    ignore(rsa_open_hash(@cose.RsaesOaepSha512, rsa512_ct, rsa_priv()))
  })
}
