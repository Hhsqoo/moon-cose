///|
/// 1024-bit RSA, e = 65537. Ciphertext is cryptography 41.0.7
/// RSAES-OAEP with SHA-256, MGF1-SHA-256, and an empty label.
/// `seed_ct` is the same CEK encrypted with seed 0..31 by an independent
/// OAEP implementation in scripts/kdf_oracle.py's companion notes; the
/// bytes below were produced by that construction and checked against
/// mooncry.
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
}
