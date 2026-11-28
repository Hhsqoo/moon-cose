///|
fn hx(text : String) -> Bytes {
  @hex.decode(text) catch {
    _ => abort("bad hex")
  }
}

///|
fn key(material : String, kid : String, alg : @cose.CoseAlg) -> @cose.CoseKey {
  @cose.CoseKey::Sym({
    ..@cose.SymKey::new(hx(material)),
    kid: Some(@utf8.encode(kid)),
    alg: Some(alg),
  })
}

///|
fn layer(
  alg : @cose.CoseAlg,
  secret : @cose.CoseKey,
  nested : Array[@cose.RecipientInput],
) -> @cose.RecipientInput {
  {
    prot: @cose.Header::empty(),
    unprotected: { ..@cose.Header::with_alg(alg), kid: secret.kid(), },
    key: secret,
    recipients: nested,
    agreement: None,
    seed: None,
  }
}

///|
fn main {
  // Three AES-KW layers. The leaf key is not the CEK: layer 3 unwraps to
  // kek2, layer 2 unwraps to kek1, and layer 1 unwraps to the CEK.
  let cek = hx("00112233445566778899aabbccddeeff")
  let kek1 = key("11111111111111111111111111111111", "kek1", @cose.A128KW)
  let kek2 = key("22222222222222222222222222222222", "kek2", @cose.A128KW)
  let leaf = key("33333333333333333333333333333333", "leaf", @cose.A128KW)
  let branch_kek = key(
    "44444444444444444444444444444444",
    "branch",
    @cose.A128KW,
  )
  let branch = key("44444444444444444444444444444444", "branch", @cose.Direct)
  try {
    let message = @cose.Encrypt::encrypt(
      @cose.Header::with_alg(@cose.A128GCM),
      { ..@cose.Header::empty(), iv: Some(hx("02d1f7e6f26c43d4868d87ce")), },
      @utf8.encode("nested recipient"),
      b"",
      cek,
      [
        layer(@cose.A128KW, kek1, [
          layer(@cose.A128KW, kek2, [layer(@cose.A128KW, leaf, [])]),
        ]),
        layer(@cose.A128KW, branch_kek, [
          {
            prot: @cose.Header::empty(),
            unprotected: {
              ..@cose.Header::with_alg(@cose.Direct),
              kid: branch.kid(),
            },
            key: branch,
            recipients: [],
            agreement: None,
            seed: None,
          },
        ]),
      ],
    )
    let encoded = message.encode()
    let opened = @cose.Encrypt::decode(encoded)
    let from_leaf = opened.decrypt(b"", leaf)
    let from_branch = opened.decrypt(b"", branch)
    if from_leaf != from_branch ||
      @utf8.decode_lossy(from_leaf) != "nested recipient" {
      abort("nested plaintext mismatch")
    }
    println(
      "nested encrypt layers=3 branches=\{opened.recipients.length()} bytes=\{encoded.length()}",
    )
    let mac_key = hx(
      "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188",
    )
    let mac = @cose.Mac::mac(
      @cose.Header::with_alg(@cose.HMAC_256_256),
      @cose.Header::empty(),
      Some(@utf8.encode("nested mac")),
      b"",
      mac_key,
      [
        layer(@cose.A128KW, kek1, [
          layer(@cose.A128KW, kek2, [layer(@cose.A128KW, leaf, [])]),
        ]),
      ],
    )
    @cose.Mac::decode(mac.encode()).verify(b"", leaf)
    println("nested mac layers=3 verify ok")
  } catch {
    err => abort("nested example failed: \{err}")
  }
}
