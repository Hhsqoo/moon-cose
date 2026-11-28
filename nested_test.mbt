///|
let nested_encrypt_hex : String = "d8608443a10101a1054c02d1f7e6f26c43d4868d87ce581ac12df480d91a0442b1fd370c0b15447e79ef8776c4bec117b981828440a10122581849e77efbd3f1ad1ec85d5dd8c404554585dc5f8760aee125818440a101225818ee113dd0f0b713927a76fccd607d463162c0a7ea0cec9fd3818340a2012204426b335818ae253a30fe6544b826e17182a1d1fd678c90f37696555acd8440a101225818ed3f8698d9ae50778f793783e4560d86bab9ba1cd762bf60818340a20125044364697240"

///|
let nested_mac_hex : String = "d8618543a10105a04a6e65737465642d6d6163582055876e9cc00675c20ee10484601df9fd1edd47b6c0b6120b941f666ff4e7b295828440a1012258283a1c35b87432c5d7cd1298e45652989356d5bb96744a361d9466dc03e8a2d80b466f5bd7cac32f76818440a101225818a94b2a67525629ede287483450a88fdf98a13eb1167f1cf1818340a2012204426d335818988f26c77963d04459add0e65bc0cab80798148a2247539d8440a10123582852032d9ed04e1d55100bd3586c4716aaa82decd6369fb78c9e0a25d10b8c7f8acafc993770ce8dfa818340a2012504426d6440"

///|
fn symk(material : String, kid : String, alg : @cose.CoseAlg) -> @cose.CoseKey {
  let name = if kid.length() == 0 { None } else { Some(@utf8.encode(kid)) }
  @cose.CoseKey::Sym({
    ..@cose.SymKey::new(hex(material)),
    kid: name,
    alg: Some(alg),
  })
}

///|
fn alg_is(header : @cose.Header, want : @cose.CoseAlg) -> Bool {
  match header.alg {
    Some(alg) => alg.normalize() == want
    None => false
  }
}

///|
fn kw_in(
  alg : @cose.CoseAlg,
  key : @cose.CoseKey,
  nested : Array[@cose.RecipientInput],
) -> @cose.RecipientInput {
  {
    prot: @cose.Header::empty(),
    unprotected: { ..@cose.Header::with_alg(alg), kid: key.kid(), },
    key,
    recipients: nested,
    agreement: None,
    seed: None,
  }
}

///|
fn direct_in(key : @cose.CoseKey) -> @cose.RecipientInput {
  {
    prot: @cose.Header::empty(),
    unprotected: { ..@cose.Header::with_alg(@cose.Direct), kid: key.kid(), },
    key,
    recipients: [],
    agreement: None,
    seed: None,
  }
}

///|
fn leaf_k3() -> @cose.CoseKey {
  symk("03030303030303030303030303030303", "k3", @cose.A128KW)
}

///|
fn direct_dir() -> @cose.CoseKey {
  symk("04040404040404040404040404040404", "dir", @cose.Direct)
}

///|
fn mac_leaf() -> @cose.CoseKey {
  symk("33333333333333333333333333333333", "m3", @cose.A128KW)
}

///|
fn mac_direct() -> @cose.CoseKey {
  symk("444444444444444444444444444444444444444444444444", "md", @cose.Direct)
}

///|
fn encrypt_inputs() -> Array[@cose.RecipientInput] {
  let kek1 = symk("01010101010101010101010101010101", "", @cose.A128KW)
  let kek2 = symk("02020202020202020202020202020202", "", @cose.A128KW)
  let kekb = symk("04040404040404040404040404040404", "", @cose.A128KW)
  [
    kw_in(@cose.A128KW, kek1, [
      kw_in(@cose.A128KW, kek2, [kw_in(@cose.A128KW, leaf_k3(), [])]),
    ]),
    kw_in(@cose.A128KW, kekb, [direct_in(direct_dir())]),
  ]
}

///|
fn mac_inputs() -> Array[@cose.RecipientInput] {
  let kek1 = symk("11111111111111111111111111111111", "", @cose.A128KW)
  let kek2 = symk("22222222222222222222222222222222", "", @cose.A128KW)
  let kekb = symk(
    "444444444444444444444444444444444444444444444444",
    "",
    @cose.A192KW,
  )
  [
    kw_in(@cose.A128KW, kek1, [
      kw_in(@cose.A128KW, kek2, [kw_in(@cose.A128KW, mac_leaf(), [])]),
    ]),
    kw_in(@cose.A192KW, kekb, [direct_in(mac_direct())]),
  ]
}

///|
fn repeat_join(piece : Bytes, count : Int32) -> Bytes {
  let mut acc = b""
  for i = 0; i < count; i = i + 1 {
    ignore(i)
    acc = join_bytes(acc, piece)
  }
  acc
}

///|
fn deep_recipient(depth : Int32) -> Bytes {
  if depth <= 1 {
    hex("8340a101224100")
  } else {
    join_bytes(hex("8440a10122410081"), deep_recipient(depth - 1))
  }
}

///|
fn message_with(recipient_array : Bytes) -> Bytes {
  join_bytes(hex("d8608440a040"), recipient_array)
}

///|
fn flip_layer(recipient : @cose.Recipient, depth : Int32) -> @cose.Recipient {
  if depth == 0 {
    match recipient.ciphertext {
      Some(raw) => { ..recipient, ciphertext: Some(flip_at(raw, 0)), }
      None => abort("missing ciphertext")
    }
  } else {
    {
      ..recipient,
      recipients: [flip_layer(recipient.recipients[0], depth - 1)],
    }
  }
}

///|
test "cryptography nested Encrypt unwraps three layers and both branches" {
  let message = @cose.Encrypt::decode(hex(nested_encrypt_hex))
  // Top recipients are both A128KW. direct is not their sibling.
  // It is the only child of the second A128KW, and that child has no children.
  if !alg_is(message.recipients[0].unprotected, @cose.A128KW) ||
    !alg_is(message.recipients[1].unprotected, @cose.A128KW) {
    abort("message mode is not key wrap")
  }
  let inner = message.recipients[1].recipients
  if inner.length() != 1 ||
    !alg_is(inner[0].unprotected, @cose.Direct) ||
    inner[0].recipients.length() != 0 {
    abort("direct branch is not a sole child leaf")
  }
  let chain = message.recipients[0].recipients[0]
  if !alg_is(chain.unprotected, @cose.A128KW) ||
    chain.recipients[0].recipients.length() != 0 ||
    !alg_is(chain.recipients[0].unprotected, @cose.A128KW) {
    abort("three-layer branch is not AES-KW all the way down")
  }
  if message.recipients[0].protected_header.raw.length() != 0 {
    abort("AES-KW protected bytes were not preserved empty")
  }
  let from_leaf = message.decrypt(b"", leaf_k3())
  let from_direct = message.decrypt(b"", direct_dir())
  if @utf8.decode_lossy(from_leaf) != "nested-cek" ||
    @utf8.decode_lossy(from_direct) != "nested-cek" {
    abort("plaintext")
  }
  let both = message.decrypt_with(b"", [leaf_k3(), direct_dir()])
  if @utf8.decode_lossy(both) != "nested-cek" {
    abort("decrypt_with")
  }
  // Same keys through this library must match the cryptography bytes.
  let built = @cose.Encrypt::encrypt(
    @cose.Header::with_alg(@cose.A128GCM),
    { ..@cose.Header::empty(), iv: Some(hex("02d1f7e6f26c43d4868d87ce")), },
    @utf8.encode("nested-cek"),
    b"",
    hex("00112233445566778899aabbccddeeff"),
    encrypt_inputs(),
  )
  if @hex.encode(built.encode()) != nested_encrypt_hex {
    abort("library encrypt bytes differ from cryptography")
  }
}

///|
test "cryptography nested Mac unwraps three layers and an A192KW direct branch" {
  let message = @cose.Mac::decode(hex(nested_mac_hex))
  message.verify(b"", mac_leaf())
  message.verify(b"", mac_direct())
  message.verify_with(b"", [mac_leaf(), mac_direct()])
  let built = @cose.Mac::mac(
    @cose.Header::with_alg(@cose.HMAC_256_256),
    @cose.Header::empty(),
    Some(@utf8.encode("nested-mac")),
    b"",
    hex("849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188"),
    mac_inputs(),
  )
  if @hex.encode(built.encode()) != nested_mac_hex {
    abort("library mac bytes differ from cryptography")
  }
}

///|
test "tampering any encrypt layer or the unused branch fails closed" {
  let message = @cose.Encrypt::decode(hex(nested_encrypt_hex))
  for depth = 0; depth < 3; depth = depth + 1 {
    let broken : @cose.Encrypt = {
      ..message,
      recipients: [
        flip_layer(message.recipients[0], depth),
        message.recipients[1],
      ],
    }
    expect_error("decrypt", () => ignore(broken.decrypt(b"", leaf_k3())))
    // The other branch is untouched, so its key still opens the CEK.
    let plain = broken.decrypt(b"", direct_dir())
    if @utf8.decode_lossy(plain) != "nested-cek" {
      abort("untampered branch")
    }
  }
  let flipped_direct : @cose.Encrypt = {
    ..message,
    recipients: [message.recipients[0], flip_layer(message.recipients[1], 0)],
  }
  expect_error("decrypt", () => {
    ignore(flipped_direct.decrypt(b"", direct_dir()))
  })
  ignore(flipped_direct.decrypt(b"", leaf_k3()))
}

///|
test "wrong kid, wrong bytes, and an intermediate KEK do not open the message" {
  let message = @cose.Encrypt::decode(hex(nested_encrypt_hex))
  let wrong_kid = symk("03030303030303030303030303030303", "no", @cose.A128KW)
  expect_error("structure", () => ignore(message.decrypt(b"", wrong_kid)))
  let wrong_bytes = symk("ffffffffffffffffffffffffffffffff", "k3", @cose.A128KW)
  expect_error("decrypt", () => ignore(message.decrypt(b"", wrong_bytes)))
  // kek2 is the plaintext of layer 3, not a substitute for the leaf key.
  let kek2 = symk("02020202020202020202020202020202", "k3", @cose.A128KW)
  expect_error("decrypt", () => ignore(message.decrypt(b"", kek2)))
  let mac = @cose.Mac::decode(hex(nested_mac_hex))
  expect_error("verify", () => {
    let bad : @cose.Mac = { ..mac, tag: flip_at(mac.tag, 0), }
    bad.verify(b"", mac_leaf())
  })
  expect_error("decrypt", () => {
    let bad = flip_layer(mac.recipients[0], 2)
    let broken : @cose.Mac = { ..mac, recipients: [bad, mac.recipients[1]], }
    broken.verify(b"", mac_leaf())
  })
}

///|
test "nested recipient limits and illegal combinations are rejected" {
  expect_error("structure", () => {
    ignore(
      @cose.Encrypt::encrypt(
        @cose.Header::with_alg(@cose.A128GCM),
        { ..@cose.Header::empty(), iv: Some(hex("02d1f7e6f26c43d4868d87ce")), },
        b"x",
        b"",
        hex("00112233445566778899aabbccddeeff"),
        [
          direct_in(symk("00112233445566778899aabbccddeeff", "d", @cose.Direct)),
          kw_in(@cose.A128KW, leaf_k3(), []),
        ],
      ),
    )
  })
  expect_error("structure", () => {
    ignore(
      @cose.Encrypt::encrypt(
        @cose.Header::with_alg(@cose.A128GCM),
        { ..@cose.Header::empty(), iv: Some(hex("02d1f7e6f26c43d4868d87ce")), },
        b"x",
        b"",
        hex("00112233445566778899aabbccddeeff"),
        [
          {
            prot: @cose.Header::empty(),
            unprotected: @cose.Header::with_alg(@cose.Direct),
            key: symk("00112233445566778899aabbccddeeff", "", @cose.Direct),
            recipients: [direct_in(leaf_k3())],
            agreement: None,
            seed: None,
          },
        ],
      ),
    )
  })
  let mut chain = kw_in(@cose.A128KW, leaf_k3(), [])
  for i = 0; i < 8; i = i + 1 {
    ignore(i)
    let kek = symk("01010101010101010101010101010101", "", @cose.A128KW)
    chain = kw_in(@cose.A128KW, kek, [chain])
  }
  expect_error("structure", () => {
    ignore(
      @cose.Encrypt::encrypt(
        @cose.Header::with_alg(@cose.A128GCM),
        { ..@cose.Header::empty(), iv: Some(hex("02d1f7e6f26c43d4868d87ce")), },
        b"x",
        b"",
        hex("00112233445566778899aabbccddeeff"),
        [chain],
      ),
    )
  })
  ignore(
    @cose.Encrypt::decode(
      message_with(join_bytes(hex("81"), deep_recipient(8))),
    ),
  )
  expect_error("structure", () => {
    ignore(
      @cose.Encrypt::decode(
        message_with(join_bytes(hex("81"), deep_recipient(9))),
      ),
    )
  })
  let many = join_bytes(hex("9821"), repeat_join(hex("8340a101224100"), 33))
  expect_error("structure", () => {
    ignore(@cose.Encrypt::decode(message_with(many)))
  })
  expect_error("cbor", () => {
    ignore(@cose.Encrypt::decode(prefix(hex(nested_encrypt_hex), 40)))
  })
  expect_error("structure", () => {
    let mixed = @cose.Encrypt::decode(
      hex(
        "d8608440a040828340a10125408340a10122581800112233445566778899aabbccddeeff0011223344556677",
      ),
    )
    ignore(mixed.decrypt(b"", leaf_k3()))
  })
  expect_error("structure", () => {
    let nested_direct = @cose.Encrypt::decode(
      hex("d8608440a040818440a1012540818340a101224100"),
    )
    ignore(nested_direct.decrypt(b"", direct_dir()))
  })
  expect_error("structure", () => {
    let empty_wrap = @cose.Encrypt::decode(hex("d8608440a040818340a1012240"))
    ignore(empty_wrap.decrypt(b"", leaf_k3()))
  })
  // h'a0' is an empty map, so this fails later in AES-KW, not as a protected-map error.
  expect_error("decrypt", () => {
    let empty_map = @cose.Encrypt::decode(hex("d8608440a040818341a0a101224100"))
    ignore(empty_map.decrypt(b"", leaf_k3()))
  })
  expect_error("structure", () => {
    let params = @cose.Encrypt::decode(hex("d8608440a040818343a10122a04100"))
    ignore(params.decrypt(b"", leaf_k3()))
  })
  expect_error("unsupported", () => {
    let confused = @cose.Encrypt::decode(hex("d8608440a040818340a101014100"))
    ignore(confused.decrypt(b"", leaf_k3()))
  })
  let mismatched = @cose.CoseKey::Sym({
    ..@cose.SymKey::new(hex("03030303030303030303030303030303")),
    kid: Some(@utf8.encode("k3")),
    alg: Some(@cose.A256KW),
  })
  expect_error("mismatch", () => {
    ignore(
      @cose.Encrypt::decode(hex(nested_encrypt_hex)).decrypt(b"", mismatched),
    )
  })
  let ops = @cose.CoseKey::Sym({
    ..@cose.SymKey::new(hex("03030303030303030303030303030303")),
    kid: Some(@utf8.encode("k3")),
    alg: Some(@cose.A128KW),
    key_ops: [1],
  })
  expect_error("structure", () => {
    ignore(@cose.Encrypt::decode(hex(nested_encrypt_hex)).decrypt(b"", ops))
  })
}

///|
let empty_map_hex : String = "d8608443a10101a1054c02d1f7e6f26c43d4868d87ce5819ca25f780c5534440a419542958cadef774ad9023e9531d44b3818341a0a2012204426b33581854e5d13dc9b5477309bf4cc03608bebe1c5badc053c78b9a"

///|
let decoy_hex : String = "d8608443a10101a1054c02d1f7e6f26c43d4868d87ce5818db3afed9d21b5155ecc1f239c188b883ae62066fcb8d0f7e828340a2012204436261645818cdb1f70d223707434458d253776a81cbf3ea9316cb8d9b628340a201220444676f6f6458182f3f020657670e37919ac1b268d05b7f117cfb1414dc5f28"

///|
test "h'a0' protected map is accepted and not rewritten" {
  let message = @cose.Encrypt::decode(hex(empty_map_hex))
  if @hex.encode(message.recipients[0].protected_header.raw) != "a0" {
    abort("h'a0' was rewritten")
  }
  let plain = message.decrypt(b"", leaf_k3())
  if @utf8.decode_lossy(plain) != "empty-map" {
    abort("plaintext")
  }
  if @hex.encode(message.encode()) != empty_map_hex {
    abort("re-encode changed the received protected bstr")
  }
}

///|
test "unwrap that fails content authentication does not block the next recipient" {
  let message = @cose.Encrypt::decode(hex(decoy_hex))
  let bad = symk("11111111111111111111111111111111", "bad", @cose.A128KW)
  let good = symk("22222222222222222222222222222222", "good", @cose.A128KW)
  expect_error("decrypt", () => ignore(message.decrypt(b"", bad)))
  let plain = message.decrypt_with(b"", [bad, good])
  if @utf8.decode_lossy(plain) != "try-next" {
    abort("second recipient was not tried")
  }
  let mismatched = symk("03030303030303030303030303030303", "k3", @cose.A256KW)
  let nested = @cose.Encrypt::decode(hex(nested_encrypt_hex))
  let opened = nested.decrypt_with(b"", [mismatched, leaf_k3()])
  if @utf8.decode_lossy(opened) != "nested-cek" {
    abort("algorithm mismatch on the first key stopped the search")
  }
}

///|
test "duplicate recipient label and shared node budget" {
  expect_error("structure", () => {
    ignore(
      @cose.Encrypt::decode(hex("d8608440a040818344a1044161a201220441614100")),
    )
  })
  let leaf = hex("8340a101224100")
  let ok = message_with(two_parents(15, leaf))
  ignore(@cose.Encrypt::decode(ok))
  let over = message_with(two_parents(16, leaf))
  expect_error("structure", () => ignore(@cose.Encrypt::decode(over)))
  let cek = hex("00112233445566778899aabbccddeeff")
  let iv = hex("02d1f7e6f26c43d4868d87ce")
  ignore(
    @cose.Encrypt::encrypt(
      @cose.Header::with_alg(@cose.A128GCM),
      { ..@cose.Header::empty(), iv: Some(iv), },
      b"x",
      b"",
      cek,
      [branch_of(15), branch_of(15)],
    ),
  )
  expect_error("structure", () => {
    ignore(
      @cose.Encrypt::encrypt(
        @cose.Header::with_alg(@cose.A128GCM),
        { ..@cose.Header::empty(), iv: Some(iv), },
        b"x",
        b"",
        cek,
        [branch_of(16), branch_of(16)],
      ),
    )
  })
}

///|
fn counted_array(count : Int32, body : Bytes) -> Bytes {
  let head = if count < 24 {
    Bytes::from_array([(0x80 + count).to_byte()])
  } else {
    join_bytes(hex("98"), Bytes::from_array([count.to_byte()]))
  }
  join_bytes(head, body)
}

///|
fn two_parents(children : Int32, leaf : Bytes) -> Bytes {
  let nested = counted_array(children, repeat_join(leaf, children))
  let parent = join_bytes(hex("8440a101224100"), nested)
  counted_array(2, join_bytes(parent, parent))
}

///|
fn branch_of(children : Int32) -> @cose.RecipientInput {
  let kek = symk("01010101010101010101010101010101", "", @cose.A128KW)
  let leaf = symk("03030303030303030303030303030303", "", @cose.A128KW)
  let nested : Array[@cose.RecipientInput] = []
  for i = 0; i < children; i = i + 1 {
    ignore(i)
    nested.push(kw_in(@cose.A128KW, leaf, []))
  }
  kw_in(@cose.A128KW, kek, nested)
}
