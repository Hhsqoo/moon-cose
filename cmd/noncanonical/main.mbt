///|
fn hx(text : String) -> Bytes {
  @hex.decode(text) catch {
    _ => abort("bad hex")
  }
}

///|
fn ed25519() -> @cose.CoseKey {
  @cose.CoseKey::Okp(
    @cose.OkpKey::ed25519(
      hx("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
      None,
    ),
  )
}

///|
fn mac_key() -> @cose.CoseKey {
  @cose.CoseKey::Sym(
    @cose.SymKey::new(
      hx("849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188"),
    ),
  )
}

///|
fn main {
  try {
    // Tag 18 and the array length are non-shortest. The protected map
    // encodes alg -8 as 0x3807. The signature covers those exact bytes.
    let sign1 = @cose.Sign1::decode(
      hx(
        "d812980444a1013807a04c6e6f6e63616e6f6e6963616c5840ee8c3d1ecb67bccc2bdc6418a225f24f73a6fc0088dfec64bbad16cd3797414c685c35c461f29b86ddbc365cb88522feaf398b750bc96d82d6394f3bdadc0e04",
      ),
    )
    sign1.verify(b"", ed25519())
    println(
      "noncanonical Sign1 verify ok, protected " +
      @hex.encode(sign1.protected_header.raw),
    )
    // Untagged COSE_Mac0. Protected {1: 5} is an indefinite map, bf0105ff.
    let mac0 = @cose.Mac0::decode(
      hx(
        "8444bf0105ffa0466d61632d6f6b58200960a672fc52e2c032288cc5d1e5f96a97d0e58c963cd690203707a882cba24c",
      ),
    )
    mac0.verify(b"", mac_key())
    println(
      "noncanonical Mac0 verify ok, protected " +
      @hex.encode(mac0.protected_header.raw),
    )
  } catch {
    err => abort("noncanonical example failed: \{err}")
  }
}
