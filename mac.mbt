///|
/// COSE_Mac (RFC 9052 §6.1). Tag 97 when `tagged` is true.
pub(all) struct Mac {
  tagged : Bool
  protected_header : Protected
  unprotected : Header
  payload : Bytes?
  tag : Bytes
  recipients : Array[Recipient]
} derive(Eq)

///|
pub extend Mac with Eq::{equal}

///|
#deprecated("Use `!=` instead", skip_current_package=true)
#doc(hidden)
pub extend Mac with Eq::{not_equal}

///|
/// Decode a tagged (97) or untagged COSE_Mac array.
pub fn Mac::decode(bytes : Bytes) -> Mac raise CoseError {
  let (tagged, items) = decode_message(bytes, 97UL, 5, "COSE_Mac")
  let raw = cbor_bstr_field(items[0], "protected header")
  let protected_header = Protected::from_raw(raw)
  let unprotected = Header::from_cbor(items[1])
  reject_shared_header_labels(protected_header.header, unprotected)
  {
    tagged,
    protected_header,
    unprotected,
    payload: cbor_payload_field(items[2]),
    tag: cbor_bstr_field(items[3], "tag"),
    recipients: decode_recipients(items[4]),
  }
}

///|
/// Encode this COSE_Mac, using tag 97 when `tagged` is true.
pub fn Mac::encode(self : Mac) -> Bytes {
  encode_tagged(97UL, self.tagged, [
    @cbor.Bytes(self.protected_header.raw),
    self.unprotected.to_cbor(),
    payload_to_cbor(self.payload),
    @cbor.Bytes(self.tag),
    encode_recipients(self.recipients),
  ])
}

///|
/// MAC `payload` and distribute `mac_key` through `recipients`.
/// Nested recipients wrap the parent KEK, then the top layer wraps `mac_key`.
pub fn Mac::mac(
  protected_header : Header,
  unprotected : Header,
  payload : Bytes?,
  external_aad : Bytes,
  mac_key : Bytes,
  recipients : Array[RecipientInput],
  tagged~ : Bool = true,
) -> Mac raise CoseError {
  reject_shared_header_labels(protected_header, unprotected)
  let prot = Protected::from_header(protected_header)
  let alg = resolve_alg(prot.header, unprotected)
  let tbs = mac_structure("MAC", prot.raw, external_aad, payload_bytes(payload))
  {
    tagged,
    protected_header: prot,
    unprotected,
    payload,
    tag: mac_with(alg, CoseKey::Sym(SymKey::new(mac_key)), tbs),
    recipients: seal_recipients(recipients, mac_key, alg),
  }
}

///|
/// Check the tag after unwrapping the MAC key from a matching recipient.
pub fn Mac::verify(
  self : Mac,
  external_aad : Bytes,
  key : CoseKey,
) -> Unit raise CoseError {
  self.verify_with(external_aad, [key])
}

///|
/// Check the tag using any key in `keys`. Each recipient layer is unwrapped
/// before the recovered MAC key is compared.
pub fn Mac::verify_with(
  self : Mac,
  external_aad : Bytes,
  keys : Array[CoseKey],
) -> Unit raise CoseError {
  let mut parent : CoseAlg? = None
  try {
    parent = Some(resolve_alg(self.protected_header.header, self.unprotected))
  } catch {
    _ => ()
  }
  let candidates = content_keys(self.recipients, keys, parent)
  let alg = match parent {
    Some(value) => value
    None => resolve_alg(self.protected_header.header, self.unprotected)
  }
  let tbs = mac_structure(
    "MAC",
    self.protected_header.raw,
    external_aad,
    payload_bytes(self.payload),
  )
  let mut last : CoseError = VerificationFailed
  for i = 0; i < candidates.length(); i = i + 1 {
    try {
      check_mac(alg, CoseKey::Sym(SymKey::new(candidates[i])), tbs, self.tag)
      return
    } catch {
      err => last = err
    }
  }
  raise last
}
