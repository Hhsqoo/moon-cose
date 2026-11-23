#!/usr/bin/env python3
# Independent nested COSE_Encrypt and COSE_Mac vectors.
#
# Crypto is cryptography 41.0.7 (Apache-2.0 OR BSD-3-Clause):
#   AES-KW  cryptography.hazmat.primitives.keywrap, RFC 3394
#   AES-GCM cryptography.hazmat.primitives.ciphers.aead.AESGCM
#   HMAC    Python hmac + hashlib (HMAC-SHA-256)
# CBOR is written by hand in deterministic shortest form.
# moon-cose does not produce these bytes. Regenerate with:
#   python3 scripts/nested_vectors.py

import hashlib
import hmac

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap


def bstr(data: bytes) -> bytes:
    n = len(data)
    if n < 24:
        return bytes([0x40 + n]) + data
    if n < 256:
        return bytes([0x58, n]) + data
    raise SystemExit("bstr too long")


def tstr(text: str) -> bytes:
    data = text.encode()
    return bytes([0x60 + len(data)]) + data


def nint(value: int) -> bytes:
    arg = -1 - value
    if arg < 24:
        return bytes([0x20 + arg])
    raise SystemExit(value)


def hdr(alg: int, kid: bytes | None) -> bytes:
    if kid is None:
        return bytes([0xA1, 0x01]) + nint(alg)
    return bytes([0xA2, 0x01]) + nint(alg) + bytes([0x04]) + bstr(kid)


def recip(alg: int, wrapped: bytes, kid: bytes | None = None, children: bytes | None = None) -> bytes:
    body = bytes([0x40]) + hdr(alg, kid) + bstr(wrapped)
    if children is None:
        return bytes([0x83]) + body
    return bytes([0x84]) + body + children


def arr(items: list[bytes]) -> bytes:
    return bytes([0x80 + len(items)]) + b"".join(items)


def encrypt_message() -> str:
    cek = bytes.fromhex("00112233445566778899aabbccddeeff")
    kek1 = bytes.fromhex("01010101010101010101010101010101")
    kek2 = bytes.fromhex("02020202020202020202020202020202")
    leaf = bytes.fromhex("03030303030303030303030303030303")
    kekb = bytes.fromhex("04040404040404040404040404040404")
    iv = bytes.fromhex("02d1f7e6f26c43d4868d87ce")
    prot = bytes.fromhex("a10101")
    aad = bytes([0x83]) + tstr("Encrypt") + bstr(prot) + bstr(b"")
    ct = AESGCM(cek).encrypt(iv, b"nested-cek", aad)
    layer3 = aes_key_wrap(leaf, kek2)
    layer2 = aes_key_wrap(kek2, kek1)
    layer1 = aes_key_wrap(kek1, cek)
    branch = aes_key_wrap(kekb, cek)
    assert aes_key_unwrap(leaf, layer3) == kek2
    assert aes_key_unwrap(kek2, layer2) == kek1
    assert aes_key_unwrap(kek1, layer1) == cek
    assert aes_key_unwrap(kekb, branch) == cek
    assert AESGCM(cek).decrypt(iv, ct, aad) == b"nested-cek"
    recipients = arr(
        [
            recip(-3, layer1, children=arr([recip(-3, layer2, children=arr([recip(-3, layer3, b"k3")]))])),
            recip(-3, branch, children=arr([recip(-6, b"", b"dir")])),
        ]
    )
    body = bstr(prot) + (bytes([0xA1, 0x05]) + bstr(iv)) + bstr(ct) + recipients
    return (bytes([0xD8, 0x60, 0x84]) + body).hex()


def mac_message() -> str:
    mac_key = bytes.fromhex(
        "849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188"
    )
    kek1 = bytes.fromhex("11111111111111111111111111111111")
    kek2 = bytes.fromhex("22222222222222222222222222222222")
    leaf = bytes.fromhex("33333333333333333333333333333333")
    kekb = bytes.fromhex("444444444444444444444444444444444444444444444444")
    prot = bytes.fromhex("a10105")
    payload = b"nested-mac"
    tbs = bytes([0x84]) + tstr("MAC") + bstr(prot) + bstr(b"") + bstr(payload)
    tag = hmac.new(mac_key, tbs, hashlib.sha256).digest()
    layer3 = aes_key_wrap(leaf, kek2)
    layer2 = aes_key_wrap(kek2, kek1)
    layer1 = aes_key_wrap(kek1, mac_key)
    branch = aes_key_wrap(kekb, mac_key)
    assert aes_key_unwrap(leaf, layer3) == kek2
    assert aes_key_unwrap(kek2, layer2) == kek1
    assert aes_key_unwrap(kek1, layer1) == mac_key
    assert aes_key_unwrap(kekb, branch) == mac_key
    recipients = arr(
        [
            recip(-3, layer1, children=arr([recip(-3, layer2, children=arr([recip(-3, layer3, b"m3")]))])),
            recip(-4, branch, children=arr([recip(-6, b"", b"md")])),
        ]
    )
    body = bstr(prot) + bytes([0xA0]) + bstr(payload) + bstr(tag) + recipients
    return (bytes([0xD8, 0x61, 0x85]) + body).hex()


EMPTY_MAP = "d8608443a10101a1054c02d1f7e6f26c43d4868d87ce5819ca25f780c5534440a419542958cadef774ad9023e9531d44b3818341a0a2012204426b33581854e5d13dc9b5477309bf4cc03608bebe1c5badc053c78b9a"
DECOY = "d8608443a10101a1054c02d1f7e6f26c43d4868d87ce5818db3afed9d21b5155ecc1f239c188b883ae62066fcb8d0f7e828340a2012204436261645818cdb1f70d223707434458d253776a81cbf3ea9316cb8d9b628340a201220444676f6f6458182f3f020657670e37919ac1b268d05b7f117cfb1414dc5f28"
ENCRYPT = "d8608443a10101a1054c02d1f7e6f26c43d4868d87ce581ac12df480d91a0442b1fd370c0b15447e79ef8776c4bec117b981828440a10122581849e77efbd3f1ad1ec85d5dd8c404554585dc5f8760aee125818440a101225818ee113dd0f0b713927a76fccd607d463162c0a7ea0cec9fd3818340a2012204426b335818ae253a30fe6544b826e17182a1d1fd678c90f37696555acd8440a101225818ed3f8698d9ae50778f793783e4560d86bab9ba1cd762bf60818340a20125044364697240"
MAC = "d8618543a10105a04a6e65737465642d6d6163582055876e9cc00675c20ee10484601df9fd1edd47b6c0b6120b941f666ff4e7b295828440a1012258283a1c35b87432c5d7cd1298e45652989356d5bb96744a361d9466dc03e8a2d80b466f5bd7cac32f76818440a101225818a94b2a67525629ede287483450a88fdf98a13eb1167f1cf1818340a2012204426d335818988f26c77963d04459add0e65bc0cab80798148a2247539d8440a10123582852032d9ed04e1d55100bd3586c4716aaa82decd6369fb78c9e0a25d10b8c7f8acafc993770ce8dfa818340a2012504426d6440"


def empty_map_protected() -> str:
    """Same AES-KW crypto as a one-layer message, but protected is h'a0' (41a0)."""
    cek = bytes.fromhex("00112233445566778899aabbccddeeff")
    kek = bytes.fromhex("03030303030303030303030303030303")
    iv = bytes.fromhex("02d1f7e6f26c43d4868d87ce")
    prot = bytes.fromhex("a10101")
    aad = bytes([0x83]) + tstr("Encrypt") + bstr(prot) + bstr(b"")
    ct = AESGCM(cek).encrypt(iv, b"empty-map", aad)
    wrapped = aes_key_wrap(kek, cek)
    assert aes_key_unwrap(kek, wrapped) == cek
    # 41 a0 is bstr(h'a0'), an empty map, not a zero-length bstr.
    recipient = bytes([0x83, 0x41, 0xA0]) + hdr(-3, b"k3") + bstr(wrapped)
    body = bstr(prot) + (bytes([0xA1, 0x05]) + bstr(iv)) + bstr(ct) + arr([recipient])
    return (bytes([0xD8, 0x60, 0x84]) + body).hex()


def decoy_then_real() -> str:
    """First KW unwraps, but that key is not the CEK. The second path is."""
    cek = bytes.fromhex("00112233445566778899aabbccddeeff")
    decoy = bytes.fromhex("ffffffffffffffffffffffffffffffff")
    bad = bytes.fromhex("11111111111111111111111111111111")
    good = bytes.fromhex("22222222222222222222222222222222")
    iv = bytes.fromhex("02d1f7e6f26c43d4868d87ce")
    prot = bytes.fromhex("a10101")
    aad = bytes([0x83]) + tstr("Encrypt") + bstr(prot) + bstr(b"")
    ct = AESGCM(cek).encrypt(iv, b"try-next", aad)
    wrong = aes_key_wrap(bad, decoy)
    right = aes_key_wrap(good, cek)
    assert aes_key_unwrap(bad, wrong) == decoy
    assert aes_key_unwrap(good, right) == cek
    try:
        AESGCM(decoy).decrypt(iv, ct, aad)
        raise SystemExit("decoy key must not decrypt the content")
    except Exception as err:
        if type(err).__name__ != "InvalidTag":
            raise
    body = (
        bstr(prot)
        + (bytes([0xA1, 0x05]) + bstr(iv))
        + bstr(ct)
        + arr([recip(-3, wrong, b"bad"), recip(-3, right, b"good")])
    )
    return (bytes([0xD8, 0x60, 0x84]) + body).hex()


def main() -> None:
    enc = encrypt_message()
    mac = mac_message()
    empty = empty_map_protected()
    decoy = decoy_then_real()
    if enc != ENCRYPT or mac != MAC or empty != EMPTY_MAP or decoy != DECOY:
        raise SystemExit("vector bytes changed\n" + empty + "\n" + decoy)
    print(enc)
    print(mac)
    print(empty)
    print(decoy)


if __name__ == "__main__":
    main()
