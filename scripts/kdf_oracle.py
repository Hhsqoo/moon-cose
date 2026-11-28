#!/usr/bin/env python3
"""Independent COSE KDF expectations.

Oracle: Python cryptography 41.0.7.
HKDF is cryptography.hazmat.primitives.kdf.hkdf.HKDF (RFC 5869).
X25519 and X448 are cryptography.hazmat.primitives.asymmetric.
AES-CBC-MAC for direct+HKDF-AES is AES-CBC with a zero IV, zero-padding
only a partial final block, full 16-byte tag, extract step skipped.
COSE_KDF_Context bytes are the definite-length encoding from RFC 9053 section 5.2.
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SALT = bytes.fromhex("000102030405060708090a0b0c")
IKM = bytes([0x0B]) * 32
INFO_A128 = bytes.fromhex("840183f6f6f683f6f6f682188040")
INFO_A128KW = bytes.fromhex("842283f6f6f683f6f6f682188040")
INFO_NONCE = bytes.fromhex("840183f607f683f6f6f682188040")
INFO_ID = bytes.fromhex("840183420102f6f683f6f6f682188040")


def hkdf(salt, ikm, info, n, digest=hashes.SHA256()):
    return HKDF(algorithm=digest, length=n, salt=salt, info=info).derive(ikm)


def aes_cbc_mac(key, message):
    if not message:
        return bytes(16)
    if len(message) % 16:
        message += bytes(16 - (len(message) % 16))
    enc = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).encryptor()
    ct = enc.update(message) + enc.finalize()
    return ct[-16:]


def aes_expand(prk, info, n):
    okm = b""
    previous = b""
    counter = 1
    while len(okm) < n:
        previous = aes_cbc_mac(prk, previous + info + bytes([counter]))
        okm += previous
        counter += 1
    return okm[:n]


def main():
    print("rfc5869", hkdf(
        bytes.fromhex("000102030405060708090a0b0c"),
        bytes.fromhex("0b" * 22),
        bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"),
        42,
    ).hex())
    print("sha256", hkdf(SALT, IKM, INFO_A128, 16).hex())
    print("sha512_over_a128_context", hkdf(SALT, IKM, INFO_A128, 32, hashes.SHA512()).hex())
    print("nonce", hkdf(SALT, IKM, INFO_NONCE, 16).hex())
    print("identity", hkdf(SALT, IKM, INFO_ID, 16).hex())
    print("aes128", aes_expand(bytes([0x0B]) * 16, INFO_A128, 16).hex())
    print("aes256_over_a128_context", aes_expand(bytes([0x0B]) * 32, INFO_A128, 32).hex())
    print("kw", hkdf(SALT, IKM, INFO_A128KW, 16).hex())
    alice = X25519PrivateKey.from_private_bytes(bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
    ))
    bob = X25519PrivateKey.from_private_bytes(bytes.fromhex(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
    ))
    shared = alice.exchange(bob.public_key())
    print("x25519", shared.hex())
    print("ecdh", hkdf(SALT, shared, INFO_A128, 16).hex())
    print("ecdhkw", hkdf(SALT, shared, INFO_A128KW, 16).hex())
    a = X448PrivateKey.from_private_bytes(bytes([0x11]) * 56)
    b = X448PrivateKey.from_private_bytes(bytes([0x22]) * 56)
    print("x448", a.exchange(b.public_key()).hex())
    print(
        "x448cek",
        hkdf(SALT, a.exchange(b.public_key()), INFO_A128, 16, hashes.SHA512()).hex(),
    )


if __name__ == "__main__":
    main()
