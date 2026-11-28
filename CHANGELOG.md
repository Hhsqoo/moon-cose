# Changelog

## 0.2.0

First publishable release of the expanded algorithm set.

- EdDSA accepts Ed448 (OKP curve 7, empty context) as well as Ed25519.
- AES-CBC-MAC 128/64, 256/64, 128/128, and 256/128. The IV is all zeros. A partial final block is zero-padded.
- direct+HKDF-SHA-256, direct+HKDF-SHA-512, direct+HKDF-AES-128, and direct+HKDF-AES-256. The AES variants skip HKDF extract, so the salt header is not mixed into the PRF.
- ECDH-ES/SS + HKDF-256/512 and ECDH-ES/SS + A128/192/256KW on X25519 and X448.
- RSAES-OAEP with SHA-1, SHA-256, and SHA-512. The label is empty. The caller supplies the OAEP seed.
- cose-wg `eddsa-02`, `eddsa-sig-02`, and the six AES-CBC-MAC aes-wrap examples now verify. The other 115 example classifications are unchanged. The six protected-header inconsistencies are still rejected.
- `cmd/agreement` exercises direct+HKDF and ECDH-ES. `bench/` holds 20 measured samples per group.
- Module version is 0.2.0. The owner remains Hhsqoo.

Not in this release: ES384, ES512, ECDH on P-256/P-384/P-521, RFC 9338 countersignatures, CWT, and JOSE.
