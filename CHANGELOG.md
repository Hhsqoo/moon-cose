# Changelog

## 0.2.1

Publishes the corrections made after 0.2.0. The module version is 0.2.1.

- `crit` must be in the protected bucket, and every label it names must be there too. A layer cannot carry both an IV and a partial IV.
- Header labels 7, 9, 11, and 12 are rejected. Countersignatures are not verified.
- `COSE_Encrypt` applies the Base IV of a direct recipient whose key bytes are the content key when the message has a partial IV.
- A recipient algorithm placed only in the protected header is used. direct and AES-KW still require an empty protected map.
- RSAES-OAEP SHA-1 and SHA-512 are checked against cryptography 41.0.7. A 1024-bit modulus cannot carry SHA-512 OAEP.
- The README no longer describes Mac0 and Encrypt0 as HMAC-256 and GCM only. NOTICE and the attribution note name the cryptography 41.0.7 oracle, and the benchmark instructions say how to reproduce `raw.jsonl`.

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
