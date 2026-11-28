# 来源与移植范围

## google/coset

- 仓库：https://github.com/google/coset
- 许可证：Apache-2.0
- 移植范围：COSE 头图、常见 label、`Sig_structure` / `MAC_structure` / `Enc_structure`，以及 `COSE_Sign1`、`COSE_Sign`、`COSE_Mac0`、`COSE_Mac`、`COSE_Encrypt0`、`COSE_Encrypt` 和 `COSE_recipient` 的 tagged / untagged 数组。direct 与 AES Key Wrap 的 recipient 语义按 RFC 9052 / RFC 9053，不复制 coset 源码。
- 未移植：coset 的 Rust API，以及与 `ciborium` 绑定的编解码实现。递归 COSE_recipient 按 RFC 9052 §5.1 和 §8.5 在本仓库实现，不复制 coset 源码。密码学原语不来自 coset。计数器签名的现行定义在 RFC 9338，不在 RFC 9052 的顶层消息里。

多层 recipient 的对照字节来自 `scripts/nested_vectors.py`。脚本使用 Python `cryptography` 41.0.7（Apache-2.0 或 BSD-3-Clause）做 AES Key Wrap 和 AES-GCM，HMAC 使用 Python 标准库。这些字节不是 moon-cose 自己加密后再解密的结果。cose-wg/Examples 没有同时满足“至少三层”和“只用本库已实现算法”的官方嵌套向量。

## 2515050242/cbor

- 包：`2515050242/cbor@0.1.2`
- 仓库：https://github.com/2515050242/moonbit-cbor-RFC-8949-CBOR-Concise-Binary-Object-Representation
- 许可证：Apache-2.0
- 用途：本库生成消息时的 CBOR 编码。map 按 RFC 8949 §4.2.1 做确定性排序，`Sig_structure`、`MAC_structure`、`Enc_structure` 的外层数组依赖这一点。
- 选择原因：`mizchi/cbor@0.1.1`（MIT）在 MoonBit 0.10.19 上无法安装（`moon.mod.json` 已不受支持），且其 map 编码不排序键。
- 解码：该包的解码器拒绝非最短整数和长度。COSE 互通需要接受 RFC 8949 允许的全部合法编码，因此读入路径使用本仓库的 `cbor_lenient.mbt`。它产出同一个 `CborValue`，重复键、截断和非法 UTF-8 仍然拒绝。验签使用 protected bstr 的原始字节，不经过这套编码器重写。

## cc06b/mooncry

- 包：`cc06b/mooncry@0.95.0`
- 仓库：https://github.com/cc06b/mooncry
- 许可证：Apache-2.0
- 用途：Ed25519、Ed448（空 context 的 pure Ed448）、ECDSA P-256（SHA-256，原始 `r || s`）、HMAC-SHA-256/384/512、HKDF-SHA-256/512、AES-GCM、AES-KW、AES-CCM、AES-CBC（只取首个密文块来做 AES-CBC-MAC）、X25519、X448、RSAES-OAEP、ChaCha20-Poly1305。
- 本仓库没有重写这些原语。接入前用下列向量核对过 0.95.0：
  - RFC 8032 Ed25519 测试 1 和测试 2，以及 Ed448 空消息测试
  - RFC 4231 HMAC-SHA-256 用例 1 和 2，以及 HMAC-SHA-384 / HMAC-SHA-512 用例 1（与 Python hashlib 一致）
  - RFC 6979 A.2.5 ECDSA P-256 + SHA-256
  - RFC 5869 HKDF-SHA-256 测试用例 1
  - RFC 7748 X25519 6.1 的共享秘密
  - NIST SP 800-38D AES-128-GCM，以及一组 AES-256-GCM
  - Python `cryptography` 41.0.7 的 HKDF、X25519、X448、AES-CBC 和 RSAES-OAEP SHA-256
- 没有公开的 P-384 / P-521 ECDSA，也没有单独的 P-256 / P-384 / P-521 ECDH。因此 ES384、ES512 和 NIST 曲线上的 ECDH 未实现。X25519 与 X448 使用公开的 RFC 7748 接口。
- `aes_gcm_*` 与 ChaCha20-Poly1305 只接受 12 字节 nonce。AES-CCM 的 nonce 长度按 RFC 9053：`AES-CCM-16-*` 为 13 字节，`AES-CCM-64-*` 为 7 字节。partial IV 与密钥的 Base IV 按右对齐异或。

## cryptography 41.0.7

- 包：Python `cryptography` 41.0.7（Apache-2.0 或 BSD-3-Clause）
- 用途：测试预言机，不是运行时依赖，也没有放进仓库。`scripts/kdf_oracle.py`、`scripts/nested_vectors.py`、`scripts/gen_vectors.py` 用它计算 HKDF、X25519、X448、AES-KW、AES-GCM、AES-CBC、RSAES-OAEP，以及一部分签名核对。嵌套向量里的 HMAC-SHA-256 用 Python 标准库。
- 测试里写死的期望字节来自这些脚本，不是本库加密后再解密的结果。

## cose-wg/Examples

- 仓库：https://github.com/cose-wg/Examples
- 许可证：Unlicense（见 `testdata/cose-wg/UNLICENSE`）
- 用途：`testdata/cose-wg/` 下的 JSON 向量。`scripts/gen_vectors.py` 生成 `vectors_gen_test.mbt`。
- 执行范围：`vectors_run_test.mbt` 跑全部 123 条，包括带 recipient 的 `COSE_Mac` 和 `COSE_Encrypt`。分类数字见 README。
