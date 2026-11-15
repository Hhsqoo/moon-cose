# moon-cose

[English] COSE (RFC 9052 / RFC 9053) signing and encryption for MoonBit. Generated messages use RFC 8949 deterministic CBOR. Parsing accepts every well-formed CBOR encoding.

MoonBit 上的 COSE 签名与加密库。除 `COSE_Sign1`、`COSE_Mac0`、`COSE_Encrypt0` 外，还实现多名签名者的 `COSE_Sign`，以及带 direct / AES Key Wrap recipient 的 `COSE_Mac` 和 `COSE_Encrypt`。密码学调用 [mooncry](https://github.com/cc06b/mooncry)。生成消息时用 [2515050242/cbor](https://github.com/2515050242/moonbit-cbor-RFC-8949-CBOR-Concise-Binary-Object-Representation) 做 RFC 8949 §4.2.1 确定性编码；解析接受所有合法 CBOR 编码。生成用确定性编码，解析接受所有合法编码。

## 安装

工具链使用 MoonBit `0.10.19+97801ee1b`（见 `.moonbit-version`）。

```sh
curl -fsSL https://cli.moonbitlang.com/install/unix.sh | bash -s 0.10.19+97801ee1b
export PATH="$HOME/.moon/bin:$PATH"
git clone https://github.com/Hhsqoo/moon-cose
cd moon-cose
moon test --target native
moon run --target native cmd/main
```

依赖写在 `moon.mod`：`2515050242/cbor@0.1.2`、`cc06b/mooncry@0.95.0`。`moon test` 会自行下载。

## 快速开始

`cmd/main` 对一段 CBOR 负载做 EdDSA `COSE_Sign1` 签名并验签，再做 HMAC-256/256 的 Mac0 和 A256GCM 的 Encrypt0 往返。

另外三个示例都使用本期已经实现的算法：

```sh
moon run --target native cmd/webauthn
moon run --target native cmd/multi_sign
moon run --target native cmd/encrypt_recipients
moon run --target native cmd/noncanonical
```

`cmd/webauthn` 把 ES256 和 EdDSA 公钥编成 COSE_Key，再验对应的 Sign1。`cmd/multi_sign` 用 EdDSA 和 ES256 两个签名者签同一段负载。`cmd/encrypt_recipients` 用两把 A128KW 密钥包装同一把内容密钥，并分别解密。`cmd/noncanonical` 解析并验一条非规范编码的 COSE_Sign1 和一条不定长 protected 的 COSE_Mac0。

库内签名一条文本：

```moonbit
let key = @cose.CoseKey::Okp(@cose.OkpKey::ed25519(public_key, Some(seed)))
let signed = @cose.Sign1::sign(
  @cose.Header::with_alg(@cose.EdDSA),
  @cose.Header::empty(),
  Some(payload),
  b"",
  key,
)
let bytes = signed.encode()
let decoded = @cose.Sign1::decode(bytes)
decoded.verify(b"", key)
```

`external_aad` 传给 `sign` / `verify` / `mac` / `encrypt` / `decrypt` 的最后一个字节串参数。空 AAD 用 `b""`。

## API

| 类型 | 作用 |
| --- | --- |
| `Header` / `Protected` | 未保护头图，以及 bstr 包裹的受保护头。验签使用原始 protected 字节，不重新编码。 |
| `CoseAlg` | `ES256`、`EdDSA`、`HMAC_256_256`、`A128GCM`、`A256GCM`，以及其它 int / text。 |
| `CoseKey` | `Okp`、`Ec2`、`Sym`。`encode` / `decode` 读写 COSE_Key。 |
| `Sign1` | `sign`、`encode`、`decode`、`verify`。标签 18，也接受无标签数组。 |
| `Sign` | 多名签名者。`verify_signer` 按序号验签。标签 98。 |
| `Mac0` | HMAC-256/256。标签 17。 |
| `Encrypt0` | A128GCM / A256GCM。密文为 `ciphertext \|\| 16 字节 tag`。标签 16。 |
| `sig_structure` / `mac_structure` / `enc_structure` | RFC 9052 的待签名、待 MAC、AEAD AAD 字节串。 |

错误类型 `CoseError`：

| 构造器 | 含义 |
| --- | --- |
| `BadStructure` | 数组长度、缺字段、IV 长度、重复 label、不理解的 crit |
| `UnsupportedAlg` | 算法或曲线不在本库范围内 |
| `AlgMismatch` | 头里的 alg 与密钥上的 alg，或 protected 与 unprotected 的 alg 不一致；密钥类型与算法不匹配 |
| `VerificationFailed` | 签名或 MAC 校验失败 |
| `DecryptionFailed` | GCM 标签校验失败 |
| `MalformedCbor` | CBOR 截断、保留的附加信息、非法 UTF-8、超深嵌套或超大长度 |

## 支持的算法与结构

| 结构 | 算法 | 标签 |
| --- | --- | --- |
| COSE_Sign1 | EdDSA (Ed25519, -8)、ES256 (-7) | 18 |
| COSE_Sign | 同上，可多名签名者 | 98 |
| COSE_Mac0 / COSE_Mac | HMAC 256/64 (4)、256/256 (5)、384/384 (6)、512/512 (7) | 17 / 97 |
| COSE_Encrypt0 / COSE_Encrypt | A128GCM (1)、A192GCM (2)、A256GCM (3)、ChaCha20/Poly1305 (24)、AES-CCM 八个参数组 (10–13、30–33) | 16 / 96 |
| recipient | direct (-6)、A128KW (-3)、A192KW (-4)、A256KW (-5) | 无 |
| COSE_Key | OKP (kty 1, Ed25519 crv 6)、EC2 (kty 2, P-256 crv 1)、Symmetric (kty 4)，含 Base IV | 无 |

头 label：alg (1)、crit (2)、content type (3)、kid (4)、IV (5)、partial IV (6)。`crit` 里出现 1–6 以外的 label 会拒绝。创建空 protected 头时编码为零长度 bstr（`h''`）；解码同时接受 `h''` 和 `h'a0'`。

ES256 签名是 RFC 9053 的 64 字节 `r || s`。本库签名使用 mooncry 的 RFC 6979 确定性 k；验签接受任意合法的 `r || s`，包括示例里的非确定性签名。

## 测试

`moon test --target native --deny-warn` 当前 48 项全部通过。其中一项遍历 123 条 cose-wg 向量。

| 目录 | 执行 | 验签/解密通过 | 失败向量被拒绝 | 不支持的算法被拒绝 | 与规范不一致的示例被拒绝 |
| --- | ---: | ---: | ---: | ---: | ---: |
| sign1-tests | 9 | 2 | 4 | 2 | 1 |
| sign-tests | 10 | 3 | 4 | 2 | 1 |
| eddsa-examples | 4 | 2 | 0 | 2 | 0 |
| ecdsa-examples | 8 | 2 | 0 | 6 | 0 |
| mac0-tests | 10 | 3 | 4 | 2 | 1 |
| mac-tests | 10 | 3 | 4 | 2 | 1 |
| hmac-examples | 10 | 8 | 2 | 0 | 0 |
| encrypted-tests | 10 | 3 | 4 | 2 | 1 |
| enveloped-tests | 10 | 3 | 4 | 2 | 1 |
| aes-gcm-examples | 9 | 7 | 2 | 0 | 0 |
| aes-ccm-examples | 16 | 16 | 0 | 0 | 0 |
| aes-wrap-examples | 15 | 9 | 0 | 6 | 0 |
| chacha-poly-examples | 2 | 2 | 0 | 0 | 0 |
| 合计 | 123 | 63 | 28 | 26 | 6 |

六条「与规范不一致」的示例是 `sign1-tests/sign-pass-01`、`sign-tests/sign-pass-01`、`mac0-tests/mac-pass-01`、`mac-tests/mac-pass-01`、`encrypted-tests/enc-pass-01`、`enveloped-tests/env-pass-01`。重新检查后仍然拒绝，原因不是编码形式。这六条的 protected 桶是 `h'A0'`（空 map 的规范编码），而 ToBeSign、ToMac 或 Enc_structure 是对零长度 bstr `h''` 计算的。宽松解码能读出 `h'A0'`，但 RFC 9052 要求校验使用收到的原始字节，所以验签和解密失败。这是示例数据与规范冲突。测试断言库拒绝它们，官方向量统计不变。

密码学自测（RFC 8032、RFC 4231、RFC 6979、NIST SP 800-38D）在 `crypto_vectors_test.mbt`。

`aes-gcm-05` 的消息只携带 partial IV。官方 JSON 的密钥没有 Base IV；测试用未发送的完整 IV 反推 Base IV `89F52F65A1C5809300000000`，再按右对齐异或还原 nonce。

## CBOR 编码兼容性与处理案例

生成用确定性编码，解析接受所有合法编码。

本库写出的 COSE 消息、header、COSE_Key 使用 RFC 8949 §4.2.1 确定性编码：整数和长度取最短形式，map 键按长度再按字节序排序，浮点取最短精度。这是推荐写法，不是互操作限制。解析 COSE 消息、header map、COSE_Key、recipient 和 signature 结构时，接受 RFC 8949 允许的全部合法编码。`Sig_structure`、`MAC_structure`、`Enc_structure` 使用收到的 protected bstr 原始字节，也原样使用 `external_aad` 和 payload，不把 protected 重新编码后再验。

嵌套深度上限 64，单个数组、map 或字节串的项数上限 100000。声明的长度大于剩余输入时直接拒绝，不会按声明的长度分配。

| 编码 | 本库行为 | 依据 | 测试 |
| --- | --- | --- | --- |
| 非最短整数、非最短长度前缀 | 接受 | RFC 8949 §3；§4.2.1 只约束确定性编码 | `non-shortest integers and lengths are accepted` |
| 不定长 bstr / tstr，含分块字符串 | 接受。分块本身必须是定长、类型一致 | RFC 8949 §3.2.2、§3.2.3 | `indefinite strings, arrays, and maps are accepted` |
| 不定长 array / map | 接受 | RFC 8949 §3.2.4、§3.2.5 | `indefinite strings, arrays, and maps are accepted`；`noncanonical protected Mac0 verifies and tamper fails` |
| map 键任意顺序 | 接受。生成时才排序 | RFC 8949 §4.2.1、§5.6 | `map key order does not matter` |
| 半精度、单精度、双精度浮点（header 值） | 接受 | RFC 8949 §3.3 | `half, single, and double floats are accepted` |
| 带正确的 COSE 外层 tag，或完全没有 tag | 接受 | RFC 9052 §2 | `COSE tag may be present or absent` |
| 无关 tag 包在正确的 COSE tag 外面 | 接受，剥掉外层 tag | RFC 8949 tag；RFC 9052 §2 | `unrelated tag wrapping the COSE tag is accepted` |
| 用别的 tag 代替 COSE tag，或换成另一种 COSE tag | 拒绝 | RFC 9052 §2。cose-wg `sign-fail-01` 属于这一类 | `wrong COSE tag is rejected` |
| map 重复键 | 拒绝 | RFC 8949 §5.6；RFC 9052 §3 | `duplicate CBOR map key is rejected` |
| protected 与 unprotected 出现同一个 label | 拒绝 | RFC 9052 §3 | `header label in both buckets is rejected` |
| 类型错误（header 不是 map、kty 不是整数） | 拒绝 | RFC 9052 的结构 | `header type error is rejected` |
| 截断、保留的附加信息、非法 UTF-8、尾随字节 | 拒绝 | RFC 8949 §3 | `truncated and huge CBOR is rejected` |
| 超深嵌套、超大长度声明、随机字节 | 拒绝或不接受，不崩溃、不按声明长度分配 | 深度 64，单项 100000 | `deep nesting and huge lengths do not crash`；`random and truncated CBOR does not crash` |
| protected 用非最短整数、键乱序或不定长 map，签名 / MAC / AEAD 覆盖这些原始字节 | 接受并验签或解密 | RFC 9052 §4.4、§5.3、§6.3 | `noncanonical protected Sign1 verifies and tamper fails`；`noncanonical protected Mac0 verifies and tamper fails`；`noncanonical protected Encrypt0 decrypts and tamper fails`；`noncanonical signer protected COSE_Sign verifies` |
| 把 protected 重新编码成确定性形式后仍用原来的签名、MAC 或密文 | 拒绝 | RFC 9052：结构里必须是收到的 bstr | 同上四项里的篡改断言 |
| 改 payload 或签名字节 | 拒绝 | RFC 9052 | `noncanonical protected Sign1 verifies and tamper fails` |
| 本库自己生成的消息 | 确定性编码 | RFC 8949 §4.2.1 | `generated messages stay deterministically encoded` |
| RFC 8949 附录 A 的合法值 | 接受 | RFC 8949 附录 A | `RFC 8949 appendix A well-formed values decode` |
| 非最短或不定长的 COSE_Key | 接受，再编码时改为确定性形式 | RFC 9052 §7；RFC 8949 §4.2.1 | `noncanonical COSE_Key is accepted` |
| cose-wg 六条 pass-01（protected 为 `h'A0'`，校验材料按 `h''` 计算） | 拒绝 | 示例与 RFC 9052 冲突，不是编码形式问题 | `cose-wg examples for supported structures` |

`cmd/noncanonical` 用上面的 Sign1（非最短 tag、非最短数组长度、alg 用 `0x3807`）和 Mac0（protected 为不定长 map `bf0105ff`）做一次可运行的解析和校验。

## 结构

```
cbor_lenient.mbt                    接受合法 CBOR 的解码器
alg.mbt header.mbt structures.mbt   算法、头、Sig/MAC/Enc 结构
key.mbt                             COSE_Key
crypto_ops.mbt                      调用 mooncry 的签名、MAC、AEAD
sign1.mbt sign.mbt mac0.mbt mac.mbt encrypt0.mbt encrypt.mbt
cmd/main cmd/webauthn cmd/multi_sign cmd/encrypt_recipients cmd/noncanonical
testdata/cose-wg                    cose-wg/Examples
scripts/gen_vectors.py              由 JSON 生成 vectors_gen_test.mbt
```

验签路径读取消息里的 protected bstr，原样放进 `Sig_structure` / `MAC_structure` / `Enc_structure`，再交给 mooncry。AES-GCM 的 AAD 是 `Enc_structure` 的 CBOR，不是调用方的 `external_aad` 本身；`external_aad` 嵌在该结构里。

## 功能边界

本期（2026 MoonBit 十一月黑客松）的范围以本节为准，下面三类之外的功能都不在本期计划内。

**本期交付，已实现并有测试**

- 全部六种 COSE 消息结构：COSE_Sign1、COSE_Sign（多名签名者）、COSE_Mac0、COSE_Mac、COSE_Encrypt0、COSE_Encrypt。
- 单层 recipient，密钥分发方式为 direct (-6) 和 A128KW / A192KW / A256KW。
- 签名算法 EdDSA (Ed25519)、ES256；MAC 算法 HMAC 256/64、256/256、384/384、512/512；内容加密算法 A128GCM、A192GCM、A256GCM、ChaCha20/Poly1305、AES-CCM 八个参数组。
- COSE_Key（OKP / EC2 / Symmetric，含 Base IV），以及 partial IV 与 Base IV 的组合。
- 用 cose-wg/Examples 的 123 条向量逐条验证，结果见“测试”一节。

**本期不实现，遇到时明确报 `UnsupportedAlg`**

- ES384、ES512、Ed448：依赖的 mooncry 0.95.0 没有公开 P-384 / P-521 ECDSA 和 Ed448。
- ECDH-ES / ECDH-SS 与 HKDF 密钥派生：mooncry 0.95.0 没有单独的 ECDH 接口。
- AES-CBC-MAC。
- 计数器签名、多层嵌套 recipient。

这些属于暂未完成，依赖库提供相应原语后可以在之后的版本补上，本期不承诺。

**不做**

- CWT、JOSE / JWT：不在本库范围，本库只处理 COSE 消息和 COSE_Key。

## 和 mooncred 的差别

检索时，最接近的已发布包是 [`moonbitstack/mooncred@0.6.7`](https://mooncakes.io/docs/moonbitstack/mooncred) 的 `cose` 子包（Apache-2.0）。它的文档写明覆盖 `COSE_Sign1`、`COSE_Mac0`、`COSE_Encrypt0` 和 CWT，并服务于 JWT / JWK / X.509。

| 能力 | moon-cose | mooncred `cose` |
| --- | --- | --- |
| COSE_Sign1 / Mac0 / Encrypt0 | 有 | 有 |
| 多名签名者的 COSE_Sign | 有 | 文档未列 |
| 带 recipient 的 COSE_Mac、COSE_Encrypt | 有，direct 与 A128/A192/A256KW | 文档未列 |
| COSE_Key（OKP / EC2 / Symmetric，含 Base IV） | 有 | 文档未列 |
| HMAC 256/64、384/384、512/512 | 有 | 未作为独立 COSE 算法表列出 |
| A192GCM、ChaCha20-Poly1305、AES-CCM 八个参数组 | 有 | 文档未列 |
| partial IV 与 Base IV 右对齐异或 | 有 | 文档未列 |
| CWT / JOSE | 无 | 有 |
| ECDH-ES + HKDF、ES384 / ES512 | 无。mooncry 0.95.0 没有公开的 P-384 / P-521 ECDSA，也没有可直接调用的 P-256 ECDH | 不在其 COSE 文档范围内 |

本库不实现 CWT。密码学来自 mooncry。写出消息时的确定性 CBOR 来自 `2515050242/cbor`；读入消息使用仓库里的宽松解码器。

## 来源与许可证

本库 Apache-2.0。来源、许可证和移植范围见 [NOTICE](NOTICE) 与 [docs/source-attribution.md](docs/source-attribution.md)。
