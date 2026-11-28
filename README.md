# moon-cose

[English] COSE (RFC 9052 / RFC 9053) signing and encryption for MoonBit. Generated messages use RFC 8949 deterministic CBOR. Parsing accepts every well-formed CBOR encoding.

MoonBit 上的 COSE 签名与加密库。除 `COSE_Sign1`、`COSE_Mac0`、`COSE_Encrypt0` 外，还实现多名签名者的 `COSE_Sign`，以及带 direct / AES Key Wrap recipient 的 `COSE_Mac` 和 `COSE_Encrypt`，recipient 可以多层嵌套。密码学调用 [mooncry](https://github.com/cc06b/mooncry)。生成消息时用 [2515050242/cbor](https://github.com/2515050242/moonbit-cbor-RFC-8949-CBOR-Concise-Binary-Object-Representation) 做 RFC 8949 §4.2.1 确定性编码；解析接受所有合法 CBOR 编码。生成用确定性编码，解析接受所有合法编码。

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

示例都使用已经实现的算法：

```sh
moon run --target native cmd/webauthn
moon run --target native cmd/multi_sign
moon run --target native cmd/encrypt_recipients
moon run --target native cmd/noncanonical
moon run --target native cmd/nested
moon run --target native cmd/agreement
```

`cmd/webauthn` 把 ES256 和 EdDSA 公钥编成 COSE_Key，再验对应的 Sign1。`cmd/multi_sign` 用 EdDSA 和 ES256 两个签名者签同一段负载。`cmd/encrypt_recipients` 用两把 A128KW 密钥包装同一把内容密钥，并分别解密。`cmd/noncanonical` 解析并验一条非规范编码的 COSE_Sign1 和一条不定长 protected 的 COSE_Mac0。`cmd/nested` 构造三层 AES-KW，外加一条 direct 分支，分别解密，并验一条三层 COSE_Mac。`cmd/agreement` 用 direct+HKDF-SHA-256 和 ECDH-ES+HKDF-256（X25519）各做一次 Encrypt 往返。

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

算法名单在下一节。这里只列类型和入口。

| 类型 | 作用 |
| --- | --- |
| `Header` / `Protected` | 未保护头图，以及 bstr 包裹的受保护头。验签、MAC 和 AEAD 使用原始 protected 字节，不重新编码。 |
| `CoseAlg` | 下一节列出的算法。其它 int / text 可以解码，真正使用时返回 `UnsupportedAlg`。 |
| `CoseKey` | `Okp`、`Ec2`、`Rsa`、`Sym`。`encode` / `decode` 读写 COSE_Key。 |
| `Sign1` | `sign`、`encode`、`decode`、`verify`。标签 18，也接受无标签数组。签名算法必须写在 protected 头里。 |
| `Sign` | 多名签名者。`verify_signer` 按序号验签。标签 98。每个签名者的 alg 同样必须在自己的 protected 头里。 |
| `Mac0` | 无 recipient 的 MAC。标签 17。 |
| `Mac` | 带 recipient 的 MAC。`mac`、`verify`、`verify_with`。标签 97。 |
| `Encrypt0` | 无 recipient 的 AEAD。密文是 `ciphertext \|\| tag`。标签 16。partial IV 与这把密钥的 Base IV 右对齐异或。 |
| `Encrypt` | 带 recipient 的 AEAD。`encrypt`、`decrypt`、`decrypt_with`。标签 96。`cek` 是内容密钥字节。partial IV 使用密钥字节等于 `cek` 的 direct recipient 上的 Base IV。 |
| `Recipient` / `RecipientInput` | 一层 COSE_recipient。构造时用 `RecipientInput`；叶子的 `recipients` 为空。alg 可以在 protected 或 unprotected。direct 和 AES-KW 的 protected map 必须为空，所以它们的 alg 在 unprotected。 |
| `sig_structure` / `mac_structure` / `enc_structure` | RFC 9052 的待签名、待 MAC、AEAD AAD 字节串。`sig_structure` 接受 `"CounterSignature"` 只是拼出字节，不签名也不验签。 |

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
| COSE_Sign1 | EdDSA (Ed25519 crv 6、Ed448 crv 7, -8)、ES256 (-7) | 18 |
| COSE_Sign | 同上，可多名签名者 | 98 |
| COSE_Mac0 / COSE_Mac | HMAC 256/64 (4)、256/256 (5)、384/384 (6)、512/512 (7)；AES-CBC-MAC 128/64 (14)、256/64 (15)、128/128 (25)、256/128 (26) | 17 / 97 |
| COSE_Encrypt0 / COSE_Encrypt | A128GCM (1)、A192GCM (2)、A256GCM (3)、ChaCha20/Poly1305 (24)、AES-CCM 八个参数组 (10–13、30–33) | 16 / 96 |
| recipient | direct (-6)、direct+HKDF-SHA-256/512 (-10/-11)、direct+HKDF-AES-128/256 (-12/-13)、A128/192/256KW (-3/-4/-5)、ECDH-ES/SS+HKDF-256/512 (-25..-28)、ECDH-ES/SS+A128/192/256KW (-29..-34)、RSAES-OAEP SHA-1/256/512 (-40/-41/-42) | 无 |
| COSE_Key | OKP (kty 1, X25519 crv 4、X448 crv 5、Ed25519 crv 6、Ed448 crv 7)、EC2 (kty 2, P-256 crv 1)、RSA (kty 3)、Symmetric (kty 4)，含 Base IV | 无 |

头 label：alg (1)、crit (2)、content type (3)、kid (4)、IV (5)、partial IV (6)，以及 KDF / ECDH 参数 salt (-20)、PartyU/PartyV (-21..-26)、ephemeral key (-1)、static key (-2)、static key id (-3)。`crit` 必须在 protected 桶里，它点名的 label 也必须出现在 protected 桶里（RFC 9052 §3.1）。`crit` 里出现上面这组以外的 label 会拒绝。同一层不能同时带 IV 和 partial IV。label 7、9、11、12 是计数器签名参数，出现就拒绝，见功能边界。创建空 protected 头时编码为零长度 bstr（`h''`）；解码同时接受 `h''` 和 `h'a0'`。

ES256 签名是 RFC 9053 的 64 字节 `r || s`。本库签名使用 mooncry 的 RFC 6979 确定性 k；验签接受任意合法的 `r || s`，包括示例里的非确定性签名。

## 测试

`moon test --target native --deny-warn` 当前 80 项全部通过。其中一项遍历 123 条 cose-wg 向量。多层 recipient 的密码学对照不是这 123 条，见下一节。

| 目录 | 执行 | 验签/解密通过 | 失败向量被拒绝 | 不支持的算法被拒绝 | 与规范不一致的示例被拒绝 |
| --- | ---: | ---: | ---: | ---: | ---: |
| sign1-tests | 9 | 2 | 4 | 2 | 1 |
| sign-tests | 10 | 3 | 4 | 2 | 1 |
| eddsa-examples | 4 | 4 | 0 | 0 | 0 |
| ecdsa-examples | 8 | 2 | 0 | 6 | 0 |
| mac0-tests | 10 | 3 | 4 | 2 | 1 |
| mac-tests | 10 | 3 | 4 | 2 | 1 |
| hmac-examples | 10 | 8 | 2 | 0 | 0 |
| encrypted-tests | 10 | 3 | 4 | 2 | 1 |
| enveloped-tests | 10 | 3 | 4 | 2 | 1 |
| aes-gcm-examples | 9 | 7 | 2 | 0 | 0 |
| aes-ccm-examples | 16 | 16 | 0 | 0 | 0 |
| aes-wrap-examples | 15 | 15 | 0 | 0 | 0 |
| chacha-poly-examples | 2 | 2 | 0 | 0 | 0 |
| 合计 | 123 | 71 | 28 | 18 | 6 |

六条「与规范不一致」的示例是 `sign1-tests/sign-pass-01`、`sign-tests/sign-pass-01`、`mac0-tests/mac-pass-01`、`mac-tests/mac-pass-01`、`encrypted-tests/enc-pass-01`、`enveloped-tests/env-pass-01`。重新检查后仍然拒绝，原因不是编码形式。这六条的 protected 桶是 `h'A0'`（空 map 的规范编码），而 ToBeSign、ToMac 或 Enc_structure 是对零长度 bstr `h''` 计算的。宽松解码能读出 `h'A0'`，但 RFC 9052 要求校验使用收到的原始字节，所以验签和解密失败。这是示例数据与规范冲突。测试断言库拒绝它们。

`eddsa-examples` 的 `eddsa-02` 与 `eddsa-sig-02` 是 Ed448。实现 Ed448 之后它们从「不支持」改为通过。`aes-wrap-examples` 里六条 AES-CBC-MAC（`aes-wrap-128/192/256-01` 和 `-02`）同样从「不支持」改为通过。其余 115 条的期望分类没有改。

密码学自测在 `crypto_vectors_test.mbt`、`ed448_test.mbt` 和 `kdf_wbtest.mbt`：RFC 8032 Ed25519 / Ed448、RFC 4231、RFC 6979、RFC 5869 HKDF-SHA-256 用例 1、RFC 7748 X25519、NIST SP 800-38D。direct+HKDF、ECDH 和 RSAES-OAEP 的期望字节来自 Python `cryptography` 41.0.7；AES-CBC-MAC 的完整标签与同一版本的 AES-CBC 一致。固定种子的 RSAES-OAEP 密文另有一份独立的 SHA-256 / MGF1 填充实现对照。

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
| `crit` 不在 protected 桶，或点名的 label 不在 protected 桶 | 拒绝 | RFC 9052 §3.1 | `crit must be protected and must name a protected label` |
| 同一层同时有 IV 和 partial IV | 拒绝 | RFC 9052 §3.1 | `IV and partial IV cannot share a layer` |
| 头 label 7、9、11、12（计数器签名） | 拒绝。其它未知且非关键的 label 仍保留 | RFC 9052 §3.1；RFC 9338 未实现 | `countersignature labels are rejected and other unknown labels are kept` |
| cose-wg 六条 pass-01（protected 为 `h'A0'`，校验材料按 `h''` 计算） | 拒绝 | 示例与 RFC 9052 冲突，不是编码形式问题 | `cose-wg examples for supported structures` |

`cmd/noncanonical` 用上面的 Sign1（非最短 tag、非最短数组长度、alg 用 `0x3807`）和 Mac0（protected 为不定长 map `bf0105ff`）做一次可运行的解析和校验。

## 完整标准兼容目标与多层接收方处理方案

目标分两层，不能混成“已实现全部 COSE 标准”。

RFC 9052 规定的顶层消息是 COSE_Sign、COSE_Sign1、COSE_Encrypt、COSE_Encrypt0、COSE_Mac、COSE_Mac0（§2 的 CDDL）。计数器签名不在这份清单里：RFC 9052 引言写明，推进到 Internet Standard 时已把计数器签名从本文删除，放到另行发表的文档。该文档是 RFC 9338，它更新 RFC 9052，并定义 CounterSignatureV2。因此未实现计数器签名，不等于 RFC 9052 的消息结构不完整。

RFC 9053 是算法注册和用法，不是“实现了 COSE 就必须实现表里每一种算法”。本库交付的是下面点名的算法。表外算法返回 `UnsupportedAlg`，这不改变上面的结构处理目标。

多层接收方按下面的规则处理：

1. COSE_recipient 是三元或四元数组。没有第四元就是叶子；第四元是至少一个子 recipient。嵌套深度上限 8，节点上限 32。构造和解析用同一预算，所有分支加在一起计算。
2. 解密或验 MAC 时从内向外。子层的输出是本层的 KEK，本层再用自己的 ciphertext 解出上一层的密钥。最外层解出的才是 CEK 或 MAC 密钥。
3. direct 的 `recipients` 必须缺省（RFC 9052 §8.5.1），所以它只能是叶子。ciphertext 必须是零长度 bstr。识别出的对称密钥就是上一层的密钥。
4. “direct 必须是消息上的唯一模式”指的是分发内容密钥的那一层（RFC 9052 §8.5.1）。AES-KW 的 `recipients` 可以存在（§8.5.2）。因此顶层可以是两个 AES-KW 分支，其中一个分支的唯一子接收方是 direct：direct 不是顶层的同级，也没有自己的子层。同一个 recipients 数组里不能既有 direct 又有 AES-KW，因为那一把密钥不能既是预共享密钥本身，又是被另一把密钥包住的随机密钥。
5. direct 和 AES-KW 的 protected map 必须为空（RFC 9052 §5.4、§8.5.1、§8.5.2，RFC 9053 §6.1.1、§6.2.1）。空 map 的两种编码都接受：零长度 bstr `h''`，以及 bstr 里的 `h'a0'`（RFC 9052 §3：接收方必须两者都接受；发送方 SHOULD 用 `h''`）。收到的原始 bstr 会原样保留，不会重写成另一种空 map。map 里若有参数则拒绝。
6. 叶子上的 AES-KW 用 kid 选中的预共享密钥解包。有子 recipient 时，KEK 只来自子层。同一层解开多把候选密钥时，内容认证失败的候选不会挡住下一把。
7. 内容加密的 AAD 仍是 body 的 Enc_structure，使用 body protected 的原始字节。AES-KW 本身不带 AAD。

cose-wg/Examples 里没有三层、且只用本库已实现算法的嵌套 recipient 向量。对照向量由 `scripts/nested_vectors.py` 生成，密码学来自 Python `cryptography` 41.0.7（Apache-2.0 或 BSD-3-Clause）的 AES-KW（RFC 3394）、AES-GCM 和标准库 HMAC-SHA-256，CBOR 按最短确定性形式手写。测试比对的是这组独立字节，不是本库自己加密再自己解密的结果。本库用同一组密钥重新构造时，字节与该脚本一致。

## 结构

```
cbor_lenient.mbt                    接受合法 CBOR 的解码器
alg.mbt header.mbt structures.mbt   算法、头、Sig/MAC/Enc 结构
key.mbt                             COSE_Key
crypto_ops.mbt                      调用 mooncry 的签名、MAC、AEAD
kdf.mbt                             HKDF 上下文、X25519/X448、AES-CBC-MAC 扩展
recipient.mbt                       direct、HKDF、AES-KW、ECDH、RSAES-OAEP
sign1.mbt sign.mbt mac0.mbt mac.mbt encrypt0.mbt encrypt.mbt
cmd/main cmd/webauthn cmd/multi_sign cmd/encrypt_recipients
cmd/noncanonical cmd/nested cmd/agreement cmd/bench
testdata/cose-wg                    cose-wg/Examples
scripts/gen_vectors.py              由 JSON 生成 vectors_gen_test.mbt
scripts/nested_vectors.py           独立生成多层 recipient 对照字节
scripts/kdf_oracle.py               HKDF / X25519 / X448 的独立期望
bench/                              已测量的原生耗时
```

验签路径读取消息里的 protected bstr，原样放进 `Sig_structure` / `MAC_structure` / `Enc_structure`，再交给 mooncry。AES-GCM 的 AAD 是 `Enc_structure` 的 CBOR，不是调用方的 `external_aad` 本身；`external_aad` 嵌在该结构里。

## 功能边界

**当前交付，已实现并有测试**

- 六种 COSE 消息：COSE_Sign1、COSE_Sign、COSE_Mac0、COSE_Mac、COSE_Encrypt0、COSE_Encrypt。
- 递归 COSE_recipient，深度最多 8 层、节点最多 32 个。direct (-6) 与 A128KW / A192KW / A256KW 可以按上一节的规则组成多层和多分支。单层 recipient 仍可用。
- 签名 EdDSA (Ed25519 与 Ed448)、ES256。MAC 为 HMAC 256/64、256/256、384/384、512/512，以及 AES-CBC-MAC 的四个参数组。内容加密为 A128GCM、A192GCM、A256GCM、ChaCha20/Poly1305、AES-CCM 的八个参数组。
- recipient：direct、direct+HKDF（SHA-256、SHA-512、AES-128、AES-256）、A128/192/256KW、ECDH-ES/SS+HKDF-256/512、ECDH-ES/SS+A128/192/256KW（曲线只含 X25519 与 X448）、RSAES-OAEP（SHA-1、SHA-256、SHA-512，空 label）。AES-KW 仍可嵌套。direct、HKDF、ECDH 和 RSAES-OAEP 是叶子。OAEP 的模数必须装得下 `2 * hashLen + 2` 再加内容密钥；1024 位模数不能做 SHA-512。
- COSE_Key（OKP / EC2 / RSA / Symmetric，含 Base IV），以及 partial IV 与 Base IV 的组合。
- cose-wg/Examples 的 123 条向量，统计见“测试”一节。多层 AES-KW / direct、HKDF、ECDH 和 RSAES-OAEP 另有 `cryptography` 41.0.7 对照。原生耗时见 `bench/`。

**尚未实现**

这些遇到时会拒绝，不能把它们说成已经兼容。

- RFC 9338 的计数器签名，以及 RFC 8152 里已被它标为弃用的 CounterSignature / CounterSignature0。这不属于 RFC 9052 的六种顶层消息，本库也不验这些签名。头 label 7、9、11、12 一旦出现就拒绝：label 7 在 RFC 9052 §3.1 里不能当成普通未知头忽略。拒绝不是计数器签名的实现。
- ES384、ES512。mooncry 0.95.0 没有公开的 P-384 / P-521 ECDSA。Ed448 已实现。
- P-256、P-384、P-521 上的 ECDH。mooncry 0.95.0 没有单独的 NIST 曲线 ECDH 接口。X25519 与 X448 的 ECDH-ES/SS 已实现。
- COSE_KDF_Context 的 SuppPubInfo.other 和 SuppPrivInfo。上下文目前只带算法、PartyU、PartyV、密钥位数和 recipient 的 protected bstr。
- RSA 的 CRT 参数会保存，但 OAEP 只用 `n` 和 `d`，不要求两素数私钥带齐 p、q、dP、dQ、qInv。
- RFC 9053 里上面没有点名的算法。本库不承诺实现该文档的全部算法表。

**不做**

- CWT、JOSE / JWT。本库只处理 COSE 消息和 COSE_Key。

## 和 mooncred 的差别

检索时，最接近的已发布包是 [`moonbitstack/mooncred@0.6.7`](https://mooncakes.io/docs/moonbitstack/mooncred) 的 `cose` 子包（Apache-2.0）。它的文档写明覆盖 `COSE_Sign1`、`COSE_Mac0`、`COSE_Encrypt0` 和 CWT，并服务于 JWT / JWK / X.509。

| 能力 | moon-cose | mooncred `cose` |
| --- | --- | --- |
| COSE_Sign1 / Mac0 / Encrypt0 | 有 | 有 |
| 多名签名者的 COSE_Sign | 有 | 文档未列 |
| 带 recipient 的 COSE_Mac、COSE_Encrypt | 有。direct、HKDF、AES-KW（可多层）、X25519/X448 ECDH、RSAES-OAEP | 文档未列 |
| COSE_Key（OKP / EC2 / RSA / Symmetric，含 Base IV） | 有 | 文档未列 |
| HMAC 256/64、384/384、512/512 | 有 | 未作为独立 COSE 算法表列出 |
| A192GCM、ChaCha20-Poly1305、AES-CCM 八个参数组 | 有 | 文档未列 |
| partial IV 与 Base IV 右对齐异或 | 有 | 文档未列 |
| CWT / JOSE | 无 | 有 |
| Ed448、AES-CBC-MAC、direct+HKDF、X25519/X448 ECDH、RSAES-OAEP | 有 | 不在其 COSE 文档范围内 |
| ES384 / ES512、P-256 ECDH | 无。mooncry 0.95.0 没有公开的 P-384 / P-521 ECDSA，也没有可直接调用的 P-256 ECDH | 不在其 COSE 文档范围内 |

本库不实现 CWT。密码学来自 mooncry。写出消息时的确定性 CBOR 来自 `2515050242/cbor`；读入消息使用仓库里的宽松解码器。

## 来源与许可证

本库 Apache-2.0。来源、许可证和移植范围见 [NOTICE](NOTICE) 与 [docs/source-attribution.md](docs/source-attribution.md)。
