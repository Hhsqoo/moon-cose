# Benchmarks

`cmd/bench` measures COSE operations on the native target. Each group is one JSON line in `raw.jsonl`. A sample is the monotonic time, in microseconds, of one batch. There are 20 samples per group. The batch size is in the JSON. `meta.txt` records the date, kernel, MoonBit toolchain, and the source commit that was measured.

Reproduce the capture:

```sh
moon run --target native cmd/bench
```

The command prints one JSON object per group. `raw.jsonl` is the capture from the commit named in `meta.txt`. `cmd/bench` has not changed since that commit, so those lines are still the record for this tree. A later run will not repeat the same microseconds. The median below is taken from `raw.jsonl`, not from a fresh run.

The median below is the 11th of the 20 sorted batch totals. Per-operation time is that median divided by the batch size. `raw.jsonl` is the source of these figures.

| group | batch | min us | median us | max us | median us/op | samples |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ed25519-sign | 40 | 684950.495 | 701690.814 | 751282.993 | 17542.270 | 20 |
| ed25519-verify | 40 | 594283.180 | 612018.335 | 618588.346 | 15300.458 | 20 |
| ed448-sign | 10 | 556239.851 | 557789.619 | 560417.189 | 55778.962 | 20 |
| ed448-verify | 10 | 462072.815 | 463301.594 | 465860.307 | 46330.159 | 20 |
| es256-sign | 20 | 197634.534 | 198936.303 | 203157.644 | 9946.815 | 20 |
| es256-verify | 20 | 254654.074 | 255907.300 | 258357.700 | 12795.365 | 20 |
| hmac-sha256-mac | 40 | 694.470 | 701.258 | 863.188 | 17.531 | 20 |
| hmac-sha256-verify | 40 | 656.199 | 676.789 | 726.295 | 16.920 | 20 |
| aes-cbc-mac | 40 | 1706.882 | 1745.534 | 1859.297 | 43.638 | 20 |
| aes-cbc-mac-verify | 40 | 1682.155 | 1716.184 | 1821.862 | 42.905 | 20 |
| a128gcm-encrypt | 40 | 7702.623 | 7796.795 | 7932.827 | 194.920 | 20 |
| a128gcm-decrypt | 40 | 7668.859 | 7771.642 | 7999.457 | 194.291 | 20 |
| nested-kw-encrypt | 10 | 2790.520 | 2861.962 | 3025.151 | 286.196 | 20 |
| nested-kw-decrypt | 10 | 9074.703 | 9503.138 | 9788.041 | 950.314 | 20 |
| hkdf-sha256-encrypt | 20 | 4574.617 | 4621.044 | 4757.906 | 231.052 | 20 |
| hkdf-sha256-decrypt | 20 | 4554.002 | 4600.217 | 4915.947 | 230.011 | 20 |
| ecdh-es-x25519-encrypt | 10 | 151971.957 | 153428.707 | 155912.125 | 15342.871 | 20 |
| ecdh-es-x25519-decrypt | 10 | 78543.793 | 81435.557 | 83002.650 | 8143.556 | 20 |
| rsa-oaep-sha256-encrypt | 4 | 2571.307 | 2641.752 | 2749.458 | 660.438 | 20 |
| rsa-oaep-sha256-decrypt | 4 | 33238.604 | 33426.779 | 34344.803 | 8356.695 | 20 |

Ed25519, Ed448, and P-256 are pure MoonBit operations from mooncry 0.95.0, so they are slower than a native C implementation of the same curves. HMAC, AES-CBC-MAC, AES-GCM, HKDF, and AES-KW are in the same library. RSA is a 1024-bit modulus.
