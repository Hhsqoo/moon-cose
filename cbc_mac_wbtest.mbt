///|
/// Raw AES-CBC-MAC against cose-wg intermediates and cryptography 41.0.7.
/// Zero IV. A partial last block is zero-padded; an aligned message is not.
test "AES-CBC-MAC raw tags match cose-wg intermediates" {
  let msg128 = hx(
    "84634D414343A1010E4054546869732069732074686520636F6E74656E742E",
  )
  let key128 = hx("DDDC08972DF9BE62855291A17A1B4CF7")
  let tag128 = aes_cbc_mac(key128, msg128, 16) catch { err => abort("\{err}") }
  assert_true(bytes_eq(tag128, hx("36f5afaf0bab5d43f7b5ffe2d9f01ab8")))
  let short128 = aes_cbc_mac(key128, msg128, 8) catch { err => abort("\{err}") }
  assert_true(bytes_eq(short128, hx("36f5afaf0bab5d43")))
  let msg256 = hx(
    "84634D414343A1010F4054546869732069732074686520636F6E74656E742E",
  )
  let key256 = hx(
    "DDDC08972DF9BE62855291A17A1B4CF7F32AB2CCC0FB84237E55B4280DCA5EA4",
  )
  let tag256 = aes_cbc_mac(key256, msg256, 16) catch { err => abort("\{err}") }
  assert_true(bytes_eq(tag256, hx("bc099bcbdb51af629a20e257d338dfbb")))
  let empty = aes_cbc_mac(key128, b"", 16) catch { err => abort("\{err}") }
  assert_eq(empty, Bytes::make(16, b'\x00'))
  let aligned = aes_cbc_mac(key128, Bytes::make(16, b'\x11'), 16) catch {
    err => abort("\{err}")
  }
  assert_eq(aligned.length(), 16)
  assert_false(bytes_eq(aligned, Bytes::make(16, b'\x00')))
}
