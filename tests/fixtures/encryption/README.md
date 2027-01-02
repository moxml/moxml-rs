# moxml-ruby XML Encryption interop fixtures

Generated with moxml-ruby's `Moxml::Encryption` (Ruby 4.1 / OpenSSL 4.1)
for the Rust XML Encryption 1.1 test suite
(`tests/xml_encryption_interop.rs`):

- `ruby-sym-aes256-gcm.*` — direct CEK AES-256-GCM (`key.hex`).
- `ruby-sym-aes128-cbc.*` — direct CEK AES-128-CBC (`key.hex`).
- `ruby-ecdh-p256.*`, `ruby-ecdh-p384.*`, `ruby-ecdh-p521.*` —
  ECDH-ES + ConcatKDF + AES-256 KeyWrap to EC recipient keys
  (`key.pem`, `plaintext.txt`).
- `ruby-ecdh-custom-kdf.*` — ECDH-ES with `kw-aes128`, `aes128-gcm` and
  explicit ConcatKDF `AlgorithmID`/`PartyUInfo`/`PartyVInfo`/`SuppPubInfo`
  parameters.
- `ruby-rsa-oaep-label.*` — RSA-OAEP with SHA-256, MGF1-SHA-256 and an
  `OAEPparams` label.

All private keys and ciphertexts are test material only.
