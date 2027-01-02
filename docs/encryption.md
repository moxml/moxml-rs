# XML Encryption 1.1 (`moxml::encryption`)

The Rust face of moxml-ruby's `Moxml::Encryption` (W3C XML Encryption
1.1, `xenc-schema.xsd` + `xenc-schema-11.xsd`, and the direct ML-KEM
profile from `draft-eastlake-rfc9231bis-xmlsec-uris-12`). Native targets
only and behind the non-default `crypto` Cargo feature
(`--features crypto`), which raises the MSRV to Rust 1.87 (`rsa` 0.10,
`ml-dsa`, `slh-dsa`); `moxml::encryption` is omitted from default-feature
builds, so the default Rust 1.85 build compiles without the crypto stack.

## Dependencies (owner-approved in `moxml/moxml-rs#137`)

| Crate | Use |
|---|---|
| `aes` 0.9 | AES block cipher (AES-CBC mode, RFC 3394 key wrap) |
| `aes-gcm` 0.11 | AES-128/192/256-GCM content encryption |
| `cbc` 0.2 | AES-CBC mode |
| `ml-kem` 0.3 (`pkcs8` feature) | ML-KEM-512/768/1024 direct key transport |
| `getrandom` 0.4 | OS randomness for the convenience entry points |
| `p256`/`p384`/`p521` 0.13 (`ecdh` feature) | ECDH-ES key agreement |
| existing `rsa` 0.10 | RSA-OAEP and RSAES-PKCS1-v1_5 key transport |

All of these crates are optional target dependencies enabled by the
non-default `crypto` feature (alongside the existing signature stack);
no new dependency is built for wasm32 or for default-feature builds.
`resolver = "3"` selects MSRV-compatible versions where available
(for example `aes` 0.9.2 and `ml-kem` 0.3.3); the `crypto` feature
itself raises the MSRV to 1.87 because of `rsa` 0.10, `ml-dsa` and
`slh-dsa`.

## Scope

- **Model** (`moxml::encryption::model`, re-exported at the module root):
  `EncryptedType`, `EncryptedData`, `EncryptedKey`, `EncryptionMethod`,
  `CipherReference`, `KeyInfo` (reusing `moxml::signature::{KeyValue,
  X509Data}`), `ReferenceList`, `AgreementMethod`,
  `KeyDerivationMethod`, `ConcatKdfParams`.
- **Parser** (`parse`, `parse_document`, `parse_element`,
  `parse_encrypted_key`, `parse_encrypted_key_document`,
  `parse_encrypted_key_element`, `locate`): parses `xenc:EncryptedData`
  and `xenc:EncryptedKey` XML by namespace URI regardless of prefix or
  default namespace; decodes base64 `CipherValue`/`OAEPparams`/`KA-Nonce`;
  handles `CipherReference` transforms, `ds:KeyInfo` children including
  nested `xenc:EncryptedKey`/`xenc:AgreementMethod` and raw unknown
  elements, `ReferenceList`, `AgreementMethod`/`ConcatKDFParams`.
- **Serializer** (`serialize_data`, `serialize_key`, `to_xml_data`,
  `to_xml_key`, `build_data_element`, `build_key_element`) and the
  generic facade (`EncryptionModel`, `serialize`, `to_xml`) mirror
  moxml-ruby's element shapes and attributes (`enc:EncryptedData`,
  `enc:EncryptedKey` with `Recipient`, `ReferenceList`,
  `CarriedKeyName`, `enc:EncryptionMethod` with
  `KeySize`/`OAEPparams`/`ds:DigestMethod`/`xenc11:MGF`,
  `enc:CipherData`/`CipherValue`/`CipherReference`/`Transforms`,
  `ds:KeyInfo`, `xenc:AgreementMethod`, `xenc11:KeyDerivationMethod`,
  `xenc11:ConcatKDFParams`).
- **Algorithm URI table** matching moxml-ruby: constants for AES-GCM/CBC,
  RSA-OAEP (both identifiers), RSA-1.5, ECDH-ES/ConcatKDF/AES-KW, ML-KEM
  (draft -12), MGF1 and SHA-1/2/3 URIs, `alias_uri`, `algorithm_uri`
  (short names, underscore→hyphen fallback, full URI/`urn:` passthrough,
  typed unknown-algorithm error), `is_content_cipher_uri`.
- **Content ciphers** (`algorithms::aes_gcm`, `algorithms::aes_cbc`, plus
  the `EncryptedData` facade):
  - AES-128/192/256-GCM (`xmlenc11#aes{128,192,256}-gcm`): wire format
    96-bit IV || ciphertext || 128-bit GCM tag; no padding; tag
    authentication failures are typed `Decryption` errors.
  - AES-128/192/256-CBC (`xmlenc#aes{128,192,256}-cbc`): wire format
    128-bit IV || ciphertext; XML Encryption 1.1 §5.2.1 padding (`N-1`
    arbitrary octets followed by the octet `N`, 1..=16; random padding
    bytes from the RNG). Decryption strips by the final octet and rejects
    zero/out-of-range padding.
  - `encrypt_content`/`encrypt_content_with_rng`/`decrypt_content` accept
    any URI or alias.
- **Key transport / key agreement**:
  - **RSA-OAEP** (`rsa-oaep-mgf1p` and `rsa-oaep`): `ds:DigestMethod`
    (SHA-1/224/256/384/512, SHA3-256/512), `xenc11:MGF`
    (MGF1-SHA1/224/256/384/512; fixed SHA-1 for `rsa-oaep-mgf1p`),
    `xenc:OAEPparams` label, empty/default label.
  - **RSAES-PKCS1-v1_5** (`rsa-1_5`).
  - **AES KeyWrap** (RFC 3394) for `kw-aes128`/`kw-aes192`/`kw-aes256`
    (`algorithms::aes_key_wrap::{wrap, unwrap}` over raw KEK bytes, and
    `wrap_key`/`unwrap_key` with a raw `Key::Hmac` KEK).
  - **ECDH-ES** (`ECDH-ES` + `ConcatKDF` + AES KeyWrap) over P-256,
    P-384 and P-521 (`algorithms::ecdh_es::{derive_as_originator,
    derive_as_recipient}`, `algorithms::concat_kdf::{derive,
    other_info_bytes, encode_attribute}`). Generates the ephemeral key
    pair, `xenc:AgreementMethod` with `xenc11:ConcatKDFParams` defaults
    (`AlgorithmID="00"`, empty party infos, `SuppPubInfo` encoding the
    KEK bit length, SHA-256 digest), `xenc:OriginatorKeyInfo` carrying
    `dsig11:ECKeyValue` (uncompressed point), optional
    `xenc:RecipientKeyInfo`, and wraps the CEK with the KeyWrap
    algorithm (explicit `key_wrap`, or by CEK size).
  - **Direct ML-KEM** (`ml-kem-512`/`ml-kem-768`/`ml-kem-1024`): the
    KEM ciphertext is the `EncryptedKey/CipherValue` and the 32-byte
    shared secret is the CEK (no separately wrapped key). Keys are
    `MlKemParam`-tagged `Key::MlKem` values; `Key::from_pem`,
    `Key::from_spki_der`, `Key::ml_kem_private_der` and
    `Key::ml_kem_public_der` recognize PKCS#8/SPKI DER and PEM.
    `algorithms::ml_kem` exposes `encapsulate`, deterministic
    `encapsulate_deterministic` (FIPS 203 `m` coins),
    `decapsulate`, `keypair_from_seed` / `keypair_from_rng`,
    `uri_for_key` / `param_for_key`.
- **EncryptedData facade** (matching `Moxml::Encryption`):
  - `encrypt` / `encrypt_with_rng` with `EncryptOptions`
    (`algorithm`, `content_key`, `encryption_key`, `key_algorithm`,
    `key_wrap`, `digest_method`, `mgf_algorithm`, `oaep_params`,
    `key_derivation`, `concat_kdf_params`, `algorithm_id`,
    `party_u_info`, `party_v_info`, `supp_pub_info`, `supp_priv_info`,
    `recipient_key_info`, `encrypted_key_id`, `recipient`,
    `carried_key_name`, `reference_list`, `id`, `type_uri`, `mime_type`,
    `encoding`, `key_info`, `key_size`, `cipher_reference`,
    `cipher_reference_uri`, `cipher_reference_transforms`,
    `on_ciphertext`). Generates a random CEK when no `content_key` is
    supplied, wraps/encapsulates it, sets `Type`/`MimeType`/`Encoding`,
    validates `KeySize`, merges generated and caller `KeyInfo`, and
    either stores `CipherValue` or writes a `CipherReference` (calling
    `on_ciphertext` with the ciphertext).
  - `decrypt` / `decrypt_document` / `decrypt_model` with
    `DecryptOptions` (`content_key`, `key` — including raw `Key::Hmac`
    as a direct CEK — `key_map`, `cipher_reference_resolver`). Resolves
    the CEK from the direct key, by trying the `EncryptedKey` list, or
    from `key_map` by KeyName / RecipientKeyInfo KeyName / Recipient /
    CarriedKeyName (with moxml-ruby's single-entry fallback).
  - `decrypt_key` / `decrypt_key_model` / `decrypt_key_document` /
    `decrypt_key_with_map` / `decrypt_key_model_with_map` recover the
    CEK from an `xenc:EncryptedKey` (RSA, ECDH-ES agreement or ML-KEM
    decapsulation).
  - `wrap_key` / `wrap_key_with_rng` / `unwrap_key` /
    `encrypt_key` / `encrypt_key_with_rng` /
    `encrypt_key_with_options` / `encrypt_key_with_options_rng`.
- **CipherReference**: encryption writes a `CipherReference` (with
  optional `ds:Transform` list) and hands the ciphertext to
  `on_ciphertext`; decryption dereferences through the caller-supplied
  `cipher_reference_resolver` closure (`Fn(&str) -> Option<Vec<u8>>`).
  The library never performs network access: no resolver returns a
  typed `EncryptionError::CipherReference`; an unsupported transform
  returns `EncryptionError::Unsupported`. The `base64` transform and
  the six C14N transforms are applied in order.
- **In-place element encryption/decryption**:
  - `encrypt_element` / `encrypt_element_with_rng`: the plaintext is the
    inclusive C14N 1.0 serialization of the element (retaining inherited
    namespace bindings), the default `Type` is `ENC_ELEMENT_TYPE`, and
    the element (or document root) is replaced in place by the generated
    `xenc:EncryptedData`.
  - `decrypt_element`: replaces the `EncryptedData` with the parsed
    plaintext element (or new document root) and returns
    `DecryptedElement::Element(NodeId)`; for `Type=Content` it replaces
    the element with a text node and returns
    `DecryptedElement::Content(Vec<u8>)` (root content is refused).
- **Deterministic RNG APIs**: every encryption entry point has a
  `*_with_rng` sibling accepting any `rsa::rand_core::TryCryptoRng`
  (the `rand_core` 0.10 trait shared by `rsa` and `ml-kem`).
  `algorithms::aes_gcm::encrypt_with_iv`,
  `algorithms::aes_cbc::encrypt_with_iv` /
  `encrypt_with_iv_and_padding` and
  `algorithms::ml_kem::encapsulate_deterministic` provide explicit
  known-answer hooks.
- **Errors**: `EncryptionError::{UnknownAlgorithm { category, uri },
  Encryption, Decryption, Key, CipherReference, Unsupported, Malformed,
  Document}` — subclasses of moxml-ruby's error hierarchy map to typed
  reasons (`DecryptionError` → `Decryption`, `EncryptionKeyError` →
  `Key`, `CipherReferenceError` → `CipherReference`).

## Example

```rust
use moxml::document::Document;
use moxml::encryption::{
    decrypt, decrypt_element, encrypt, encrypt_element, to_xml_data, DecryptedElement,
    DecryptOptions, EncryptOptions, EncryptedData,
};
use moxml::signature::Key;

// Direct CEK content encryption (default aes256-gcm).
let cek = [0x42u8; 32];
let model: EncryptedData = encrypt(
    b"confidential payload",
    &EncryptOptions::new().content_key(cek.to_vec()),
)?;
let xml = to_xml_data(&model)?;
let plaintext = decrypt(&xml, &DecryptOptions::default().content_key(cek.to_vec()))?;
assert_eq!(plaintext, b"confidential payload");

// RSA key transport (rsa-oaep-mgf1p default) with a generated CEK.
let model = encrypt(
    b"rsa payload",
    &EncryptOptions::new().encryption_key(rsa_public_key),
)?;
let plaintext = decrypt(&to_xml_data(&model)?, &DecryptOptions::default().key(rsa_private_key))?;

// ECDH-ES + ConcatKDF + AES-256 KeyWrap to an EC recipient key.
let model = encrypt(
    b"ecdh payload",
    &EncryptOptions::new().encryption_key(ec_recipient_public),
)?;
let plaintext = decrypt(&to_xml_data(&model)?, &DecryptOptions::default().key(ec_recipient_private))?;

// Direct ML-KEM-768 key transport.
let ml_kem_key = Key::from_pem(ml_kem_private_pem)?;
let model = encrypt(b"post-quantum payload", &EncryptOptions::new().encryption_key(ml_kem_key))?;

// Element encryption in place (inclusive C14N 1.0 plaintext).
let mut doc = Document::parse(b"<doc><secret>Hello</secret></doc>")?;
let secret = find_element(&doc, "secret"); // NodeId of <secret>
let model = encrypt_element(&mut doc, secret, &EncryptOptions::new().content_key(cek.to_vec()))?;
let encrypted = find_element(&doc, "EncryptedData"); // NodeId of xenc:EncryptedData
match decrypt_element(&mut doc, encrypted, &DecryptOptions::default().content_key(cek.to_vec()))? {
    DecryptedElement::Element(node) => assert_eq!(doc.descendant_text(node)?, "Hello"),
    DecryptedElement::Content(_) => unreachable!(),
}

// CipherReference (caller-resolved, no network).
let stored = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
let sink = stored.clone();
let model = encrypt(
    b"external payload",
    &EncryptOptions::new()
        .content_key(cek.to_vec())
        .cipher_reference_uri("https://example.com/cipher.bin")
        .on_ciphertext(move |bytes| *sink.lock().unwrap() = bytes.to_vec()),
)?;
let bytes = stored.lock().unwrap().clone();
let resolver = move |uri: &str| (uri == "https://example.com/cipher.bin").then(|| bytes.clone());
let plaintext = decrypt(
    &to_xml_data(&model)?,
    &DecryptOptions::default()
        .content_key(cek.to_vec())
        .cipher_reference_resolver(&resolver),
)?;
```

## Security notes

- **CipherReference**: no network or filesystem fetch. Callers decide
  how to resolve URIs; missing resolvers/entries surface as
  `EncryptionError::CipherReference`. Only the `base64` and C14N
  transforms are accepted; anything else fails with `Unsupported`.
- **RSAES-PKCS1-v1_5 decryption** uses `rsa` 0.10's implicit rejection
  (RFC 8017 §7.2 / draft-irtf-cfrg-rsa-guidance): a wrong key returns a
  deterministic synthetic plaintext rather than a padding error, so the
  enclosing content cipher must authenticate the unwrapped key
  (moxml-ruby's OpenSSL path raises `DecryptionError` instead).
- **AES-CBC** is unauthenticated; pair it with an integrity mechanism
  (for example an enclosing XML Signature) as with any CBC use.
  Padding is validated only through the final length octet per XML
  Encryption 1.1 §5.2.1; invalid lengths/zero counts are rejected.
- **ECDH-ES** generates a fresh ephemeral key per encryption from the
  RNG; decryption requires the recipient's private key and rejects curve
  mismatches/public-only keys.
- **ML-KEM** is a direct key transport: the 32-byte shared secret (which
  is also the CEK) is never wrapped; explicit `content_key` is refused.
  Decapsulation follows FIPS 203 implicit rejection, so a tampered KEM
  ciphertext yields a different shared secret and fails content
  authentication.
- **RNG**: the convenience entry points use `getrandom` (OS RNG);
  deterministic `*_with_rng` APIs are intended for tests and callers
  that manage their own CSPRNG.

## Parity notes vs moxml-ruby

- Same XML shapes, algorithm URIs/aliases, model fields, defaults
  (`aes256-gcm`, `rsa-oaep-mgf1p`, `kw-aes*` by CEK size, ConcatKDF
  defaults, `Type=Element` for `encrypt_element`) and error categories;
  Ruby-generated fixtures for AES-GCM/CBC, ECDH-ES P-256/P-384/P-521,
  custom ConcatKDF parameters and RSA-OAEP labels decrypt in Rust, and
  Rust-generated XML decrypts in moxml-ruby (`tests/xml_encryption_interop.rs`
  plus manual bidirectional verification).
- Rust uses an options-struct API (`EncryptOptions`/`DecryptOptions`)
  instead of Ruby keyword arguments, `Key` (with `Key::Hmac` for raw
  symmetric CEK/KEK bytes) instead of polymorphic String/OpenSSL keys,
  and a resolver closure instead of a Hash/Proc.
- RSAES-PKCS1-v1_5 wrong-key behavior differs as noted above (implicit
  rejection in `rsa` 0.10).

## Tests

- `tests/xml_encryption.rs` — model/parser/serializer, URI aliases,
  RSA-OAEP MGF1P/SHA-256+label/SHA3/MGF mismatch, RSA-PKCS1v1.5,
  non-transport algorithm errors, parse errors.
- `tests/xml_encryption_ciphers.rs` — NIST AES-GCM and AES-CBC vectors,
  RFC 3394 key-wrap vectors, ConcatKDF vectors and attribute parsing,
  all six content ciphers through `encrypt`/`decrypt`, `KeySize`
  validation, seeded RNG determinism, CipherReference resolver/transform
  safety, in-place element encrypt/decrypt (element, root, namespaced,
  Content).
- `tests/xml_encryption_ecdh_mlkem.rs` — ECDH-ES round trips on
  P-256/P-384/P-521, custom KeyWrap/ConcatKDF parameters, deterministic
  RNG, top-level RSA-OAEP/PKCS1 transport with metadata, key-map/key-name
  resolution, ML-KEM OR13 deterministic vectors (`seed`/`coins`/
  `ciphertext`/`shared secret`), all six OR13 ML-KEM encryption
  fixtures, fresh-key round trips, tamper/wrong-key/wrong-parameter-set
  errors.
- `tests/xml_encryption_interop.rs` — moxml-ruby-generated XML fixtures
  (symmetric, ECDH-ES, RSA-OAEP label) under
  `tests/fixtures/encryption/`.
- OR13 ML-KEM fixtures: `tests/fixtures/or13_rfc9231bis/encryption/`
  and `primitives.json`.
