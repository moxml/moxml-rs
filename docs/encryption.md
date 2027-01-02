# XML Encryption 1.1 (`moxml::encryption`)

Parity slice for `moxml/moxml-rs#130`: the Rust mirror of moxml-ruby's
`Moxml::Encryption` model/parser/serializer and RSA key transport.
Native targets only and behind the non-default `crypto` Cargo feature
(`--features crypto`), which raises the MSRV to Rust 1.87 (`rsa` 0.10,
`ml-dsa`, `slh-dsa`); `moxml::encryption` is omitted from default-feature
builds.

## Scope landed (no new Cargo dependencies)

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
  `to_xml_key`): mirrors moxml-ruby's element shapes and attributes
  (`enc:EncryptedData`, `enc:EncryptedKey` with `Recipient`,
  `ReferenceList`, `CarriedKeyName`, `enc:EncryptionMethod` with
  `KeySize`/`OAEPparams`/`ds:DigestMethod`/`xenc11:MGF`,
  `enc:CipherData`/`CipherValue`/`CipherReference`/`Transforms`,
  `ds:KeyInfo`, `xenc:AgreementMethod`, `xenc11:KeyDerivationMethod`,
  `xenc11:ConcatKDFParams`).
- **Algorithm URI table** matching moxml-ruby: constants for AES-GCM/CBC,
  RSA-OAEP (both identifiers), RSA-1.5, ECDH-ES/ConcatKDF/AES-KW, ML-KEM
  (draft -12), MGF1 and SHA-1/2/3 URIs, `alias_uri`, `algorithm_uri`
  (short names, underscore→hyphen fallback, full URI/`urn:` passthrough,
  typed unknown-algorithm error).
- **RSA key transport** over the existing `rsa` 0.10 dependency:
  - `wrap_key` / `unwrap_key` / `encrypt_key` / `decrypt_key` /
    `decrypt_key_model` / `decrypt_key_document` /
    `encrypt_key_with_rng` / `wrap_key_with_rng`.
  - **RSA-OAEP** (`rsa-oaep-mgf1p` and `rsa-oaep`): `ds:DigestMethod`
    (SHA-1/224/256/384/512, SHA3-256/512), `xenc11:MGF`
    (MGF1-SHA1/224/256/384/512; fixed SHA-1 for `rsa-oaep-mgf1p`),
    `xenc:OAEPparams` label, empty/default label.
  - **RSAES-PKCS1-v1_5** (`rsa-1_5`).
  - Uses `moxml::signature::Key` RSA keys (PEM/DER/component key loading).
  - RSA-OAEP with a non-empty label or a digest/MGF1 mismatch needs a
    caller-supplied RNG in the `rsa` API; use `wrap_key_with_rng` /
    `encrypt_key_with_rng`. The convenience `wrap_key`/`encrypt_key`
    cover the OS-RNG paths (PKCS#1 v1.5, OAEP with matching digest/MGF
    and no label) and return `EncryptionError::Unsupported` otherwise.
  - RSAES-PKCS1-v1_5 decryption uses `rsa` 0.10's implicit rejection
    (RFC 8017 §7.2 / draft-irtf-cfrg-rsa-guidance): a wrong key returns a
    deterministic synthetic plaintext rather than a padding error, so
    the enclosing content cipher must authenticate the unwrapped key
    (matching the crate's security contract; moxml-ruby's OpenSSL path
    raises `DecryptionError`).
- **Errors**: `EncryptionError::{UnknownAlgorithm, Encryption, Decryption,
  Key, Unsupported, Malformed, Document}`.

## Blocked arms (owner-gated dependencies; `moxml/moxml-rs#137`)

No new Cargo dependencies are added in this slice. The following
algorithms parse/serialize in the model but return a typed
`EncryptionError::Unsupported` naming the blocker when executed:

| Arm | Needed dependency | Status |
|---|---|---|
| AES-128/192/256-GCM and AES-128/192/256-CBC content ciphers | `aes`, `aes-gcm`, `cbc` crates | blocked on owner approval |
| AES-128/192/256 KeyWrap | `aes` crate | blocked on owner approval |
| ECDH-ES key agreement + ConcatKDF | `ecdh` feature on `p256`/`p384`/`p521` (and AES KeyWrap) | blocked on owner approval |
| Direct ML-KEM-512/768/1024 key transport | `ml-kem` crate | blocked on owner approval |
| Content `encrypt`/`decrypt` (`EncryptedData` payload API) | AES content cipher | blocked with the content cipher arms |

Model/parser/serializer and RSA key transport are complete for the
non-blocked scope; once dependency approval lands, content cipher and
ECDH/KW/ML-KEM arms can plug into `algorithms.rs` plus the
`EncryptedData` encrypt/decrypt facade.

## Example

```rust
use moxml::encryption::{
    decrypt_key_model, encrypt_key, parse_encrypted_key, to_xml_key, EncryptionMethod,
    RSA_OAEP_MGF1P_URI,
};
use moxml::signature::Key;

let method = EncryptionMethod::new(RSA_OAEP_MGF1P_URI);
let encrypted_key = encrypt_key(&content_key, &method, &rsa_public_key)?;
let xml = to_xml_key(&encrypted_key)?;
let parsed = parse_encrypted_key(&xml)?;
let recovered = decrypt_key_model(&parsed, &rsa_private_key)?;
assert_eq!(recovered, content_key);
```

Tests: `tests/xml_encryption.rs` (11 tests: URI aliases, metadata/model
round trips, CipherReference, KeyInfo/AgreementMethod/ConcatKDF,
RSA-OAEP MGF1P / SHA-256+label / digest-MGF mismatch, RSA-PKCS1v1.5,
wrong key/digest handling, blocked arms, parse errors and prefix/default
namespace matching).
