# XML Signature verification policy

`moxml::signature` implements W3C XML Signature (xmldsig-core) over the
moxml document model. It is behind the non-default `crypto` Cargo feature
(`--features crypto`), which raises the MSRV to Rust 1.87 (`rsa` 0.10,
`ml-dsa`, `slh-dsa`); default-feature builds omit the module and report
`signature: false` in the capability report. This note documents the verification hardening
(part of moxml/moxml-ruby#879): what is allowed, what is refused, and
the explicit result codes callers can switch on.

## Transform allowlist

A `ds:Transform` on a reference is executed only when its `Algorithm`
URI is on the allowlist:

- `http://www.w3.org/2000/09/xmldsig#enveloped-signature`
- `http://www.w3.org/2000/09/xmldsig#base64`
- the six supported canonicalization algorithms (inclusive/exclusive
  C14N 1.0/1.1, with and without comments)

Anything else — XPath filtering (`REC-xpath-19991116`), XSLT
(`REC-xslt-19991116`), XInclude and arbitrary extension transforms — is
**refused** with `SignatureError::UnsupportedTransform(uri)`, never
silently ignored. The allowlist is enforced both when signing and when
verifying a reference digest, because those transforms can select or
rewrite document content in ways the verifier cannot predict.

Reference URIs resolve to the document root (`""`, `#xpointer(/)`) or an
element by Id (`#id`, `#xpointer(id('id'))`). Other algorithms and
digest methods are already allowlisted per algorithm table (unknown
URIs are `SignatureError::UnknownAlgorithm`).

## Reference Id uniqueness (wrapping resistance)

`#id` resolution scans the document for `Id`, `ID` and `xml:id`
attributes. A reference Id that matches **more than one element** is
refused with `SignatureError::AmbiguousId(id)` rather than resolved to
the first match in document order: duplicate Ids are the classic XML
Signature wrapping vector (move or copy the signed element and point
the verifier at the other one). A missing Id is
`SignatureError::ReferenceNotFound(uri)`.

## Reference coverage

`Coverage` reports what a signature's references actually cover in the
document:

| field | meaning |
|---|---|
| `covers_root` | a reference resolves to the document root: the whole document is signed |
| `unsigned_elements` | elements outside every reference's subtree and outside the `ds:Signature` element itself — unsigned siblings/ancestors, the wrapping-attack surface (0 when the root is covered) |

`SingleVerificationResult::is_valid()` is the document-level answer: the
signature value and every reference verify **and** the references cover
the document root. A valid signature over a subtree (`#id`) reports
`code = PartialCoverage` and `is_valid() == false`, while
`signature_and_references_valid()` returns true — callers that
deliberately sign a subtree opt in to that predicate explicitly.
`VerificationResult::is_valid()` requires at least one signature and
every signature to be `is_valid()`.

## Result codes

Every `ds:Signature` verification carries a stable
`VerificationCode` (`code.as_str()` is the snake_case form used by
`moxml verify --json` and cross-runtime reports):

| code | meaning |
|---|---|
| `valid` | signature value and every reference verify; root covered |
| `invalid_signature` | the signature value does not verify against the key |
| `digest_mismatch` | the signature value verifies, a reference digest does not match |
| `missing_reference` | the SignedInfo carries no reference |
| `reference_not_found` | a reference URI / XPointer does not resolve |
| `ambiguous_id` | a reference Id matches more than one element |
| `unsupported_transform` | a transform is not on the allowlist |
| `unsupported_algorithm` | an unknown/unsupported algorithm URI |
| `key_unavailable` | no key passed and none derivable from KeyInfo |
| `malformed_signature` | signature data is incomplete or malformed |
| `partial_coverage` | signature and references verify, but the root is not covered |
| `other` | any other failure |

The code is additive to the existing shape: `signature_valid`,
`references` (with `expected`/`computed` digests), and `error` stay
unchanged.

## CLI

`moxml verify` prints `code:` and `unsigned elements:` lines for a
failing signature, derives its top-level `error:` line from the code,
and includes `code` and `coverage` in `--json` output (see
[cli.md](cli.md)).

## Tests

- `tests/signature_hardening.rs` — result codes end to end (valid,
  digest mismatch, invalid signature, key unavailable, partial coverage,
  wrapping by unsigned sibling, duplicate Id, unresolved reference,
  transform allowlist refusals and C14N allowance).
- Unit tests in `src/signature/verify.rs` (outcome classification) and
  `src/signature/crypto.rs` (transform allowlist, reference digest
  refusal, duplicate/missing Id resolution).

## Post-quantum XML signatures (draft -12, #963)

`moxml::signature` registers the provisional post-quantum SignatureMethod
URIs from `draft-eastlake-rfc9231bis-xmlsec-uris-12`:

- ML-DSA-44/65/87 (`http://www.w3.org/2026/08/xmldsig-more#ml-dsa-*`)
- all 12 SLH-DSA parameter sets (`…#slh-dsa-{sha2,shake}-{128,192,256}{s,f}`)

Implementation uses the pure-Rust RustCrypto `ml-dsa` and `slh-dsa`
crates; WASM targets keep the existing non-signature surface (the
signature module is `#[cfg(not(target_arch = "wasm32"))]`).

### Keys

`Key::from_pem` / `Key::from_spki_der` accept PKCS#8/SPKI PEM keys for
the PQ algorithms and bind the key to its parameter set via the
algorithm OID. A signature method URI that does not match the key's
parameter set returns `SignatureError::Key`.

### SignatureContext

`ds:SignatureMethod` may carry `more26:SignatureContext`
(`http://www.w3.org/2026/08/xmldsig-more#`). The model exposes
`AlgorithmMethod.signature_context` (`SignatureContextParam::Absent`,
`Present(Vec<u8>)` or `Invalid(reason)`), parsed and serialized with
the same draft §3.3.17 rules as the Ruby implementation (XML-whitespace
trimming, canonical base64, 255-octet limit, duplicate/simple-content
checks).

- Sign: `SignOptions::default().signature_context(b"xmlsec".to_vec())`.
- Verify: `verify_with_context(&doc, Some(&key), Some(b"xmlsec"))`
  (or `verify_with_key_map_and_context`); `Some(&[])` requires a
  matching empty context, `None` imposes no application policy.
- Algorithms outside the draft's context-permitted set reject a present
  `SignatureContext`; `ed25519ctx` requires non-empty context.

The OR13 vector subset (`tests/fixtures/or13_rfc9231bis/`) and
`tests/pq_signature.rs` cover the 30 extended ML-DSA/SLH-DSA fixtures,
10 signed boundary fixtures, 2 wrong-prehash negatives, wrong key /
context rejection, and sign/verify round trips for ML-DSA-44/65/87 and
SLH-DSA-SHA2-128f. The classic duplicate-ID wrapping guard
(`AmbiguousId`) remains unchanged.

## Classical XML Signature algorithms (#96)

The classical signature-method table supports:

- RSA PKCS#1 v1.5: `rsa-sha1`, `rsa-sha224`, `rsa-sha256`, `rsa-sha384`,
  `rsa-sha512`
- Fixed RSASSA-PSS SHA-2/SHA-3 URIs (RFC 6931):
  `#sha{1,224,256,384,512}-rsa-MGF1` and
  `#sha3-{224,256,384,512}-rsa-MGF1` under
  `http://www.w3.org/2007/05/xmldsig-more#` (MGF1 with the same digest,
  salt length = digest length)
- ECDSA (`ecdsa-sha{1,224,256,384,512}`), DSA (`dsa-sha1`,
  `dsa-sha256`) and HMAC (`hmac-sha{1,224,256,384,512}`)
- SHA-3 digest methods (`http://www.w3.org/2007/05/xmldsig-more#sha3-{224,256,384,512}`)
  for references and PSS signatures; HMAC with SHA-3 remains unsupported
  and fails closed with `SignatureError::Unsupported`.

`tests/classical_vectors.rs` verifies all 24 OR13
`rfc9231bis-test-vectors` classical XML signature fixtures (RSA, ECDSA,
fixed RSA-PSS SHA-2/SHA-3, C14N 1.0 with comments, C14N 1.1 with and
without comments) and signs/verifies round trips for all nine fixed
RSA-PSS URIs.

### Root-coverage policy and OR13 fixtures

OR13's classical fixtures sign the `Payload` subtree under an unsigned
`Envelope` root. moxml-rs intentionally keeps its wrapping-hardening
policy: `SingleVerificationResult::is_valid()` (and `code == Valid`)
requires both cryptographic validity and root coverage. These fixtures
therefore report `signature_and_references_valid() == true` with
`code == PartialCoverage`; tests assert that policy explicitly rather
than weakening it. Callers verifying a deliberate subtree signature opt
in via `signature_and_references_valid()`.

## XAdES baseline profiles (#138)

`moxml::signature::xades` implements ETSI EN 319 132-1 baseline
profiles **B-B**, **B-T**, **B-LT** and **B-LTA** over the existing
`moxml::signature` and `c14n_extra` faces, mirroring moxml-ruby's
`Moxml::Signature::XAdES`. Signing and verification are **offline
only**: timestamp tokens, certificates, CRLs and OCSP responses are
supplied by the caller; no network access is performed.

### API

- `xades::sign(&mut document, &key, &SignOptions) -> XadesResult<SigningResult>`
  appends `ds:Signature` (with `ds:Object/xades:QualifyingProperties`)
  to the document root.
- `xades::verify(&document, key: Option<&Key>, &VerifyOptions) ->
  XadesResult<VerificationResult>` (and `verify_with_key_map`) reports
  the detected profile, per-feature checks, timestamp results, errors
  and a `summary()` map. Tampered input yields an invalid result rather
  than an error.
- `xades::renew_digests(&mut document, &RenewOptions, resolver)` /
  `xades::build_renewed_digests_v2` and
  `xades::verify_renewed_digests(&document, &RenewVerifyOptions,
  resolver)` implement `xades141:RenewedDigestsV2` (clause 5.5.3).
- Models: `QualifyingProperties`, `SignedProperties`,
  `SignedSignatureProperties`, `SigningCertificateV2`, `Cert`,
  `CertDigest`, `UnsignedProperties`, `UnsignedSignatureProperties`,
  `SignatureTimeStamp`, `SigAndRefsTimeStamp`, `RefsOnlyTimeStamp`,
  `ArchiveTimeStamp`, `CertificateValues`, `RevocationValues`,
  `RenewedDigestsV2`, `RecomputedDigestValue`. `Parser` / `Serializer`
  round-trip the `QualifyingProperties` XML (prefix-agnostic, namespace
  URI matched; `ArchiveTimeStamp` serialized in 1.3.2 and parsed in both
  1.3.2 and 1.4.1).
- `Profile` (`BB`, `BT`, `BLT`, `BLTA`; aliases `B_B`, etc.)
  normalizes `xades_b_lt`, `xades-b-lt`, `b-lt`, `blt`, … and labels
  `XAdES-B-LT`.
- `X509Certificate` parses DER/PEM certificates; `TimestampToken`
  parses RFC 3161 CMS `SignedData`/`TSTInfo` tokens,
  `message_imprint_valid(data)`, and `signature_valid(&tsa_certs)`.
- Typed `XadesError`: `UnknownProfile`, `MissingCertificate`,
  `MissingTimestampProvider`, `MissingValidationData`,
  `MissingValidationCertificates`, `MissingArchiveTimestampProvider`,
  `Timestamp`, `Malformed`, `Signature(SignatureError)`.

### Signing

```rust
use moxml::document::Document;
use moxml::signature::xades::{
    sign, verify, Profile, SignOptions, VerifyOptions, X509Certificate,
};

let cert = X509Certificate::from_der(cert_der)?;
let mut doc = Document::parse(b"<doc><greeting>Hello</greeting></doc>")?;
let result = sign(
    &mut doc,
    &signing_key,
    &SignOptions::default()
        .profile(Profile::BT)
        .certificate(cert)
        .timestamp_provider(|octets| Ok(tsa_token_for(octets)))
        .signing_time("2026-12-30T12:00:00Z"),
)?;
assert_eq!(result.profile_label(), "XAdES-B-T");

let verification = verify(&doc, None, &VerifyOptions::default()
    .tsa_certificates(vec![tsa_cert]))?;
assert!(verification.valid());
assert_eq!(verification.detected_profile, Some(Profile::BT));
```

B-B emits `xades:SignedProperties` (`SigningTime`,
`SigningCertificateV2` with `CertDigest` and `IssuerSerialV2`) under
`ds:Object`, plus a `ds:Reference` of `Type="http://uri.etsi.org/01903#SignedProperties"`
in `SignedInfo`; `ds:KeyInfo` carries `ds:X509Data` with the
certificate and `chain:`. Profiles are cumulative:

| Profile | Requirement | Caller inputs |
| ------- | ----------- | ------------- |
| `BB` | SignedProperties, SigningTime, SigningCertificateV2 | `certificate` |
| `BT` | B-B + `xades:SignatureTimeStamp` over `ds:SignatureValue` | + `timestamp_provider` |
| `BLT` | B-T + `CertificateValues` + `RevocationValues` | + `crls` and/or `ocsp_responses`, plus `chain` |
| `BLTA` | B-LT + `ArchiveTimeStamp` | + `archive_timestamp_provider` |

Timestamp providers are `FnMut(&[u8]) -> XadesResult<Vec<u8>>` closures
returning the DER bytes of an RFC 3161 `TimeStampToken`. The archive
time-stamp input is the concatenation of the canonicalized
`ds:SignatureValue`, all `xades:SignatureTimeStamp` elements and any
pre-existing `xades:ArchiveTimeStamp` elements. `validation_certificates`
overrides the default leaf + `chain` validation certificate list.

### Verification and profile detection

`VerificationResult` exposes `valid()`, `detected_profile`,
`profile_label()`, `requested_profile_label()`,
`profile_satisfied(level)`, `signature_valid()`, `references_valid()`,
`signed_properties_valid()`, `signing_certificate_valid()`,
`signature_timestamp_valid()`, `validation_data_valid()`,
`archive_timestamp_valid()`, `timestamp_results`,
`archive_timestamp_results`, `errors` and `summary()`.

`detected_profile` is the highest level whose checks all pass; when
`VerifyOptions::profile` is set, `valid()` additionally requires the
detected level to be at least the requested one and reports
`XAdES-B-… not satisfied (detected …)`.

The verifier checks the `SignedProperties` reference (URI, Type, digest
and a canonical-form binding to the exact `SignedProperties` element,
preventing wrapping), `QualifyingProperties/@Target` against the
signature `Id`, `SigningTime`, `SigningCertificateV2` digests and
`IssuerSerialV2` serials against embedded `X509Certificate` values,
`CertificateValues` (X.509 DER), `RevocationValues` (CRL/OCSP DER) and
timestamp message imprints. TSA CMS signatures are checked only when
`tsa_certificates` is non-empty (`signature_valid() == None` otherwise).

`TimestampToken` parses the CMS eContent `TSTInfo` directly (`policy`,
`digest_name`, `digest_oid`, `hashed_message`, `serial_number`,
`gen_time`, `tst_info_der`), checks the message imprint with
SHA-1/2/3 OIDs and verifies RSA (PKCS#1 v1.5) or ECDSA
(SHA-1/2) CMS signatures against caller-supplied TSA certificates.
Malformed tokens raise `XadesError::Timestamp`.

### Renewal (`RenewedDigestsV2`)

```rust
let model = renew_digests(
    &mut doc,
    &RenewOptions::default()
        .digest_method("http://www.w3.org/2007/05/xmldsig-more#sha3-256"),
    Some(&FnResolver::new(|uri| detached.get(uri).cloned())),
)?;
let check = verify_renewed_digests(
    &doc,
    &RenewVerifyOptions::default(),
    Some(&map_resolver),
);
assert!(check.valid());
```

For each `ds:Reference` inside the signed `ds:Manifest`,
`NewSDODigestValue` is the digest of the detached object after
reference processing/transforms and `OriginalRefDigest` identifies the
signed reference by digesting its canonicalized element. Detached
objects come from a `DetachedResolver` (`HashMap<String, Vec<u8>>`,
`HashMap<String, String>`, `BTreeMap`, or `FnResolver` closure); no
network access is performed. `RenewedDigestsV2` is emitted in the XAdES
1.4.1 namespace.

### Differences from moxml-ruby

- Ed25519/Ed448 signature methods are not in moxml-rs's classical
  XMLDSig table; XAdES signing supports the existing algorithms
  (RSA PKCS#1/PSS, ECDSA P-256/384/521, DSA, HMAC, PQ).
- X.509 certificates, CRLs and OCSP responses are parsed structurally
  from DER without chain or certificate/CRL signature verification
  (caller-supplied trust, matching the offline model); TSA CMS
  signatures are verified against caller-supplied TSA certificates.
- `SignatureMethod` algorithm parameters beyond `SignatureContext` are
  not configurable; use the fixed RFC 6931 URIs.
- CLI `moxml sign`/`verify` and the MCP `sign_xml`/`verify_signature`
  tools remain XMLDSig; when built with the `crypto` feature the MCP
  `capabilities.features.xades` flag reports `true` because the Rust
  library serves XAdES (without `crypto` the signature tools are absent
  and `signature`/`xades` report `false`).

## XML Encryption and XAdES in moxml-rs (status)

moxml-rs implements XML Signature (classical + PQ), XAdES baseline
profiles + `RenewedDigestsV2` (moxml/moxml-rs#138, above), and XML
Encryption 1.1 (model/parser/serializer from moxml/moxml-rs#142 plus the
completion in moxml/moxml-rs#137 / PR #161; see `docs/encryption.md`):
AES-GCM/CBC content ciphers, RSA-OAEP/RSAES-PKCS1-v1_5 key transport,
AES KeyWrap, ECDH-ES + ConcatKDF over P-256/P-384/P-521, direct ML-KEM
key transport, caller-resolved `CipherReference` and in-place element
encrypt/decrypt. The earlier explicit unsupported decision
(moxml/moxml-rs#96) is superseded by the moxml/moxml-rs#130 parity
directive, and the owner-approved dependency additions (`aes`,
`aes-gcm`, `cbc`, `ml-kem`, `ecdh` feature on `p256`/`p384`/`p521`,
`getrandom`) landed for #137. XML Signature, XAdES and XML Encryption
are behind the non-default `crypto` Cargo feature (`--features crypto`,
MSRV 1.87); default builds omit these modules and report
`signature: false`. Python inherits the moxml-rs signature layer and
TypeScript reports `signature: false` in the generated capability
matrix; MCP reports `features.xades: true` when built with the `crypto`
feature.

## Tests

- `tests/classical_vectors.rs` — 24 OR13 classical fixtures, fixed
  RSA-PSS SHA-1/SHA-2/SHA-3 sign/verify round trips, duplicate-ID
  wrapping rejection (`AmbiguousId`), digest tampering
  (`DigestMismatch`), and C14N 1.0-with-comments / C14N 1.1 fixtures.
- `tests/xades.rs` — 49 tests mirroring moxml-ruby's
  `spec/moxml/signature/xades_spec.rb`,
  `spec/moxml/signature/xades/model_round_trip_spec.rb` and
  `timestamp_token_spec.rb`: profile normalization, B-B/B-T/B-LT/B-LTA
  signing and verification, tamper detection (payload,
  SignedProperties, SignatureValue, Target, SignedProperties Id),
  TSA trust/imprint/corruption/SHA-384/ECDSA tokens, validation data,
  ECDSA P-256 and RSA-PSS signing, model round trip, X.509 DER/PEM
  parsing. OR13's `rfc9231bis` fixture set carries no XAdES vectors;
  the timestamp and certificate fixtures are generated with real
  RSA/P-256 keys (see `tests/xades_support/`). It also verifies static
  `tests/fixtures/xades/ruby-{b-b,b-lt,b-lta}.xml` documents produced by
  moxml-ruby's `Moxml::Signature::XAdES` (including OpenSSL-generated RFC
  3161 tokens) with the supplied Ruby TSA certificate.
- `tests/xml_encryption.rs` (11), `tests/xml_encryption_ciphers.rs` (16),
  `tests/xml_encryption_ecdh_mlkem.rs` (10) and
  `tests/xml_encryption_interop.rs` (3) — XML Encryption 1.1 model,
  parser, serializer, AES-GCM/CBC (NIST vectors), RFC 3394 AES KeyWrap,
  ConcatKDF, RSA-OAEP/PKCS1v1.5, ECDH-ES P-256/P-384/P-521, direct
  ML-KEM (OR13 vectors and all six OR13 ML-KEM XML fixtures),
  CipherReference safety, in-place element encrypt/decrypt and
  moxml-ruby-generated interop fixtures. See `docs/encryption.md`.

- `tests/xades_renewal.rs` — 8 tests mirroring
  `spec/moxml/signature/xades_renewal_spec.rb`: renewal without
  invalidating the signature, XML 1.4.1 round trip, changed detached
  bytes / changed reference bytes, resolver requirements, signature
  selection by Id, and model-only `build_renewed_digests_v2`.
