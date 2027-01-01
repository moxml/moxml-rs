# XML Signature verification policy

`moxml::signature` implements W3C XML Signature (xmldsig-core) over the
moxml document model. This note documents the verification hardening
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

## XML Encryption and XAdES in moxml-rs (status)

moxml-rs implements XML Signature (classical + PQ) and, since
moxml/moxml-rs#142, the XML Encryption 1.1 model/parser/serializer plus
RSA-OAEP/RSAES-PKCS1-v1_5 key transport over the existing `rsa` 0.10
dependency (see `docs/encryption.md`). XAdES remains Ruby-first
(moxml-ruby `Moxml::Signature::Xades`), while Python inherits the
moxml-rs signature layer and TypeScript reports `signature: false` in
the generated capability matrix. The earlier explicit unsupported
decision (moxml/moxml-rs#96) is superseded by the moxml/moxml-rs#130
parity directive: the remaining XML Encryption 1.1 arms (AES-GCM/CBC
content ciphers, AES KeyWrap, ECDH-ES, ML-KEM, content encrypt/decrypt)
are blocked on owner approval for dependency additions
(moxml/moxml-rs#137), and XAdES baseline profiles + RenewedDigestsV2 are
tracked in moxml/moxml-rs#138. Until XAdES lands, CLI/MCP report
`features.xades` false.

## Tests

- `tests/classical_vectors.rs` — 24 OR13 classical fixtures, fixed
  RSA-PSS SHA-1/SHA-2/SHA-3 sign/verify round trips, duplicate-ID
  wrapping rejection (`AmbiguousId`), digest tampering
  (`DigestMismatch`), and C14N 1.0-with-comments / C14N 1.1 fixtures.
