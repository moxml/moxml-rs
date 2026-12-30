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
