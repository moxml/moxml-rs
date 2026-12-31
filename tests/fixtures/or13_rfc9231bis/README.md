# Vendored OR13 RFC 9231bis XML security vectors (subset)

Source: https://github.com/OR13/rfc9231bis-test-vectors
Commit: 5438aaf24693f82e71c93846f4e2f1d143c2ae2b (2026-12-19)
Draft: draft-eastlake-rfc9231bis-xmlsec-uris-12 (2026-12-16)

These fixtures are vendored verbatim except for manifest filtering:

- `extended-xml-signatures.json` + `extended-xml/`: all 30 ML-DSA and
  SLH-DSA extended XML signature fixtures (3 ML-DSA and 12 SLH-DSA
  parameter sets, empty and non-empty context).
- `pq-boundaries.json` + `pq-boundaries/`: representative boundary
  fixtures for `ml-dsa-44` and `slh-dsa-sha2-128f` (5 signed boundaries
  plus the 1 wrong-prehash negative case per algorithm).
- `contexts.json`: all 18 SignatureContext policy cases.
- `xml-signatures.json` + `xml/`: all 24 classical XML signature controls.
- `harness-controls.json` + `harness-controls/`: the 3 classical controls
  using the PQ XML template.
- `encryption/`: all 7 XML Encryption fixtures (6 direct ML-KEM plus the
  RSA-OAEP/AES-256-GCM control).
- `primitives.json`: filtered to the primitive records referenced by the
  fixtures above (PQ signature keys, ML-KEM keys, RSA-SHA256 control).

Source `primitives.json` SHA-256:
`f34a40ba96fb642aa2f9ca2522274f6dfdac91598be57f8b12bd6c0e52259a62`

All included private keys, seeds, and randomness are public test
material. Never use them to protect real data.
