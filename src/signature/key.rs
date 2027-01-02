//! Key material for XML Signature operations.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use dsa::pkcs8::{DecodePrivateKey as _, DecodePublicKey as _};
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs8::{DecodePrivateKey as _, DecodePublicKey as _};
use rsa::PrivateKey as RsaPrivateKey;
use rsa::PublicKey as RsaPublicKey;

use crate::encryption::algorithms::ml_kem::{self, MlKemParam};

use super::pq::{self, PqParam};
use super::SignatureError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcdsaCurve {
    P256,
    P384,
    P521,
}

impl EcdsaCurve {
    pub fn coordinate_bytes(self) -> usize {
        match self {
            EcdsaCurve::P256 => 32,
            EcdsaCurve::P384 => 48,
            EcdsaCurve::P521 => 66,
        }
    }

    pub fn from_oid_urn(uri: &str) -> Option<EcdsaCurve> {
        match uri {
            "urn:oid:1.2.840.10045.3.1.7" => Some(EcdsaCurve::P256),
            "urn:oid:1.3.132.0.34" => Some(EcdsaCurve::P384),
            "urn:oid:1.3.132.0.35" => Some(EcdsaCurve::P521),
            _ => None,
        }
    }
}

pub enum EcdsaMaterial {
    P256 {
        verifying: p256::ecdsa::VerifyingKey,
        signing: Option<p256::ecdsa::SigningKey>,
    },
    P384 {
        verifying: p384::ecdsa::VerifyingKey,
        signing: Option<p384::ecdsa::SigningKey>,
    },
    P521 {
        verifying: p521::ecdsa::VerifyingKey,
        signing: Option<p521::ecdsa::SigningKey>,
    },
}

/// Signing or verification key.
pub enum Key {
    Hmac(Vec<u8>),
    Rsa {
        public: RsaPublicKey,
        private: Option<RsaPrivateKey>,
    },
    Ecdsa(EcdsaMaterial),
    Dsa {
        verifying: dsa::VerifyingKey,
        signing: Option<dsa::SigningKey>,
    },
    /// Post-quantum ML-DSA / SLH-DSA key material (draft -12).
    /// Keys are stored as PKCS#8 / SPKI DER and decoded on use so the
    /// parameter set is always bound to the key's algorithm OID.
    Pq {
        param: PqParam,
        public_der: Option<Vec<u8>>,
        private_der: Option<Vec<u8>>,
    },
    /// ML-KEM key material for XML Encryption direct key transport
    /// (draft-eastlake-rfc9231bis-xmlsec-uris-12). Keys are stored as
    /// PKCS#8 / SPKI DER and decoded on use so the parameter set is
    /// always bound to the key's algorithm OID.
    MlKem {
        param: MlKemParam,
        public_der: Option<Vec<u8>>,
        private_der: Option<Vec<u8>>,
    },
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Key::Hmac(_) => f.write_str("Key::Hmac(..)"),
            Key::Rsa { private, .. } => write!(
                f,
                "Key::Rsa({})",
                if private.is_some() {
                    "private"
                } else {
                    "public"
                }
            ),
            Key::Ecdsa(EcdsaMaterial::P256 { signing, .. }) => {
                write!(
                    f,
                    "Key::Ecdsa(P256, {})",
                    if signing.is_some() {
                        "private"
                    } else {
                        "public"
                    }
                )
            }
            Key::Ecdsa(EcdsaMaterial::P384 { signing, .. }) => {
                write!(
                    f,
                    "Key::Ecdsa(P384, {})",
                    if signing.is_some() {
                        "private"
                    } else {
                        "public"
                    }
                )
            }
            Key::Ecdsa(EcdsaMaterial::P521 { signing, .. }) => {
                write!(
                    f,
                    "Key::Ecdsa(P521, {})",
                    if signing.is_some() {
                        "private"
                    } else {
                        "public"
                    }
                )
            }
            Key::Dsa { signing, .. } => {
                write!(
                    f,
                    "Key::Dsa({})",
                    if signing.is_some() {
                        "private"
                    } else {
                        "public"
                    }
                )
            }
            Key::Pq {
                param, private_der, ..
            } => write!(
                f,
                "Key::Pq({}, {})",
                param.uri(),
                if private_der.is_some() {
                    "private"
                } else {
                    "public"
                }
            ),
            Key::MlKem {
                param, private_der, ..
            } => write!(
                f,
                "Key::MlKem({}, {})",
                param.openssl_name(),
                if private_der.is_some() {
                    "private"
                } else {
                    "public"
                }
            ),
        }
    }
}

fn decode_pem(pem: &str) -> Result<(String, Vec<u8>), SignatureError> {
    let start = pem
        .find("-----BEGIN ")
        .ok_or_else(|| SignatureError::Key("PEM has no BEGIN line".into()))?;
    let rest = &pem[start + "-----BEGIN ".len()..];
    let label_end = rest
        .find("-----")
        .ok_or_else(|| SignatureError::Key("malformed PEM header".into()))?;
    let label = rest[..label_end].to_string();
    let body_start = rest[label_end + 5..].trim_start();
    let end_marker = format!("-----END {label}-----");
    let end = body_start
        .find(&end_marker)
        .ok_or_else(|| SignatureError::Key("PEM has no END line".into()))?;
    let body: String = body_start[..end]
        .lines()
        .map(str::trim)
        .collect::<Vec<_>>()
        .join("");
    let der = B64
        .decode(body.as_bytes())
        .map_err(|e| SignatureError::Key(format!("invalid PEM base64: {e}")))?;
    Ok((label, der))
}

fn bytes_to_biguint(bytes: &[u8]) -> dsa::BigUint {
    dsa::BigUint::from_bytes_be(bytes)
}

type PqMaterial<'a> = (PqParam, Option<&'a [u8]>, Option<&'a [u8]>);

impl Key {
    /// A shared secret for HMAC signature methods.
    pub fn hmac(secret: impl Into<Vec<u8>>) -> Key {
        Key::Hmac(secret.into())
    }

    /// Parses a PEM-encoded RSA, ECDSA, DSA, ML-DSA, SLH-DSA or ML-KEM
    /// key (private or public).
    pub fn from_pem(pem: &str) -> Result<Key, SignatureError> {
        let (label, der) = decode_pem(pem)?;
        match label.as_str() {
            "RSA PRIVATE KEY" => Key::rsa_private_der(&der),
            "RSA PUBLIC KEY" => Key::rsa_public_der(&der),
            "EC PRIVATE KEY" => {
                for curve in [EcdsaCurve::P256, EcdsaCurve::P384, EcdsaCurve::P521] {
                    if let Ok(key) = Key::ecdsa_private_der(curve, &der) {
                        return Ok(key);
                    }
                }
                Err(SignatureError::Key(
                    "unrecognized EC private key curve".into(),
                ))
            }
            "PRIVATE KEY" => {
                if let Ok(key) = Key::rsa_private_der(&der) {
                    return Ok(key);
                }
                for curve in [EcdsaCurve::P256, EcdsaCurve::P384, EcdsaCurve::P521] {
                    if let Ok(key) = Key::ecdsa_private_der(curve, &der) {
                        return Ok(key);
                    }
                }
                if let Ok(key) = dsa::SigningKey::from_pkcs8_der(&der) {
                    let verifying = key.verifying_key().clone();
                    return Ok(Key::Dsa {
                        verifying,
                        signing: Some(key),
                    });
                }
                if let Some((param, public_der)) = pq::parse_private_der(&der) {
                    return Ok(Key::Pq {
                        param,
                        public_der,
                        private_der: Some(der.clone()),
                    });
                }
                if let Some((param, public_der)) = ml_kem::parse_private_der(&der) {
                    return Ok(Key::MlKem {
                        param,
                        public_der,
                        private_der: Some(der.clone()),
                    });
                }
                Err(SignatureError::Key(
                    "unrecognized private key algorithm".into(),
                ))
            }
            "PUBLIC KEY" => {
                if let Ok(key) = Key::rsa_public_der(&der) {
                    return Ok(key);
                }
                for curve in [EcdsaCurve::P256, EcdsaCurve::P384, EcdsaCurve::P521] {
                    if let Ok(key) = Key::ecdsa_public_der(curve, &der) {
                        return Ok(key);
                    }
                }
                if let Ok(key) = dsa::VerifyingKey::from_public_key_der(&der) {
                    return Ok(Key::Dsa {
                        verifying: key,
                        signing: None,
                    });
                }
                if let Some(param) = pq::parse_public_der(&der) {
                    return Ok(Key::Pq {
                        param,
                        public_der: Some(der.clone()),
                        private_der: None,
                    });
                }
                if let Some(param) = ml_kem::parse_public_der(&der) {
                    return Ok(Key::MlKem {
                        param,
                        public_der: Some(der.clone()),
                        private_der: None,
                    });
                }
                Err(SignatureError::Key(
                    "unrecognized public key algorithm".into(),
                ))
            }
            label if label.starts_with("ML-KEM-") && label.ends_with(" PRIVATE KEY") => {
                Key::ml_kem_private_der(&der)
            }
            label if label.starts_with("ML-KEM-") && label.ends_with(" PUBLIC KEY") => {
                Key::ml_kem_public_der(&der)
            }
            other => Err(SignatureError::Key(format!(
                "unsupported PEM key type: {other}"
            ))),
        }
    }

    /// Parses a SubjectPublicKeyInfo DER public key (RSA/ECDSA/DSA).
    pub fn from_spki_der(der: &[u8]) -> Result<Key, SignatureError> {
        if let Ok(key) = Key::rsa_public_der(der) {
            return Ok(key);
        }
        for curve in [EcdsaCurve::P256, EcdsaCurve::P384, EcdsaCurve::P521] {
            if let Ok(key) = Key::ecdsa_public_der(curve, der) {
                return Ok(key);
            }
        }
        if let Ok(key) = dsa::VerifyingKey::from_public_key_der(der) {
            return Ok(Key::Dsa {
                verifying: key,
                signing: None,
            });
        }
        if let Some(param) = pq::parse_public_der(der) {
            return Ok(Key::Pq {
                param,
                public_der: Some(der.to_vec()),
                private_der: None,
            });
        }
        if let Some(param) = ml_kem::parse_public_der(der) {
            return Ok(Key::MlKem {
                param,
                public_der: Some(der.to_vec()),
                private_der: None,
            });
        }
        Err(SignatureError::Key(
            "unrecognized SubjectPublicKeyInfo".into(),
        ))
    }

    /// Parses a PKCS#8 DER ML-KEM decapsulation (private) key.
    pub fn ml_kem_private_der(der: &[u8]) -> Result<Key, SignatureError> {
        let (param, public_der) = ml_kem::parse_private_der(der)
            .ok_or_else(|| SignatureError::Key("invalid ML-KEM private key (PKCS#8)".into()))?;
        Ok(Key::MlKem {
            param,
            public_der,
            private_der: Some(der.to_vec()),
        })
    }

    /// Parses a SubjectPublicKeyInfo DER ML-KEM encapsulation (public)
    /// key.
    pub fn ml_kem_public_der(der: &[u8]) -> Result<Key, SignatureError> {
        let param = ml_kem::parse_public_der(der)
            .ok_or_else(|| SignatureError::Key("invalid ML-KEM public key (SPKI)".into()))?;
        Ok(Key::MlKem {
            param,
            public_der: Some(der.to_vec()),
            private_der: None,
        })
    }

    pub fn rsa_private_der(der: &[u8]) -> Result<Key, SignatureError> {
        let private = RsaPrivateKey::from_pkcs8_der(der)
            .or_else(|_| RsaPrivateKey::from_pkcs1_der(der))
            .map_err(|e| SignatureError::Key(format!("invalid RSA private key: {e}")))?;
        let public = RsaPublicKey::from(&private);
        Ok(Key::Rsa {
            public,
            private: Some(private),
        })
    }

    pub fn rsa_public_der(der: &[u8]) -> Result<Key, SignatureError> {
        let public = RsaPublicKey::from_public_key_der(der)
            .or_else(|_| RsaPublicKey::from_pkcs1_der(der))
            .map_err(|e| SignatureError::Key(format!("invalid RSA public key: {e}")))?;
        Ok(Key::Rsa {
            public,
            private: None,
        })
    }

    /// RSA public key from `ds:CryptoBinary` big-endian modulus/exponent.
    pub fn rsa_public_components(n: &[u8], e: &[u8]) -> Result<Key, SignatureError> {
        let n = rsa::BoxedUint::from_be_slice_vartime(n);
        let e = rsa::BoxedUint::from_be_slice_vartime(e);
        let public = RsaPublicKey::new(n, e)
            .map_err(|err| SignatureError::Key(format!("invalid RSA key components: {err}")))?;
        Ok(Key::Rsa {
            public,
            private: None,
        })
    }

    pub fn rsa_private_components(n: &[u8], e: &[u8], d: &[u8]) -> Result<Key, SignatureError> {
        let n = rsa::BoxedUint::from_be_slice_vartime(n);
        let e = rsa::BoxedUint::from_be_slice_vartime(e);
        let d = rsa::BoxedUint::from_be_slice_vartime(d);
        let private = RsaPrivateKey::from_components(n, e, d, vec![])
            .map_err(|err| SignatureError::Key(format!("invalid RSA private components: {err}")))?;
        let public = RsaPublicKey::from(&private);
        Ok(Key::Rsa {
            public,
            private: Some(private),
        })
    }

    pub fn ecdsa_private_der(curve: EcdsaCurve, der: &[u8]) -> Result<Key, SignatureError> {
        match curve {
            EcdsaCurve::P256 => {
                let secret = p256::SecretKey::from_pkcs8_der(der)
                    .or_else(|_| p256::SecretKey::from_sec1_der(der))
                    .map_err(|e| SignatureError::Key(format!("invalid P-256 private key: {e}")))?;
                let signing = p256::ecdsa::SigningKey::from(secret);
                let verifying = *signing.verifying_key();
                Ok(Key::Ecdsa(EcdsaMaterial::P256 {
                    verifying,
                    signing: Some(signing),
                }))
            }
            EcdsaCurve::P384 => {
                let secret = p384::SecretKey::from_pkcs8_der(der)
                    .or_else(|_| p384::SecretKey::from_sec1_der(der))
                    .map_err(|e| SignatureError::Key(format!("invalid P-384 private key: {e}")))?;
                let signing = p384::ecdsa::SigningKey::from(secret);
                let verifying = *signing.verifying_key();
                Ok(Key::Ecdsa(EcdsaMaterial::P384 {
                    verifying,
                    signing: Some(signing),
                }))
            }
            EcdsaCurve::P521 => {
                let secret = p521::SecretKey::from_pkcs8_der(der)
                    .or_else(|_| p521::SecretKey::from_sec1_der(der))
                    .map_err(|e| SignatureError::Key(format!("invalid P-521 private key: {e}")))?;
                let signing = p521::ecdsa::SigningKey::from_slice(&secret.to_bytes())
                    .map_err(|e| SignatureError::Key(format!("invalid P-521 private key: {e}")))?;
                let verifying = p521::ecdsa::VerifyingKey::from(&signing);
                Ok(Key::Ecdsa(EcdsaMaterial::P521 {
                    verifying,
                    signing: Some(signing),
                }))
            }
        }
    }

    pub fn ecdsa_private_bytes(curve: EcdsaCurve, bytes: &[u8]) -> Result<Key, SignatureError> {
        match curve {
            EcdsaCurve::P256 => {
                let signing = p256::ecdsa::SigningKey::from_slice(bytes)
                    .map_err(|e| SignatureError::Key(format!("invalid P-256 scalar: {e}")))?;
                let verifying = *signing.verifying_key();
                Ok(Key::Ecdsa(EcdsaMaterial::P256 {
                    verifying,
                    signing: Some(signing),
                }))
            }
            EcdsaCurve::P384 => {
                let signing = p384::ecdsa::SigningKey::from_slice(bytes)
                    .map_err(|e| SignatureError::Key(format!("invalid P-384 scalar: {e}")))?;
                let verifying = *signing.verifying_key();
                Ok(Key::Ecdsa(EcdsaMaterial::P384 {
                    verifying,
                    signing: Some(signing),
                }))
            }
            EcdsaCurve::P521 => {
                let signing = p521::ecdsa::SigningKey::from_slice(bytes)
                    .map_err(|e| SignatureError::Key(format!("invalid P-521 scalar: {e}")))?;
                let verifying = p521::ecdsa::VerifyingKey::from(&signing);
                Ok(Key::Ecdsa(EcdsaMaterial::P521 {
                    verifying,
                    signing: Some(signing),
                }))
            }
        }
    }

    pub fn ecdsa_public_der(curve: EcdsaCurve, der: &[u8]) -> Result<Key, SignatureError> {
        Key::ecdsa_public_bytes(curve, der).or_else(|_| match curve {
            EcdsaCurve::P256 => {
                let public = p256::PublicKey::from_public_key_der(der)
                    .map_err(|e| SignatureError::Key(format!("invalid P-256 public key: {e}")))?;
                Ok(Key::Ecdsa(EcdsaMaterial::P256 {
                    verifying: p256::ecdsa::VerifyingKey::from(public),
                    signing: None,
                }))
            }
            EcdsaCurve::P384 => {
                let public = p384::PublicKey::from_public_key_der(der)
                    .map_err(|e| SignatureError::Key(format!("invalid P-384 public key: {e}")))?;
                Ok(Key::Ecdsa(EcdsaMaterial::P384 {
                    verifying: p384::ecdsa::VerifyingKey::from(public),
                    signing: None,
                }))
            }
            EcdsaCurve::P521 => {
                let public = p521::PublicKey::from_public_key_der(der)
                    .map_err(|e| SignatureError::Key(format!("invalid P-521 public key: {e}")))?;
                let verifying = p521::ecdsa::VerifyingKey::from_sec1_bytes(&public.to_sec1_bytes())
                    .map_err(|e| SignatureError::Key(format!("invalid P-521 public key: {e}")))?;
                Ok(Key::Ecdsa(EcdsaMaterial::P521 {
                    verifying,
                    signing: None,
                }))
            }
        })
    }

    /// EC public key from the uncompressed SEC1 point bytes carried in
    /// `dsig11:PublicKey`.
    pub fn ecdsa_public_bytes(curve: EcdsaCurve, bytes: &[u8]) -> Result<Key, SignatureError> {
        match curve {
            EcdsaCurve::P256 => {
                let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
                    .map_err(|e| SignatureError::Key(format!("invalid P-256 point: {e}")))?;
                Ok(Key::Ecdsa(EcdsaMaterial::P256 {
                    verifying,
                    signing: None,
                }))
            }
            EcdsaCurve::P384 => {
                let verifying = p384::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
                    .map_err(|e| SignatureError::Key(format!("invalid P-384 point: {e}")))?;
                Ok(Key::Ecdsa(EcdsaMaterial::P384 {
                    verifying,
                    signing: None,
                }))
            }
            EcdsaCurve::P521 => {
                let verifying = p521::ecdsa::VerifyingKey::from_sec1_bytes(bytes)
                    .map_err(|e| SignatureError::Key(format!("invalid P-521 point: {e}")))?;
                Ok(Key::Ecdsa(EcdsaMaterial::P521 {
                    verifying,
                    signing: None,
                }))
            }
        }
    }

    pub fn dsa_public_components(
        p: &[u8],
        q: &[u8],
        g: &[u8],
        y: &[u8],
    ) -> Result<Key, SignatureError> {
        let components = dsa::Components::from_components(
            bytes_to_biguint(p),
            bytes_to_biguint(q),
            bytes_to_biguint(g),
        )
        .map_err(|_| SignatureError::Key("invalid DSA parameters".into()))?;
        let verifying = dsa::VerifyingKey::from_components(components, bytes_to_biguint(y))
            .map_err(|_| SignatureError::Key("invalid DSA public component".into()))?;
        Ok(Key::Dsa {
            verifying,
            signing: None,
        })
    }

    pub fn dsa_private_components(
        p: &[u8],
        q: &[u8],
        g: &[u8],
        y: &[u8],
        x: &[u8],
    ) -> Result<Key, SignatureError> {
        let components = dsa::Components::from_components(
            bytes_to_biguint(p),
            bytes_to_biguint(q),
            bytes_to_biguint(g),
        )
        .map_err(|_| SignatureError::Key("invalid DSA parameters".into()))?;
        let verifying = dsa::VerifyingKey::from_components(components, bytes_to_biguint(y))
            .map_err(|_| SignatureError::Key("invalid DSA public component".into()))?;
        let signing = dsa::SigningKey::from_components(verifying.clone(), bytes_to_biguint(x))
            .map_err(|_| SignatureError::Key("invalid DSA private component".into()))?;
        Ok(Key::Dsa {
            verifying,
            signing: Some(signing),
        })
    }

    pub(crate) fn hmac_secret(&self) -> Option<&[u8]> {
        match self {
            Key::Hmac(secret) => Some(secret),
            _ => None,
        }
    }

    pub(crate) fn rsa_private(&self) -> Option<&RsaPrivateKey> {
        match self {
            Key::Rsa { private, .. } => private.as_ref(),
            _ => None,
        }
    }

    pub(crate) fn rsa_public(&self) -> Option<&RsaPublicKey> {
        match self {
            Key::Rsa { public, .. } => Some(public),
            _ => None,
        }
    }

    pub(crate) fn ecdsa_material(&self) -> Option<&EcdsaMaterial> {
        match self {
            Key::Ecdsa(m) => Some(m),
            _ => None,
        }
    }

    pub(crate) fn dsa_keys(&self) -> Option<(&dsa::VerifyingKey, Option<&dsa::SigningKey>)> {
        match self {
            Key::Dsa { verifying, signing } => Some((verifying, signing.as_ref())),
            _ => None,
        }
    }

    pub(crate) fn pq_material(&self) -> Option<(PqParam, Option<&[u8]>)> {
        match self {
            Key::Pq {
                param, private_der, ..
            } => Some((*param, private_der.as_deref())),
            _ => None,
        }
    }

    pub(crate) fn pq_material_full(&self) -> Option<PqMaterial<'_>> {
        match self {
            Key::Pq {
                param,
                public_der,
                private_der,
            } => Some((*param, public_der.as_deref(), private_der.as_deref())),
            _ => None,
        }
    }
}
