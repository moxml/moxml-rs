//! Elliptic Curve Diffie-Hellman Ephemeral-Static key agreement
//! (XML Encryption 1.1 §5.6.4).
//!
//! The originator generates an ephemeral EC key pair; both sides derive
//! the same key-encryption key from the ECDH shared secret via the
//! KeyDerivationMethod (ConcatKDF). P-256, P-384 and P-521 are
//! supported.

use rsa::rand_core::TryCryptoRng;

use crate::encryption::model::ConcatKdfParams;
use crate::encryption::rng::fill_bytes;
use crate::encryption::{EncryptionError, EncryptionResult, CONCAT_KDF_URI};
use crate::signature::{EcdsaCurve, EcdsaMaterial, Key};

use super::concat_kdf;

/// Public half of the originator's ephemeral EC key pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralPublicKey {
    /// Curve of the ephemeral key.
    pub curve: EcdsaCurve,
    /// Uncompressed SEC1 point (`0x04 || X || Y`).
    pub point: Vec<u8>,
}

impl EphemeralPublicKey {
    /// NamedCurve URN for the ephemeral key's curve (xmldsig11).
    pub fn named_curve_uri(&self) -> &'static str {
        curve_oid_urn(self.curve)
    }
}

/// NamedCurve URN for an ECDSA curve.
pub fn curve_oid_urn(curve: EcdsaCurve) -> &'static str {
    match curve {
        EcdsaCurve::P256 => "urn:oid:1.2.840.10045.3.1.7",
        EcdsaCurve::P384 => "urn:oid:1.3.132.0.34",
        EcdsaCurve::P521 => "urn:oid:1.3.132.0.35",
    }
}

fn describe_key(key: &Key) -> &'static str {
    match key {
        Key::Hmac(_) => "a raw symmetric key",
        Key::Rsa { .. } => "an RSA key",
        Key::Ecdsa(_) => "an EC key",
        Key::Dsa { .. } => "a DSA key",
        Key::Pq { .. } => "a post-quantum signature key",
        Key::MlKem { .. } => "an ML-KEM key",
    }
}

fn check_kdf(kdf_uri: &str) -> EncryptionResult<()> {
    if kdf_uri == CONCAT_KDF_URI {
        Ok(())
    } else {
        Err(EncryptionError::UnknownAlgorithm {
            category: "key_derivation".into(),
            uri: kdf_uri.to_string(),
        })
    }
}

fn curve_len(curve: EcdsaCurve) -> usize {
    curve.coordinate_bytes()
}

fn derive_key(
    shared: &[u8],
    key_length: usize,
    params: Option<&ConcatKdfParams>,
    kdf_uri: &str,
) -> EncryptionResult<Vec<u8>> {
    check_kdf(kdf_uri)?;
    concat_kdf::derive(shared, key_length, params, None)
}

fn scalar_bytes<R: TryCryptoRng + ?Sized>(rng: &mut R, len: usize) -> EncryptionResult<Vec<u8>> {
    let mut bytes = vec![0u8; len];
    fill_bytes(rng, &mut bytes)?;
    Ok(bytes)
}

/// Derives the KEK as the originator: generates an ephemeral key pair
/// on the recipient key's curve, computes the ECDH shared secret and
/// runs the key derivation function.
///
/// Returns `(derived_key, ephemeral_public_key)`.
pub fn derive_as_originator<R: TryCryptoRng + ?Sized>(
    recipient_key: &Key,
    key_length: usize,
    params: Option<&ConcatKdfParams>,
    kdf_uri: &str,
    rng: &mut R,
) -> EncryptionResult<(Vec<u8>, EphemeralPublicKey)> {
    let Key::Ecdsa(material) = recipient_key else {
        return Err(EncryptionError::Key(format!(
            "ECDH-ES requires an EC key, got {}",
            describe_key(recipient_key)
        )));
    };
    check_kdf(kdf_uri)?;
    match material {
        EcdsaMaterial::P256 { verifying, .. } => {
            use p256::elliptic_curve::sec1::ToEncodedPoint;
            let secret = loop {
                let bytes = scalar_bytes(rng, curve_len(EcdsaCurve::P256))?;
                if let Ok(secret) = p256::SecretKey::from_slice(&bytes) {
                    break secret;
                }
            };
            let public = secret.public_key();
            let shared =
                p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), *verifying.as_affine());
            let kek = derive_key(&shared.raw_secret_bytes()[..], key_length, params, kdf_uri)?;
            Ok((
                kek,
                EphemeralPublicKey {
                    curve: EcdsaCurve::P256,
                    point: public.to_encoded_point(false).as_bytes().to_vec(),
                },
            ))
        }
        EcdsaMaterial::P384 { verifying, .. } => {
            use p384::elliptic_curve::sec1::ToEncodedPoint;
            let secret = loop {
                let bytes = scalar_bytes(rng, curve_len(EcdsaCurve::P384))?;
                if let Ok(secret) = p384::SecretKey::from_slice(&bytes) {
                    break secret;
                }
            };
            let public = secret.public_key();
            let shared =
                p384::ecdh::diffie_hellman(secret.to_nonzero_scalar(), *verifying.as_affine());
            let kek = derive_key(&shared.raw_secret_bytes()[..], key_length, params, kdf_uri)?;
            Ok((
                kek,
                EphemeralPublicKey {
                    curve: EcdsaCurve::P384,
                    point: public.to_encoded_point(false).as_bytes().to_vec(),
                },
            ))
        }
        EcdsaMaterial::P521 { verifying, .. } => {
            use p521::elliptic_curve::sec1::ToEncodedPoint;
            let secret = loop {
                let bytes = scalar_bytes(rng, curve_len(EcdsaCurve::P521))?;
                if let Ok(secret) = p521::SecretKey::from_slice(&bytes) {
                    break secret;
                }
            };
            let public = secret.public_key();
            let shared =
                p521::ecdh::diffie_hellman(secret.to_nonzero_scalar(), *verifying.as_affine());
            let kek = derive_key(&shared.raw_secret_bytes()[..], key_length, params, kdf_uri)?;
            Ok((
                kek,
                EphemeralPublicKey {
                    curve: EcdsaCurve::P521,
                    point: public.to_encoded_point(false).as_bytes().to_vec(),
                },
            ))
        }
    }
}

/// Derives the KEK as the recipient from the recipient's private key
/// and the originator's public key.
pub fn derive_as_recipient(
    private_key: &Key,
    originator_key: &Key,
    key_length: usize,
    params: Option<&ConcatKdfParams>,
    kdf_uri: &str,
) -> EncryptionResult<Vec<u8>> {
    let Key::Ecdsa(material) = private_key else {
        return Err(EncryptionError::Key(format!(
            "ECDH-ES requires an EC key, got {}",
            describe_key(private_key)
        )));
    };
    let Key::Ecdsa(originator) = originator_key else {
        return Err(EncryptionError::Key(format!(
            "ECDH-ES requires an EC key, got {}",
            describe_key(originator_key)
        )));
    };
    check_kdf(kdf_uri)?;
    match (material, originator) {
        (EcdsaMaterial::P256 { signing, .. }, EcdsaMaterial::P256 { verifying, .. }) => {
            let Some(signing) = signing else {
                return Err(require_private());
            };
            let shared =
                p256::ecdh::diffie_hellman(*signing.as_nonzero_scalar(), *verifying.as_affine());
            derive_key(&shared.raw_secret_bytes()[..], key_length, params, kdf_uri)
        }
        (EcdsaMaterial::P384 { signing, .. }, EcdsaMaterial::P384 { verifying, .. }) => {
            let Some(signing) = signing else {
                return Err(require_private());
            };
            let shared =
                p384::ecdh::diffie_hellman(*signing.as_nonzero_scalar(), *verifying.as_affine());
            derive_key(&shared.raw_secret_bytes()[..], key_length, params, kdf_uri)
        }
        (EcdsaMaterial::P521 { signing, .. }, EcdsaMaterial::P521 { verifying, .. }) => {
            let Some(signing) = signing else {
                return Err(require_private());
            };
            let shared =
                p521::ecdh::diffie_hellman(*signing.as_nonzero_scalar(), *verifying.as_affine());
            derive_key(&shared.raw_secret_bytes()[..], key_length, params, kdf_uri)
        }
        _ => Err(EncryptionError::Decryption(
            "ECDH-ES key agreement failed: curve mismatch".into(),
        )),
    }
}

fn require_private() -> EncryptionError {
    EncryptionError::Key("ECDH-ES decryption requires the recipient's private key".into())
}
