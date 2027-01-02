//! Cryptographic primitives, transforms, and reference resolution for
//! XML Signature.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::{Hmac, Mac};
use rsa::sha2::digest::FixedOutputReset as RsaFixedOutputReset;
use rsa::sha2::Digest as RsaDigest;
use rsa::Pkcs1v15Sign;
use sha2::Digest;

use crate::c14n_extra::{canonicalize_node, C14nAlgorithm, C14nOptions};
use crate::document::{Document, NodeId, NodeKind};

use super::model::*;
use super::pq::{self, PqParam};
use super::{Key, SignatureError, SignatureResult};

pub(crate) const C14N_10: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
pub(crate) const C14N_10_COMMENTS: &str =
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";
pub(crate) const C14N_11: &str = "http://www.w3.org/2006/12/xml-c14n11";
pub(crate) const C14N_11_COMMENTS: &str = "http://www.w3.org/2006/12/xml-c14n11#WithComments";
pub(crate) const EXC_C14N_10: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub(crate) const EXC_C14N_10_COMMENTS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
pub(crate) const ENVELOPED_SIGNATURE: &str =
    "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
pub(crate) const BASE64_TRANSFORM: &str = "http://www.w3.org/2000/09/xmldsig#base64";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HashAlg {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
}

impl HashAlg {
    fn bits(self) -> usize {
        match self {
            HashAlg::Sha1 => 160,
            HashAlg::Sha224 => 224,
            HashAlg::Sha256 => 256,
            HashAlg::Sha384 => 384,
            HashAlg::Sha512 => 512,
            HashAlg::Sha3_224 => 224,
            HashAlg::Sha3_256 => 256,
            HashAlg::Sha3_384 => 384,
            HashAlg::Sha3_512 => 512,
        }
    }
}

pub(crate) fn digest_uri_alg(uri: &str) -> SignatureResult<HashAlg> {
    match uri {
        "http://www.w3.org/2000/09/xmldsig#sha1" => Ok(HashAlg::Sha1),
        "http://www.w3.org/2001/04/xmldsig-more#sha224" => Ok(HashAlg::Sha224),
        "http://www.w3.org/2001/04/xmlenc#sha256" => Ok(HashAlg::Sha256),
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => Ok(HashAlg::Sha384),
        "http://www.w3.org/2001/04/xmlenc#sha512" => Ok(HashAlg::Sha512),
        "http://www.w3.org/2007/05/xmldsig-more#sha3-224" => Ok(HashAlg::Sha3_224),
        "http://www.w3.org/2007/05/xmldsig-more#sha3-256" => Ok(HashAlg::Sha3_256),
        "http://www.w3.org/2007/05/xmldsig-more#sha3-384" => Ok(HashAlg::Sha3_384),
        "http://www.w3.org/2007/05/xmldsig-more#sha3-512" => Ok(HashAlg::Sha3_512),
        other => Err(SignatureError::UnknownAlgorithm {
            category: "digest".into(),
            uri: other.to_string(),
        }),
    }
}

pub(crate) fn hash_bytes(alg: HashAlg, data: &[u8]) -> Vec<u8> {
    match alg {
        HashAlg::Sha1 => sha1::Sha1::digest(data).to_vec(),
        HashAlg::Sha224 => sha2::Sha224::digest(data).to_vec(),
        HashAlg::Sha256 => sha2::Sha256::digest(data).to_vec(),
        HashAlg::Sha384 => sha2::Sha384::digest(data).to_vec(),
        HashAlg::Sha512 => sha2::Sha512::digest(data).to_vec(),
        HashAlg::Sha3_224 => <sha3::Sha3_224 as sha3::Digest>::digest(data).to_vec(),
        HashAlg::Sha3_256 => <sha3::Sha3_256 as sha3::Digest>::digest(data).to_vec(),
        HashAlg::Sha3_384 => <sha3::Sha3_384 as sha3::Digest>::digest(data).to_vec(),
        HashAlg::Sha3_512 => <sha3::Sha3_512 as sha3::Digest>::digest(data).to_vec(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Method {
    Rsa(HashAlg),
    RsaPss(HashAlg),
    Hmac(HashAlg),
    Ecdsa(HashAlg),
    Dsa(HashAlg),
    Pq(PqParam),
}

pub(crate) fn signature_method(uri: &str) -> SignatureResult<Method> {
    Ok(match uri {
        "http://www.w3.org/2000/09/xmldsig#rsa-sha1" => Method::Rsa(HashAlg::Sha1),
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224" => Method::Rsa(HashAlg::Sha224),
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" => Method::Rsa(HashAlg::Sha256),
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" => Method::Rsa(HashAlg::Sha384),
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" => Method::Rsa(HashAlg::Sha512),
        "http://www.w3.org/2007/05/xmldsig-more#sha1-rsa-MGF1" => Method::RsaPss(HashAlg::Sha1),
        "http://www.w3.org/2007/05/xmldsig-more#sha224-rsa-MGF1" => Method::RsaPss(HashAlg::Sha224),
        "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1" => Method::RsaPss(HashAlg::Sha256),
        "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1" => Method::RsaPss(HashAlg::Sha384),
        "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1" => Method::RsaPss(HashAlg::Sha512),
        "http://www.w3.org/2007/05/xmldsig-more#sha3-224-rsa-MGF1" => {
            Method::RsaPss(HashAlg::Sha3_224)
        }
        "http://www.w3.org/2007/05/xmldsig-more#sha3-256-rsa-MGF1" => {
            Method::RsaPss(HashAlg::Sha3_256)
        }
        "http://www.w3.org/2007/05/xmldsig-more#sha3-384-rsa-MGF1" => {
            Method::RsaPss(HashAlg::Sha3_384)
        }
        "http://www.w3.org/2007/05/xmldsig-more#sha3-512-rsa-MGF1" => {
            Method::RsaPss(HashAlg::Sha3_512)
        }
        "http://www.w3.org/2000/09/xmldsig#hmac-sha1" => Method::Hmac(HashAlg::Sha1),
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha224" => Method::Hmac(HashAlg::Sha224),
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256" => Method::Hmac(HashAlg::Sha256),
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384" => Method::Hmac(HashAlg::Sha384),
        "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512" => Method::Hmac(HashAlg::Sha512),
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1" => Method::Ecdsa(HashAlg::Sha1),
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha224" => Method::Ecdsa(HashAlg::Sha224),
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" => Method::Ecdsa(HashAlg::Sha256),
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384" => Method::Ecdsa(HashAlg::Sha384),
        "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512" => Method::Ecdsa(HashAlg::Sha512),
        "http://www.w3.org/2000/09/xmldsig#dsa-sha1" => Method::Dsa(HashAlg::Sha1),
        "http://www.w3.org/2009/xmldsig11#dsa-sha256" => Method::Dsa(HashAlg::Sha256),
        other if pq::is_pq_uri(other) => {
            Method::Pq(PqParam::from_uri(other).expect("checked PQ URI"))
        }
        other => {
            return Err(SignatureError::UnknownAlgorithm {
                category: "signature_method".into(),
                uri: other.to_string(),
            })
        }
    })
}

pub(crate) fn c14n_options(
    uri: &str,
    inclusive_namespaces: &[String],
) -> SignatureResult<C14nOptions> {
    let opts = match uri {
        C14N_10 => C14nOptions {
            with_comments: false,
            algorithm: C14nAlgorithm::Inclusive10,
            inclusive_namespaces: Vec::new(),
        },
        C14N_10_COMMENTS => C14nOptions {
            with_comments: true,
            algorithm: C14nAlgorithm::Inclusive10,
            inclusive_namespaces: Vec::new(),
        },
        C14N_11 => C14nOptions {
            with_comments: false,
            algorithm: C14nAlgorithm::Inclusive11,
            inclusive_namespaces: Vec::new(),
        },
        C14N_11_COMMENTS => C14nOptions {
            with_comments: true,
            algorithm: C14nAlgorithm::Inclusive11,
            inclusive_namespaces: Vec::new(),
        },
        EXC_C14N_10 => C14nOptions {
            with_comments: false,
            algorithm: C14nAlgorithm::Exclusive10,
            inclusive_namespaces: inclusive_namespaces.to_vec(),
        },
        EXC_C14N_10_COMMENTS => C14nOptions {
            with_comments: true,
            algorithm: C14nAlgorithm::Exclusive10,
            inclusive_namespaces: inclusive_namespaces.to_vec(),
        },
        other => {
            return Err(SignatureError::UnknownAlgorithm {
                category: "canonicalization".into(),
                uri: other.to_string(),
            })
        }
    };
    Ok(opts)
}

fn is_c14n_uri(uri: &str) -> bool {
    matches!(
        uri,
        C14N_10
            | C14N_10_COMMENTS
            | C14N_11
            | C14N_11_COMMENTS
            | EXC_C14N_10
            | EXC_C14N_10_COMMENTS
    )
}

fn hmac_truncate_bits(alg: HashAlg, output_len: Option<u32>) -> SignatureResult<Option<usize>> {
    let Some(bits) = output_len else {
        return Ok(None);
    };
    if bits % 8 != 0 {
        return Err(SignatureError::Signing(format!(
            "HMACOutputLength ({bits}) must be a multiple of 8"
        )));
    }
    let min = (alg.bits() / 2).max(80);
    if (bits as usize) < min {
        return Err(SignatureError::Signing(format!(
            "HMACOutputLength ({bits}) below minimum of {min} bits"
        )));
    }
    Ok(Some((bits / 8) as usize))
}

fn hmac_compute(alg: HashAlg, secret: &[u8], data: &[u8]) -> SignatureResult<Vec<u8>> {
    macro_rules! compute {
        ($d:ty) => {{
            let mut mac =
                <Hmac<$d> as Mac>::new_from_slice(secret).expect("HMAC accepts any key length");
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        }};
    }
    match alg {
        HashAlg::Sha1 => Ok(compute!(sha1::Sha1)),
        HashAlg::Sha224 => Ok(compute!(sha2::Sha224)),
        HashAlg::Sha256 => Ok(compute!(sha2::Sha256)),
        HashAlg::Sha384 => Ok(compute!(sha2::Sha384)),
        HashAlg::Sha512 => Ok(compute!(sha2::Sha512)),
        HashAlg::Sha3_224 | HashAlg::Sha3_256 | HashAlg::Sha3_384 | HashAlg::Sha3_512 => Err(
            SignatureError::Unsupported("HMAC with SHA-3 is not supported".into()),
        ),
    }
}

fn rsa_sign_with<D: RsaDigest + rsa::pkcs8::AssociatedOid>(
    key: &Key,
    data: &[u8],
) -> SignatureResult<Vec<u8>> {
    let private = key
        .rsa_private()
        .ok_or_else(|| SignatureError::Key("RSA signing requires a private key".into()))?;
    let digest = D::digest(data);
    private
        .sign(Pkcs1v15Sign::new::<D>(), &digest)
        .map_err(|e| SignatureError::Signing(format!("RSA signing failed: {e}")))
}

fn rsa_verify_with<D: RsaDigest + rsa::pkcs8::AssociatedOid>(
    key: &Key,
    data: &[u8],
    signature: &[u8],
) -> SignatureResult<bool> {
    let public = key
        .rsa_public()
        .ok_or_else(|| SignatureError::Key("RSA verification requires an RSA key".into()))?;
    let digest = D::digest(data);
    Ok(public
        .verify(Pkcs1v15Sign::new::<D>(), &digest, signature)
        .is_ok())
}

fn rsa_pss_sign_with<D>(key: &Key, data: &[u8]) -> SignatureResult<Vec<u8>>
where
    D: RsaDigest + RsaFixedOutputReset,
{
    let private = key
        .rsa_private()
        .ok_or_else(|| SignatureError::Key("RSA signing requires a private key".into()))?;
    private
        .pss_sign::<D>(data)
        .map_err(|e| SignatureError::Signing(format!("RSA-PSS signing failed: {e}")))
}

fn rsa_pss_verify_with<D>(key: &Key, data: &[u8], signature: &[u8]) -> SignatureResult<bool>
where
    D: RsaDigest + RsaFixedOutputReset,
{
    let public = key
        .rsa_public()
        .ok_or_else(|| SignatureError::Key("RSA verification requires an RSA key".into()))?;
    Ok(public.pss_verify::<D>(data, signature).is_ok())
}

pub(crate) fn sign_bytes(
    method_uri: &str,
    hmac_output_length: Option<u32>,
    data: &[u8],
    key: &Key,
    context: &[u8],
) -> SignatureResult<Vec<u8>> {
    let method = signature_method(method_uri)?;
    match method {
        Method::Pq(_) => pq::sign(method_uri, data, key, context),
        Method::Rsa(alg) => {
            let out = match alg {
                HashAlg::Sha1 => rsa_sign_with::<rsa_sha1::Sha1>(key, data)?,
                HashAlg::Sha224 => rsa_sign_with::<rsa::sha2::Sha224>(key, data)?,
                HashAlg::Sha256 => rsa_sign_with::<rsa::sha2::Sha256>(key, data)?,
                HashAlg::Sha384 => rsa_sign_with::<rsa::sha2::Sha384>(key, data)?,
                HashAlg::Sha512 => rsa_sign_with::<rsa::sha2::Sha512>(key, data)?,
                HashAlg::Sha3_224 | HashAlg::Sha3_256 | HashAlg::Sha3_384 | HashAlg::Sha3_512 => {
                    return Err(SignatureError::Unsupported(
                        "RSA PKCS#1 v1.5 with SHA-3 is not registered".into(),
                    ))
                }
            };
            Ok(out)
        }
        Method::RsaPss(alg) => {
            let out = match alg {
                HashAlg::Sha1 => rsa_pss_sign_with::<rsa_sha1::Sha1>(key, data)?,
                HashAlg::Sha224 => rsa_pss_sign_with::<rsa::sha2::Sha224>(key, data)?,
                HashAlg::Sha256 => rsa_pss_sign_with::<rsa::sha2::Sha256>(key, data)?,
                HashAlg::Sha384 => rsa_pss_sign_with::<rsa::sha2::Sha384>(key, data)?,
                HashAlg::Sha512 => rsa_pss_sign_with::<rsa::sha2::Sha512>(key, data)?,
                HashAlg::Sha3_224 => rsa_pss_sign_with::<sha3::Sha3_224>(key, data)?,
                HashAlg::Sha3_256 => rsa_pss_sign_with::<sha3::Sha3_256>(key, data)?,
                HashAlg::Sha3_384 => rsa_pss_sign_with::<sha3::Sha3_384>(key, data)?,
                HashAlg::Sha3_512 => rsa_pss_sign_with::<sha3::Sha3_512>(key, data)?,
            };
            Ok(out)
        }
        Method::Hmac(alg) => {
            let secret = key
                .hmac_secret()
                .ok_or_else(|| SignatureError::Key("HMAC requires a secret".into()))?;
            let trunc = hmac_truncate_bits(alg, hmac_output_length)?;
            let mut full = hmac_compute(alg, secret, data)?;
            if let Some(n) = trunc {
                full.truncate(n);
            }
            Ok(full)
        }
        Method::Ecdsa(alg) => {
            let raw_digest = hash_bytes(alg, data);
            match key.ecdsa_material() {
                Some(super::EcdsaMaterial::P256 {
                    signing: Some(signing),
                    ..
                }) => {
                    use p256::ecdsa::signature::hazmat::PrehashSigner;
                    let digest = ecdsa_prehash(32, &raw_digest);
                    let sig: p256::ecdsa::Signature =
                        signing.sign_prehash(&digest).map_err(|e| {
                            SignatureError::Signing(format!("ECDSA signing failed: {e}"))
                        })?;
                    Ok(sig.to_bytes().to_vec())
                }
                Some(super::EcdsaMaterial::P384 {
                    signing: Some(signing),
                    ..
                }) => {
                    use p384::ecdsa::signature::hazmat::PrehashSigner;
                    let digest = ecdsa_prehash(48, &raw_digest);
                    let sig: p384::ecdsa::Signature =
                        signing.sign_prehash(&digest).map_err(|e| {
                            SignatureError::Signing(format!("ECDSA signing failed: {e}"))
                        })?;
                    Ok(sig.to_bytes().to_vec())
                }
                Some(super::EcdsaMaterial::P521 {
                    signing: Some(signing),
                    ..
                }) => {
                    use p521::ecdsa::signature::hazmat::PrehashSigner;
                    let digest = ecdsa_prehash(66, &raw_digest);
                    let sig: p521::ecdsa::Signature =
                        signing.sign_prehash(&digest).map_err(|e| {
                            SignatureError::Signing(format!("ECDSA signing failed: {e}"))
                        })?;
                    Ok(sig.to_bytes().to_vec())
                }
                Some(_) => Err(SignatureError::Key(
                    "ECDSA signing requires a private key".into(),
                )),
                None => Err(SignatureError::Key(
                    "ECDSA signature method requires an EC key".into(),
                )),
            }
        }
        Method::Dsa(alg) => {
            let digest = hash_bytes(alg, data);
            let (verifying, signing) = key
                .dsa_keys()
                .ok_or_else(|| SignatureError::Key("DSA requires a DSA key".into()))?;
            let signing = signing
                .ok_or_else(|| SignatureError::Key("DSA signing requires a private key".into()))?;
            let sig = match alg {
                HashAlg::Sha1 => signing.sign_prehashed_rfc6979::<sha1::Sha1>(&digest),
                HashAlg::Sha256 => signing.sign_prehashed_rfc6979::<sha2::Sha256>(&digest),
                other => {
                    return Err(SignatureError::Unsupported(format!(
                        "DSA with SHA-{other:?}"
                    )))
                }
            }
            .map_err(|e| SignatureError::Signing(format!("DSA signing failed: {e}")))?;
            let q = verifying.components().q();
            let n_bytes = q.bits().div_ceil(8);
            let mut out = i2osp(sig.r(), n_bytes)?;
            out.extend_from_slice(&i2osp(sig.s(), n_bytes)?);
            Ok(out)
        }
    }
}

pub(crate) fn verify_bytes(
    method_uri: &str,
    hmac_output_length: Option<u32>,
    data: &[u8],
    key: &Key,
    signature: &[u8],
    context: &[u8],
) -> SignatureResult<bool> {
    let method = signature_method(method_uri)?;
    match method {
        Method::Pq(_) => pq::verify(method_uri, data, key, signature, context),
        Method::Rsa(alg) => match alg {
            HashAlg::Sha1 => rsa_verify_with::<rsa_sha1::Sha1>(key, data, signature),
            HashAlg::Sha224 => rsa_verify_with::<rsa::sha2::Sha224>(key, data, signature),
            HashAlg::Sha256 => rsa_verify_with::<rsa::sha2::Sha256>(key, data, signature),
            HashAlg::Sha384 => rsa_verify_with::<rsa::sha2::Sha384>(key, data, signature),
            HashAlg::Sha512 => rsa_verify_with::<rsa::sha2::Sha512>(key, data, signature),
            HashAlg::Sha3_224 | HashAlg::Sha3_256 | HashAlg::Sha3_384 | HashAlg::Sha3_512 => Err(
                SignatureError::Unsupported("RSA PKCS#1 v1.5 with SHA-3 is not registered".into()),
            ),
        },
        Method::RsaPss(alg) => match alg {
            HashAlg::Sha1 => rsa_pss_verify_with::<rsa_sha1::Sha1>(key, data, signature),
            HashAlg::Sha224 => rsa_pss_verify_with::<rsa::sha2::Sha224>(key, data, signature),
            HashAlg::Sha256 => rsa_pss_verify_with::<rsa::sha2::Sha256>(key, data, signature),
            HashAlg::Sha384 => rsa_pss_verify_with::<rsa::sha2::Sha384>(key, data, signature),
            HashAlg::Sha512 => rsa_pss_verify_with::<rsa::sha2::Sha512>(key, data, signature),
            HashAlg::Sha3_224 => rsa_pss_verify_with::<sha3::Sha3_224>(key, data, signature),
            HashAlg::Sha3_256 => rsa_pss_verify_with::<sha3::Sha3_256>(key, data, signature),
            HashAlg::Sha3_384 => rsa_pss_verify_with::<sha3::Sha3_384>(key, data, signature),
            HashAlg::Sha3_512 => rsa_pss_verify_with::<sha3::Sha3_512>(key, data, signature),
        },
        Method::Hmac(alg) => {
            let secret = key
                .hmac_secret()
                .ok_or_else(|| SignatureError::Key("HMAC requires a secret".into()))?;
            let trunc = hmac_truncate_bits(alg, hmac_output_length)?;
            let mut expected = hmac_compute(alg, secret, data)?;
            if let Some(n) = trunc {
                expected.truncate(n);
            }
            Ok(constant_time_eq(&expected, signature))
        }
        Method::Ecdsa(alg) => {
            let raw_digest = hash_bytes(alg, data);
            match key.ecdsa_material() {
                Some(super::EcdsaMaterial::P256 { verifying, .. }) => {
                    use p256::ecdsa::signature::hazmat::PrehashVerifier;
                    let digest = ecdsa_prehash(32, &raw_digest);
                    let sig = p256::ecdsa::Signature::from_slice(signature).map_err(|_| {
                        SignatureError::Verification("malformed ECDSA signature".into())
                    })?;
                    Ok(verifying.verify_prehash(&digest, &sig).is_ok())
                }
                Some(super::EcdsaMaterial::P384 { verifying, .. }) => {
                    use p384::ecdsa::signature::hazmat::PrehashVerifier;
                    let digest = ecdsa_prehash(48, &raw_digest);
                    let sig = p384::ecdsa::Signature::from_slice(signature).map_err(|_| {
                        SignatureError::Verification("malformed ECDSA signature".into())
                    })?;
                    Ok(verifying.verify_prehash(&digest, &sig).is_ok())
                }
                Some(super::EcdsaMaterial::P521 { verifying, .. }) => {
                    use p521::ecdsa::signature::hazmat::PrehashVerifier;
                    let digest = ecdsa_prehash(66, &raw_digest);
                    let sig = p521::ecdsa::Signature::from_slice(signature).map_err(|_| {
                        SignatureError::Verification("malformed ECDSA signature".into())
                    })?;
                    Ok(verifying.verify_prehash(&digest, &sig).is_ok())
                }
                None => Err(SignatureError::Key(
                    "ECDSA signature method requires an EC key".into(),
                )),
            }
        }
        Method::Dsa(alg) => {
            let digest = hash_bytes(alg, data);
            let (verifying, _) = key
                .dsa_keys()
                .ok_or_else(|| SignatureError::Key("DSA requires a DSA key".into()))?;
            let q = verifying.components().q();
            let n_bytes = q.bits().div_ceil(8);
            if signature.len() != 2 * n_bytes {
                return Ok(false);
            }
            let r = dsa::BigUint::from_bytes_be(&signature[..n_bytes]);
            let s = dsa::BigUint::from_bytes_be(&signature[n_bytes..]);
            let sig = match dsa::Signature::from_components(r, s) {
                Ok(sig) => sig,
                Err(_) => return Ok(false),
            };
            use dsa::signature::hazmat::PrehashVerifier;
            Ok(verifying.verify_prehash(&digest, &sig).is_ok())
        }
    }
}

fn ecdsa_prehash(curve_bytes: usize, digest: &[u8]) -> Vec<u8> {
    if digest.len() < curve_bytes {
        let mut out = vec![0u8; curve_bytes - digest.len()];
        out.extend_from_slice(digest);
        out
    } else {
        digest.to_vec()
    }
}

fn i2osp(value: &dsa::BigUint, length: usize) -> SignatureResult<Vec<u8>> {
    let bytes = value.to_bytes_be();
    if bytes.len() > length {
        return Err(SignatureError::Signing("I2OSP: integer too large".into()));
    }
    let mut out = vec![0u8; length];
    out[length - bytes.len()..].copy_from_slice(&bytes);
    Ok(out)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---- reference resolution and transforms ------------------------------

#[allow(clippy::large_enum_variant)]
enum TransformValue {
    Node { document: Document, root: NodeId },
    Octets(Vec<u8>),
}

fn find_element_by_id(doc: &Document, id: &str) -> SignatureResult<NodeId> {
    let mut matches = Vec::new();
    let mut stack = vec![doc.root()];
    while let Some(node) = stack.pop() {
        if doc.node_kind(node).ok() == Some(NodeKind::Element) {
            for attr in doc.attributes(node).map_err(SignatureError::from)? {
                let is_id_attr = (attr.name.namespace.as_deref()
                    == Some("http://www.w3.org/XML/1998/namespace")
                    && attr.name.local == "id")
                    || ((attr.name.namespace.is_none())
                        && (attr.name.local == "Id" || attr.name.local == "ID"));
                if is_id_attr && attr.value == id {
                    matches.push(node);
                    break;
                }
            }
            if let Ok(children) = doc.child_ids(node) {
                for child in children.into_iter().rev() {
                    stack.push(child);
                }
            }
        }
    }
    match matches.len() {
        0 => Err(SignatureError::ReferenceNotFound(format!("#{id}"))),
        1 => Ok(matches[0]),
        n => Err(SignatureError::AmbiguousId(format!(
            "{id:?} matches {n} elements"
        ))),
    }
}

fn resolve_reference(doc: &Document, uri: Option<&str>) -> SignatureResult<TransformValue> {
    let resolved = uri.unwrap_or("");
    if resolved.is_empty() {
        return Ok(TransformValue::Node {
            document: doc.clone(),
            root: doc.root(),
        });
    }
    if let Some(fragment) = resolved.strip_prefix('#') {
        let id = if fragment == "xpointer(/)" {
            return Ok(TransformValue::Node {
                document: doc.clone(),
                root: doc.root(),
            });
        } else if fragment.starts_with("xpointer(id(") && fragment.ends_with("))") {
            let inner = &fragment["xpointer(id(".len()..fragment.len() - 2];
            inner
                .trim()
                .trim_matches('\'')
                .trim_matches('"')
                .to_string()
        } else {
            fragment.to_string()
        };
        let node = find_element_by_id(doc, &id)?;
        return Ok(TransformValue::Node {
            document: doc.clone(),
            root: node,
        });
    }
    Ok(TransformValue::Octets(resolved.as_bytes().to_vec()))
}

fn node_to_octets(value: TransformValue) -> SignatureResult<Vec<u8>> {
    match value {
        TransformValue::Octets(bytes) => Ok(bytes),
        TransformValue::Node { document, root } => {
            let opts = c14n_options(C14N_10, &[])?;
            canonicalize_node(&document, root, &opts)
                .map(|s| s.into_bytes())
                .map_err(|e| SignatureError::Canonicalization(e.to_string()))
        }
    }
}

fn octets_to_node(bytes: &[u8]) -> SignatureResult<TransformValue> {
    let doc = Document::parse(bytes)
        .map_err(|e| SignatureError::Transform(format!("cannot parse octet input as XML: {e}")))?;
    let root = doc.root();
    Ok(TransformValue::Node {
        document: doc,
        root,
    })
}

pub(crate) fn is_descendant(doc: &Document, node: NodeId, ancestor: NodeId) -> bool {
    let mut current = Some(node);
    while let Some(id) = current {
        if id == ancestor {
            return true;
        }
        current = doc.parent(id).ok().flatten();
    }
    false
}

/// The transform allowlist: enveloped-signature, base64 and the six
/// supported canonicalization algorithms. Any other transform —
/// XPath, XSLT, XInclude, arbitrary extension transforms — is refused
/// rather than ignored: those can select or rewrite document content in
/// ways the verifier cannot predict (the XML Signature "transform
/// confusion" attack surface).
pub(crate) fn is_allowed_transform(uri: &str) -> bool {
    uri == ENVELOPED_SIGNATURE || uri == BASE64_TRANSFORM || is_c14n_uri(uri)
}

/// The document element a reference targets, when it resolves to one
/// (URI `""`, `#xpointer(/)`, `#id` / `#xpointer(id('id'))`); `None` for
/// an octet reference (no document subtree is covered).
pub(crate) fn reference_target(
    doc: &Document,
    reference: &Reference,
) -> SignatureResult<Option<NodeId>> {
    match resolve_reference(doc, reference.uri.as_deref())? {
        TransformValue::Node { root, .. } => Ok(Some(root)),
        TransformValue::Octets(_) => Ok(None),
    }
}

fn apply_transform(
    value: TransformValue,
    transform: &Transform,
    signature_element: Option<NodeId>,
) -> SignatureResult<TransformValue> {
    let uri = transform.algorithm.as_str();
    if !is_allowed_transform(uri) {
        return Err(SignatureError::UnsupportedTransform(uri.to_string()));
    }
    if uri == ENVELOPED_SIGNATURE {
        let value = match value {
            TransformValue::Octets(bytes) => octets_to_node(&bytes)?,
            node => node,
        };
        let TransformValue::Node { mut document, root } = value else {
            unreachable!()
        };
        if let Some(sig) = signature_element {
            if is_descendant(&document, sig, root)
                && document.node_kind(sig).ok() == Some(NodeKind::Element)
            {
                document.remove_node(sig).map_err(SignatureError::from)?;
            }
        }
        return Ok(TransformValue::Node { document, root });
    }
    if uri == BASE64_TRANSFORM {
        let bytes = node_to_octets(value)?;
        let text = String::from_utf8_lossy(&bytes);
        let stripped: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let decoded = B64
            .decode(stripped.as_bytes())
            .map_err(|e| SignatureError::Transform(format!("base64 decode failed: {e}")))?;
        return Ok(TransformValue::Octets(decoded));
    }
    if is_c14n_uri(uri) {
        let value = match value {
            TransformValue::Octets(bytes) => octets_to_node(&bytes)?,
            node => node,
        };
        let TransformValue::Node { document, root } = value else {
            unreachable!()
        };
        let opts = c14n_options(uri, &transform.inclusive_namespaces)?;
        let out = canonicalize_node(&document, root, &opts)
            .map_err(|e| SignatureError::Canonicalization(e.to_string()))?;
        return Ok(TransformValue::Octets(out.into_bytes()));
    }
    Err(SignatureError::UnsupportedTransform(uri.to_string()))
}

fn final_octets(reference: &Reference, value: TransformValue) -> SignatureResult<Vec<u8>> {
    match value {
        TransformValue::Octets(bytes) => Ok(bytes),
        TransformValue::Node { document, root } => {
            let c14n_uri = reference
                .transforms
                .as_ref()
                .and_then(|t| {
                    t.transforms
                        .iter()
                        .rev()
                        .find(|tr| is_c14n_uri(&tr.algorithm))
                })
                .map(|tr| (tr.algorithm.clone(), tr.inclusive_namespaces.clone()));
            let (uri, prefixes) = c14n_uri.unwrap_or_else(|| (C14N_10.to_string(), Vec::new()));
            let opts = c14n_options(&uri, &prefixes)?;
            let out = canonicalize_node(&document, root, &opts)
                .map_err(|e| SignatureError::Canonicalization(e.to_string()))?;
            Ok(out.into_bytes())
        }
    }
}

pub(crate) fn compute_reference_digest(
    document: &Document,
    reference: &Reference,
    signature_element: Option<NodeId>,
) -> SignatureResult<String> {
    let mut value = resolve_reference(document, reference.uri.as_deref())?;
    if let Some(transforms) = &reference.transforms {
        for transform in &transforms.transforms {
            value = apply_transform(value, transform, signature_element)?;
        }
    }
    let octets = final_octets(reference, value)?;
    let digest_uri = reference
        .digest_method
        .as_ref()
        .map(|m| m.algorithm.as_str())
        .unwrap_or("");
    let alg = digest_uri_alg(digest_uri)?;
    let digest = hash_bytes(alg, &octets);
    Ok(B64.encode(digest))
}

/// Computes a reference digest over caller-supplied detached octets
/// (XAdES `RenewedDigestsV2`), applying the reference transforms and
/// digest method. Same-document references keep using
/// [`compute_reference_digest`].
pub(crate) fn compute_reference_digest_from_octets(
    input: Vec<u8>,
    reference: &Reference,
) -> SignatureResult<String> {
    let mut value = TransformValue::Octets(input);
    if let Some(transforms) = &reference.transforms {
        for transform in &transforms.transforms {
            value = apply_transform(value, transform, None)?;
        }
    }
    let octets = final_octets(reference, value)?;
    let digest_uri = reference
        .digest_method
        .as_ref()
        .map(|m| m.algorithm.as_str())
        .unwrap_or("");
    let alg = digest_uri_alg(digest_uri)?;
    let digest = hash_bytes(alg, &octets);
    Ok(B64.encode(digest))
}

// ---- key extraction from KeyInfo --------------------------------------

fn decode_crypto_binary(text: &str) -> Option<Vec<u8>> {
    let stripped: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    B64.decode(stripped.as_bytes()).ok()
}

fn der_tlv(data: &[u8], offset: usize) -> Option<(u8, usize, usize)> {
    if offset >= data.len() {
        return None;
    }
    let tag = data[offset];
    let mut pos = offset + 1;
    if pos >= data.len() {
        return None;
    }
    let first = data[pos];
    pos += 1;
    let len = if first & 0x80 == 0 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || pos + count > data.len() {
            return None;
        }
        let mut len = 0usize;
        for byte in &data[pos..pos + count] {
            len = (len << 8) | (*byte as usize);
        }
        pos += count;
        len
    };
    let end = pos.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((tag, pos, end))
}

fn certificate_spki(cert_der: &[u8]) -> Option<Vec<u8>> {
    let (tag, start, end) = der_tlv(cert_der, 0)?;
    if tag != 0x30 {
        return None;
    }
    let (tbs_tag, tbs_start, tbs_end) = der_tlv(cert_der, start)?;
    if tbs_tag != 0x30 || tbs_end > end {
        return None;
    }
    let mut pos = tbs_start;
    // Optional [0] EXPLICIT version.
    let (tag, _child_start, child_end) = der_tlv(cert_der, pos)?;
    if tag == 0xA0 {
        pos = child_end;
    }
    // serialNumber, signature AlgorithmIdentifier, issuer, validity,
    // subject — then subjectPublicKeyInfo.
    for _ in 0..5 {
        let (_, _child_start, child_end) = der_tlv(cert_der, pos)?;
        pos = child_end;
    }
    let (spki_tag, _child_start, child_end) = der_tlv(cert_der, pos)?;
    if spki_tag != 0x30 {
        return None;
    }
    Some(cert_der[pos..child_end].to_vec())
}

pub(crate) fn extract_key_from_key_info(key_info: &KeyInfo) -> Option<Key> {
    if let Some(x509) = &key_info.x509_data {
        if let Some(cert) = x509.certificates.first() {
            if let Some(der) = decode_crypto_binary(cert) {
                if let Some(spki) = certificate_spki(&der) {
                    if let Ok(key) = Key::from_spki_der(&spki) {
                        return Some(key);
                    }
                }
            }
        }
    }
    if let Some(kv) = &key_info.key_value {
        if let Some(rsa) = &kv.rsa_key_value {
            if let (Some(m), Some(e)) = (&rsa.modulus, &rsa.exponent) {
                if let (Some(n), Some(e)) = (decode_crypto_binary(m), decode_crypto_binary(e)) {
                    if let Ok(key) = Key::rsa_public_components(&n, &e) {
                        return Some(key);
                    }
                }
            }
        }
        if let Some(dsa) = &kv.dsa_key_value {
            if let (Some(p), Some(q), Some(g), Some(y)) = (&dsa.p, &dsa.q, &dsa.g, &dsa.y) {
                if let (Some(p), Some(q), Some(g), Some(y)) = (
                    decode_crypto_binary(p),
                    decode_crypto_binary(q),
                    decode_crypto_binary(g),
                    decode_crypto_binary(y),
                ) {
                    if let Ok(key) = Key::dsa_public_components(&p, &q, &g, &y) {
                        return Some(key);
                    }
                }
            }
        }
        if let Some(ec) = &kv.ec_key_value {
            if let (Some(curve_uri), Some(public)) = (&ec.named_curve_uri, &ec.public_key) {
                if let (Some(curve), Some(point)) = (
                    crate::signature::EcdsaCurve::from_oid_urn(curve_uri),
                    decode_crypto_binary(public),
                ) {
                    if let Ok(key) = Key::ecdsa_public_bytes(curve, &point) {
                        return Some(key);
                    }
                }
            }
        }
    }
    None
}

pub(crate) fn c14n_signed_info(
    document: &Document,
    signed_info_id: NodeId,
    uri: &str,
    inclusive_namespaces: &[String],
) -> SignatureResult<String> {
    let opts = c14n_options(uri, inclusive_namespaces)?;
    canonicalize_node(document, signed_info_id, &opts)
        .map_err(|e| SignatureError::Canonicalization(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_with(uri: Option<&str>, transforms: Vec<&str>) -> Reference {
        Reference::new(
            uri.map(str::to_string),
            transforms
                .into_iter()
                .map(|algorithm| Transform {
                    algorithm: algorithm.into(),
                    xpaths: Vec::new(),
                    inclusive_namespaces: Vec::new(),
                })
                .collect(),
            "http://www.w3.org/2001/04/xmlenc#sha256".into(),
            String::new(),
        )
    }

    #[test]
    fn transform_allowlist_covers_only_the_supported_algorithms() {
        for allowed in [
            ENVELOPED_SIGNATURE,
            BASE64_TRANSFORM,
            C14N_10,
            C14N_10_COMMENTS,
            C14N_11,
            C14N_11_COMMENTS,
            EXC_C14N_10,
            EXC_C14N_10_COMMENTS,
        ] {
            assert!(is_allowed_transform(allowed), "{allowed}");
        }
        for refused in [
            "http://www.w3.org/TR/1999/REC-xpath-19991116",
            "http://www.w3.org/TR/1999/REC-xslt-19991116",
            "http://www.w3.org/2001/XInclude",
            "urn:example:extension",
        ] {
            assert!(!is_allowed_transform(refused), "{refused}");
        }
    }

    #[test]
    fn reference_digest_refuses_an_xpath_transform() {
        let doc = Document::parse(b"<r><a>1</a></r>").unwrap();
        let reference = reference_with(
            None,
            vec![
                ENVELOPED_SIGNATURE,
                "http://www.w3.org/TR/1999/REC-xpath-19991116",
            ],
        );
        let err = compute_reference_digest(&doc, &reference, None).unwrap_err();
        assert!(
            matches!(err, SignatureError::UnsupportedTransform(_)),
            "{err}"
        );
    }

    #[test]
    fn reference_resolution_refuses_a_duplicate_id_and_reports_missing_ids() {
        let doc = Document::parse(br#"<r><a Id="x"/><b Id="x"/></r>"#).unwrap();
        let duplicate = reference_with(Some("#x"), Vec::new());
        let err = compute_reference_digest(&doc, &duplicate, None).unwrap_err();
        assert!(matches!(err, SignatureError::AmbiguousId(_)), "{err}");
        let missing = reference_with(Some("#nope"), Vec::new());
        let err = compute_reference_digest(&doc, &missing, None).unwrap_err();
        assert!(matches!(err, SignatureError::ReferenceNotFound(_)), "{err}");
    }
}
