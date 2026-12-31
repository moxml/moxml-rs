//! Post-quantum XML signature algorithms (draft-eastlake-rfc9231bis-xmlsec-uris-12):
//! ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) via RustCrypto.

use super::{Key, SignatureError, SignatureResult};

pub const DSIG_MORE_2026_NS: &str = "http://www.w3.org/2026/08/xmldsig-more#";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaParam {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

pub const ML_DSA_URIS: [(&str, MlDsaParam); 3] = [
    ("ml-dsa-44", MlDsaParam::MlDsa44),
    ("ml-dsa-65", MlDsaParam::MlDsa65),
    ("ml-dsa-87", MlDsaParam::MlDsa87),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlhDsaParam {
    Sha2_128s,
    Sha2_128f,
    Sha2_192s,
    Sha2_192f,
    Sha2_256s,
    Sha2_256f,
    Shake128s,
    Shake128f,
    Shake192s,
    Shake192f,
    Shake256s,
    Shake256f,
}

pub const SLH_DSA_URIS: [(&str, SlhDsaParam); 12] = [
    ("slh-dsa-sha2-128s", SlhDsaParam::Sha2_128s),
    ("slh-dsa-sha2-128f", SlhDsaParam::Sha2_128f),
    ("slh-dsa-sha2-192s", SlhDsaParam::Sha2_192s),
    ("slh-dsa-sha2-192f", SlhDsaParam::Sha2_192f),
    ("slh-dsa-sha2-256s", SlhDsaParam::Sha2_256s),
    ("slh-dsa-sha2-256f", SlhDsaParam::Sha2_256f),
    ("slh-dsa-shake-128s", SlhDsaParam::Shake128s),
    ("slh-dsa-shake-128f", SlhDsaParam::Shake128f),
    ("slh-dsa-shake-192s", SlhDsaParam::Shake192s),
    ("slh-dsa-shake-192f", SlhDsaParam::Shake192f),
    ("slh-dsa-shake-256s", SlhDsaParam::Shake256s),
    ("slh-dsa-shake-256f", SlhDsaParam::Shake256f),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqParam {
    MlDsa(MlDsaParam),
    SlhDsa(SlhDsaParam),
}

impl PqParam {
    pub fn from_uri(uri: &str) -> Option<Self> {
        let suffix = uri.strip_prefix(DSIG_MORE_2026_NS)?;
        if let Some((_, param)) = ML_DSA_URIS.iter().find(|(s, _)| *s == suffix) {
            return Some(PqParam::MlDsa(*param));
        }
        SLH_DSA_URIS
            .iter()
            .find(|(s, _)| *s == suffix)
            .map(|(_, p)| PqParam::SlhDsa(*p))
    }

    pub fn uri(self) -> String {
        match self {
            PqParam::MlDsa(p) => {
                let (slug, _) = ML_DSA_URIS.iter().find(|(_, x)| *x == p).unwrap();
                format!("{DSIG_MORE_2026_NS}{slug}")
            }
            PqParam::SlhDsa(p) => {
                let (slug, _) = SLH_DSA_URIS.iter().find(|(_, x)| *x == p).unwrap();
                format!("{DSIG_MORE_2026_NS}{slug}")
            }
        }
    }
}

pub fn is_pq_uri(uri: &str) -> bool {
    PqParam::from_uri(uri).is_some()
}

/// Try to parse a PKCS#8 DER private key for any supported PQ parameter
/// set. Returns the parameter and, when derivable, the SPKI DER public key.
pub fn parse_private_der(der: &[u8]) -> Option<(PqParam, Option<Vec<u8>>)> {
    macro_rules! try_slh {
        ($ty:ty, $param:expr) => {{
            use ml_dsa::pkcs8::{DecodePrivateKey, EncodePublicKey};
            if let Ok(sk) = slh_dsa::SigningKey::<$ty>::from_pkcs8_der(der) {
                let vk: &slh_dsa::VerifyingKey<$ty> = sk.as_ref();
                let pub_der = vk
                    .to_public_key_der()
                    .ok()
                    .map(|d| d.as_bytes().to_vec());
                return Some((PqParam::SlhDsa($param), pub_der));
            }
        }};
    }
    macro_rules! try_ml {
        ($ty:ty, $param:expr) => {{
            use ml_dsa::pkcs8::{DecodePrivateKey, EncodePublicKey};
            if let Ok(sk) = ml_dsa::SigningKey::<$ty>::from_pkcs8_der(der) {
                let vk: &ml_dsa::VerifyingKey<$ty> = sk.as_ref();
                let pub_der = vk
                    .to_public_key_der()
                    .ok()
                    .map(|d| d.as_bytes().to_vec());
                return Some((PqParam::MlDsa($param), pub_der));
            }
        }};
    }

    try_ml!(ml_dsa::MlDsa44, MlDsaParam::MlDsa44);
    try_ml!(ml_dsa::MlDsa65, MlDsaParam::MlDsa65);
    try_ml!(ml_dsa::MlDsa87, MlDsaParam::MlDsa87);
    try_slh!(slh_dsa::Sha2_128s, SlhDsaParam::Sha2_128s);
    try_slh!(slh_dsa::Sha2_128f, SlhDsaParam::Sha2_128f);
    try_slh!(slh_dsa::Sha2_192s, SlhDsaParam::Sha2_192s);
    try_slh!(slh_dsa::Sha2_192f, SlhDsaParam::Sha2_192f);
    try_slh!(slh_dsa::Sha2_256s, SlhDsaParam::Sha2_256s);
    try_slh!(slh_dsa::Sha2_256f, SlhDsaParam::Sha2_256f);
    try_slh!(slh_dsa::Shake128s, SlhDsaParam::Shake128s);
    try_slh!(slh_dsa::Shake128f, SlhDsaParam::Shake128f);
    try_slh!(slh_dsa::Shake192s, SlhDsaParam::Shake192s);
    try_slh!(slh_dsa::Shake192f, SlhDsaParam::Shake192f);
    try_slh!(slh_dsa::Shake256s, SlhDsaParam::Shake256s);
    try_slh!(slh_dsa::Shake256f, SlhDsaParam::Shake256f);
    None
}

/// Try to parse a SubjectPublicKeyInfo DER public key for any supported
/// PQ parameter set.
pub fn parse_public_der(der: &[u8]) -> Option<PqParam> {
    macro_rules! try_slh {
        ($ty:ty, $param:expr) => {{
            use ml_dsa::pkcs8::DecodePublicKey;
            if slh_dsa::VerifyingKey::<$ty>::from_public_key_der(der).is_ok() {
                return Some(PqParam::SlhDsa($param));
            }
        }};
    }
    macro_rules! try_ml {
        ($ty:ty, $param:expr) => {{
            use ml_dsa::pkcs8::DecodePublicKey;
            if ml_dsa::VerifyingKey::<$ty>::from_public_key_der(der).is_ok() {
                return Some(PqParam::MlDsa($param));
            }
        }};
    }

    try_ml!(ml_dsa::MlDsa44, MlDsaParam::MlDsa44);
    try_ml!(ml_dsa::MlDsa65, MlDsaParam::MlDsa65);
    try_ml!(ml_dsa::MlDsa87, MlDsaParam::MlDsa87);
    try_slh!(slh_dsa::Sha2_128s, SlhDsaParam::Sha2_128s);
    try_slh!(slh_dsa::Sha2_128f, SlhDsaParam::Sha2_128f);
    try_slh!(slh_dsa::Sha2_192s, SlhDsaParam::Sha2_192s);
    try_slh!(slh_dsa::Sha2_192f, SlhDsaParam::Sha2_192f);
    try_slh!(slh_dsa::Sha2_256s, SlhDsaParam::Sha2_256s);
    try_slh!(slh_dsa::Sha2_256f, SlhDsaParam::Sha2_256f);
    try_slh!(slh_dsa::Shake128s, SlhDsaParam::Shake128s);
    try_slh!(slh_dsa::Shake128f, SlhDsaParam::Shake128f);
    try_slh!(slh_dsa::Shake192s, SlhDsaParam::Shake192s);
    try_slh!(slh_dsa::Shake192f, SlhDsaParam::Shake192f);
    try_slh!(slh_dsa::Shake256s, SlhDsaParam::Shake256s);
    try_slh!(slh_dsa::Shake256f, SlhDsaParam::Shake256f);
    None
}

pub fn sign(uri: &str, data: &[u8], key: &Key, context: &[u8]) -> SignatureResult<Vec<u8>> {
    let Some(expected) = PqParam::from_uri(uri) else {
        return Err(SignatureError::UnknownAlgorithm {
            category: "signature_method".into(),
            uri: uri.into(),
        });
    };
    let (param, private_der) = key.pq_material().ok_or_else(|| {
        SignatureError::Key("post-quantum signature requires a PQ key".into())
    })?;
    if param != expected {
        return Err(SignatureError::Key(format!(
            "{uri} requires {}, got {}",
            expected.uri(),
            param.uri()
        )));
    }
    let Some(private_der) = private_der else {
        return Err(SignatureError::Key(
            "post-quantum signing requires a private key".into(),
        ));
    };

    match expected {
        PqParam::MlDsa(p) => {
            macro_rules! arm {
                ($ty:ty) => {{
                    use ml_dsa::pkcs8::DecodePrivateKey;
                    use ml_dsa::{SignatureEncoding, SigningKey};
                    let sk = SigningKey::<$ty>::from_pkcs8_der(private_der)
                        .map_err(|e| SignatureError::Signing(format!("ML-DSA key: {e}")))?;
                    let sig = sk
                        .expanded_key()
                        .sign_deterministic(data, context)
                        .map_err(|e| SignatureError::Signing(format!("ML-DSA sign: {e}")))?;
                    Ok(sig.to_vec())
                }};
            }
            match p {
                MlDsaParam::MlDsa44 => arm!(ml_dsa::MlDsa44),
                MlDsaParam::MlDsa65 => arm!(ml_dsa::MlDsa65),
                MlDsaParam::MlDsa87 => arm!(ml_dsa::MlDsa87),
            }
        }
        PqParam::SlhDsa(p) => {
            macro_rules! arm {
                ($ty:ty) => {{
                    use ml_dsa::pkcs8::DecodePrivateKey;
                    let sk = slh_dsa::SigningKey::<$ty>::from_pkcs8_der(private_der)
                        .map_err(|e| SignatureError::Signing(format!("SLH-DSA key: {e}")))?;
                    let sig = sk
                        .try_sign_with_context(data, context, None)
                        .map_err(|e| SignatureError::Signing(format!("SLH-DSA sign: {e}")))?;
                    Ok(Vec::from(&sig))
                }};
            }
            match p {
                SlhDsaParam::Sha2_128s => arm!(slh_dsa::Sha2_128s),
                SlhDsaParam::Sha2_128f => arm!(slh_dsa::Sha2_128f),
                SlhDsaParam::Sha2_192s => arm!(slh_dsa::Sha2_192s),
                SlhDsaParam::Sha2_192f => arm!(slh_dsa::Sha2_192f),
                SlhDsaParam::Sha2_256s => arm!(slh_dsa::Sha2_256s),
                SlhDsaParam::Sha2_256f => arm!(slh_dsa::Sha2_256f),
                SlhDsaParam::Shake128s => arm!(slh_dsa::Shake128s),
                SlhDsaParam::Shake128f => arm!(slh_dsa::Shake128f),
                SlhDsaParam::Shake192s => arm!(slh_dsa::Shake192s),
                SlhDsaParam::Shake192f => arm!(slh_dsa::Shake192f),
                SlhDsaParam::Shake256s => arm!(slh_dsa::Shake256s),
                SlhDsaParam::Shake256f => arm!(slh_dsa::Shake256f),
            }
        }
    }
}

pub fn verify(
    uri: &str,
    data: &[u8],
    key: &Key,
    signature: &[u8],
    context: &[u8],
) -> SignatureResult<bool> {
    let Some(expected) = PqParam::from_uri(uri) else {
        return Err(SignatureError::UnknownAlgorithm {
            category: "signature_method".into(),
            uri: uri.into(),
        });
    };
    let (param, public_der, private_der) = key.pq_material_full().ok_or_else(|| {
        SignatureError::Key("post-quantum signature requires a PQ key".into())
    })?;
    if param != expected {
        return Err(SignatureError::Key(format!(
            "{uri} requires {}, got {}",
            expected.uri(),
            param.uri()
        )));
    }
    // Prefer the stored SPKI public key; derive it from the private key
    // when only private material was loaded.
    let derived;
    let public_der = match public_der {
        Some(bytes) => bytes,
        None => {
            let Some(private_der) = private_der else {
                return Ok(false);
            };
            derived = public_der_from_private(expected, private_der)?;
            derived.as_slice()
        }
    };

    match expected {
        PqParam::MlDsa(p) => {
            macro_rules! arm {
                ($ty:ty) => {{
                    use ml_dsa::pkcs8::DecodePublicKey;
                    let vk = ml_dsa::VerifyingKey::<$ty>::from_public_key_der(public_der)
                        .map_err(|e| SignatureError::Key(format!("ML-DSA public key: {e}")))?;
                    let Ok(sig) = ml_dsa::Signature::<$ty>::try_from(signature) else {
                        return Ok(false);
                    };
                    Ok(vk.verify_with_context(data, context, &sig))
                }};
            }
            match p {
                MlDsaParam::MlDsa44 => arm!(ml_dsa::MlDsa44),
                MlDsaParam::MlDsa65 => arm!(ml_dsa::MlDsa65),
                MlDsaParam::MlDsa87 => arm!(ml_dsa::MlDsa87),
            }
        }
        PqParam::SlhDsa(p) => {
            macro_rules! arm {
                ($ty:ty) => {{
                    use ml_dsa::pkcs8::DecodePublicKey;
                    let vk = slh_dsa::VerifyingKey::<$ty>::from_public_key_der(public_der)
                        .map_err(|e| SignatureError::Key(format!("SLH-DSA public key: {e}")))?;
                    let Ok(sig) = slh_dsa::Signature::<$ty>::try_from(signature) else {
                        return Ok(false);
                    };
                    Ok(vk.try_verify_with_context(data, context, &sig).is_ok())
                }};
            }
            match p {
                SlhDsaParam::Sha2_128s => arm!(slh_dsa::Sha2_128s),
                SlhDsaParam::Sha2_128f => arm!(slh_dsa::Sha2_128f),
                SlhDsaParam::Sha2_192s => arm!(slh_dsa::Sha2_192s),
                SlhDsaParam::Sha2_192f => arm!(slh_dsa::Sha2_192f),
                SlhDsaParam::Sha2_256s => arm!(slh_dsa::Sha2_256s),
                SlhDsaParam::Sha2_256f => arm!(slh_dsa::Sha2_256f),
                SlhDsaParam::Shake128s => arm!(slh_dsa::Shake128s),
                SlhDsaParam::Shake128f => arm!(slh_dsa::Shake128f),
                SlhDsaParam::Shake192s => arm!(slh_dsa::Shake192s),
                SlhDsaParam::Shake192f => arm!(slh_dsa::Shake192f),
                SlhDsaParam::Shake256s => arm!(slh_dsa::Shake256s),
                SlhDsaParam::Shake256f => arm!(slh_dsa::Shake256f),
            }
        }
    }
}

fn public_der_from_private(param: PqParam, der: &[u8]) -> SignatureResult<Vec<u8>> {
    use ml_dsa::pkcs8::{DecodePrivateKey, EncodePublicKey};
    match param {
        PqParam::MlDsa(p) => {
            macro_rules! arm {
                ($ty:ty) => {{
                    let sk = ml_dsa::SigningKey::<$ty>::from_pkcs8_der(der)
                        .map_err(|e| SignatureError::Key(format!("ML-DSA key: {e}")))?;
                    let vk: &ml_dsa::VerifyingKey<$ty> = sk.as_ref();
                    vk.to_public_key_der()
                        .map(|d| d.as_bytes().to_vec())
                        .map_err(|e| SignatureError::Key(format!("ML-DSA public key: {e}")))
                }};
            }
            match p {
                MlDsaParam::MlDsa44 => arm!(ml_dsa::MlDsa44),
                MlDsaParam::MlDsa65 => arm!(ml_dsa::MlDsa65),
                MlDsaParam::MlDsa87 => arm!(ml_dsa::MlDsa87),
            }
        }
        PqParam::SlhDsa(p) => {
            macro_rules! arm {
                ($ty:ty) => {{
                    let sk = slh_dsa::SigningKey::<$ty>::from_pkcs8_der(der)
                        .map_err(|e| SignatureError::Key(format!("SLH-DSA key: {e}")))?;
                    let vk: &slh_dsa::VerifyingKey<$ty> = sk.as_ref();
                    vk.to_public_key_der()
                        .map(|d| d.as_bytes().to_vec())
                        .map_err(|e| SignatureError::Key(format!("SLH-DSA public key: {e}")))
                }};
            }
            match p {
                SlhDsaParam::Sha2_128s => arm!(slh_dsa::Sha2_128s),
                SlhDsaParam::Sha2_128f => arm!(slh_dsa::Sha2_128f),
                SlhDsaParam::Sha2_192s => arm!(slh_dsa::Sha2_192s),
                SlhDsaParam::Sha2_192f => arm!(slh_dsa::Sha2_192f),
                SlhDsaParam::Sha2_256s => arm!(slh_dsa::Sha2_256s),
                SlhDsaParam::Sha2_256f => arm!(slh_dsa::Sha2_256f),
                SlhDsaParam::Shake128s => arm!(slh_dsa::Shake128s),
                SlhDsaParam::Shake128f => arm!(slh_dsa::Shake128f),
                SlhDsaParam::Shake192s => arm!(slh_dsa::Shake192s),
                SlhDsaParam::Shake192f => arm!(slh_dsa::Shake192f),
                SlhDsaParam::Shake256s => arm!(slh_dsa::Shake256s),
                SlhDsaParam::Shake256f => arm!(slh_dsa::Shake256f),
            }
        }
    }
}
