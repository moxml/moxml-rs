//! Plain-data model of W3C `ds:Signature` plus XML parser/serializer.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;

use crate::document::{Document, NodeId, QName, Result as DocResult};

use super::pq::DSIG_MORE_2026_NS;
use super::{SignatureError, SignatureResult, DSIG11_NS, DSIG_NS};

/// The draft -12 SignatureContext parameter on ds:SignatureMethod.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SignatureContextParam {
    #[default]
    Absent,
    Present(Vec<u8>),
    Invalid(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmMethod {
    pub algorithm: String,
    pub hmac_output_length: Option<u32>,
    pub signature_context: SignatureContextParam,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestMethod {
    pub algorithm: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transform {
    pub algorithm: String,
    pub xpaths: Vec<String>,
    pub inclusive_namespaces: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Transforms {
    pub transforms: Vec<Transform>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub id: Option<String>,
    pub uri: Option<String>,
    pub type_: Option<String>,
    pub transforms: Option<Transforms>,
    pub digest_method: Option<DigestMethod>,
    pub digest_value: String,
}

impl Reference {
    pub fn new(
        uri: Option<String>,
        transforms: Vec<Transform>,
        digest_method: String,
        digest_value: String,
    ) -> Reference {
        Reference {
            id: None,
            uri,
            type_: None,
            transforms: if transforms.is_empty() {
                None
            } else {
                Some(Transforms { transforms })
            },
            digest_method: Some(DigestMethod {
                algorithm: digest_method,
            }),
            digest_value,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedInfo {
    pub id: Option<String>,
    pub canonicalization_method: Option<AlgorithmMethod>,
    pub signature_method: Option<AlgorithmMethod>,
    pub references: Vec<Reference>,
}

impl SignedInfo {
    pub fn new(
        canonicalization_method: Option<AlgorithmMethod>,
        signature_method: Option<AlgorithmMethod>,
        references: Vec<Reference>,
    ) -> SignedInfo {
        SignedInfo {
            id: None,
            canonicalization_method,
            signature_method,
            references,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureValue {
    pub id: Option<String>,
    pub value: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509IssuerSerial {
    pub issuer_name: String,
    pub serial_number: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509Digest {
    pub algorithm: Option<String>,
    pub digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct X509Data {
    pub certificates: Vec<String>,
    pub subject_name: Option<String>,
    pub issuer_serial: Option<X509IssuerSerial>,
    pub subject_key_id: Option<String>,
    pub crls: Vec<String>,
    pub digests: Vec<X509Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RsaKeyValue {
    pub modulus: Option<String>,
    pub exponent: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DsaKeyValue {
    pub p: Option<String>,
    pub q: Option<String>,
    pub g: Option<String>,
    pub y: Option<String>,
    pub j: Option<String>,
    pub seed: Option<String>,
    pub pgen_counter: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EcKeyValue {
    pub named_curve_uri: Option<String>,
    pub public_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyValue {
    pub rsa_key_value: Option<RsaKeyValue>,
    pub dsa_key_value: Option<DsaKeyValue>,
    pub ec_key_value: Option<EcKeyValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyInfo {
    pub id: Option<String>,
    pub key_name: Option<String>,
    pub x509_data: Option<X509Data>,
    pub key_value: Option<KeyValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObjectElement {
    pub id: Option<String>,
    pub mime_type: Option<String>,
    pub encoding: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub id: Option<String>,
    pub signed_info: Option<SignedInfo>,
    pub signature_value: Option<SignatureValue>,
    pub key_info: Option<KeyInfo>,
    pub objects: Vec<ObjectElement>,
}

impl Signature {
    pub fn new(id: Option<String>, signed_info: Option<SignedInfo>) -> Signature {
        Signature {
            id,
            signed_info,
            signature_value: None,
            key_info: None,
            objects: Vec::new(),
        }
    }
}

// ---- parsing ----------------------------------------------------------

fn qname_is(doc: &Document, id: NodeId, local: &str, ns: &str) -> bool {
    doc.name(id)
        .map(|q| q.local == local && q.namespace.as_deref() == Some(ns))
        .unwrap_or(false)
}

fn child_in_ns(doc: &Document, parent: NodeId, local: &str, ns: &str) -> DocResult<Option<NodeId>> {
    for child in doc.child_ids(parent)? {
        if doc.node_kind(child)? == crate::document::NodeKind::Element
            && qname_is(doc, child, local, ns)
        {
            return Ok(Some(child));
        }
    }
    Ok(None)
}

fn children_in_ns(doc: &Document, parent: NodeId, local: &str, ns: &str) -> DocResult<Vec<NodeId>> {
    let mut out = Vec::new();
    for child in doc.child_ids(parent)? {
        if doc.node_kind(child)? == crate::document::NodeKind::Element
            && qname_is(doc, child, local, ns)
        {
            out.push(child);
        }
    }
    Ok(out)
}

fn attr(doc: &Document, id: NodeId, name: &str) -> Option<String> {
    doc.attribute(id, name).ok().flatten().map(|a| a.value)
}

fn text_of(doc: &Document, id: NodeId) -> String {
    doc.text(id).unwrap_or_default()
}

fn strip_b64(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

fn parse_algorithm_method(doc: &Document, elem: NodeId) -> DocResult<AlgorithmMethod> {
    let mut hmac_output_length = None;
    if let Some(len_el) = child_in_ns(doc, elem, "HMACOutputLength", DSIG_NS)? {
        if let Ok(len) = text_of(doc, len_el).trim().parse::<u32>() {
            hmac_output_length = Some(len);
        }
    }
    let mut nodes: Vec<(String, Option<String>, String, bool)> = Vec::new();
    for child in doc.child_ids(elem)? {
        if doc.node_kind(child)? != crate::document::NodeKind::Element {
            continue;
        }
        if let Ok(q) = doc.name(child) {
            if q.local == "SignatureContext" && q.namespace.as_deref() == Some(DSIG_MORE_2026_NS) {
                let has_elements = doc
                    .child_ids(child)?
                    .into_iter()
                    .any(|c| doc.node_kind(c).ok() == Some(crate::document::NodeKind::Element));
                nodes.push((
                    q.local.clone(),
                    q.namespace.as_deref().map(str::to_string),
                    text_of(doc, child),
                    has_elements,
                ));
            }
        }
    }
    let signature_context = super::context_policy::parse_children(
        nodes
            .iter()
            .map(|(l, n, t, e)| (l.as_str(), n.as_deref(), t.as_str(), *e)),
    );
    Ok(AlgorithmMethod {
        algorithm: attr(doc, elem, "Algorithm").unwrap_or_default(),
        hmac_output_length,
        signature_context,
    })
}

fn parse_transform(doc: &Document, elem: NodeId) -> DocResult<Transform> {
    let mut xpaths = Vec::new();
    for x in children_in_ns(doc, elem, "XPath", DSIG_NS)? {
        xpaths.push(text_of(doc, x));
    }
    let mut inclusive_namespaces = Vec::new();
    for ns in [
        DSIG11_NS,
        "http://www.w3.org/2001/10/xml-exc-c14n#",
        DSIG_NS,
    ] {
        if let Some(inc) = child_in_ns(doc, elem, "InclusiveNamespaces", ns)? {
            if let Some(list) = attr(doc, inc, "PrefixList") {
                inclusive_namespaces.extend(list.split_whitespace().map(|s| s.to_string()));
            }
            break;
        }
    }
    Ok(Transform {
        algorithm: attr(doc, elem, "Algorithm").unwrap_or_default(),
        xpaths,
        inclusive_namespaces,
    })
}

fn parse_reference(doc: &Document, elem: NodeId) -> DocResult<Reference> {
    let transforms = match child_in_ns(doc, elem, "Transforms", DSIG_NS)? {
        Some(tr) => {
            let mut list = Vec::new();
            for t in children_in_ns(doc, tr, "Transform", DSIG_NS)? {
                list.push(parse_transform(doc, t)?);
            }
            Some(Transforms { transforms: list })
        }
        None => None,
    };
    let digest_method = child_in_ns(doc, elem, "DigestMethod", DSIG_NS)?.map(|dm| DigestMethod {
        algorithm: attr(doc, dm, "Algorithm").unwrap_or_default(),
    });
    let digest_value = child_in_ns(doc, elem, "DigestValue", DSIG_NS)?
        .map(|dv| text_of(doc, dv))
        .unwrap_or_default();
    Ok(Reference {
        id: attr(doc, elem, "Id"),
        uri: attr(doc, elem, "URI"),
        type_: attr(doc, elem, "Type"),
        transforms,
        digest_method,
        digest_value,
    })
}

fn parse_signed_info(doc: &Document, elem: NodeId) -> DocResult<SignedInfo> {
    let canonicalization_method = child_in_ns(doc, elem, "CanonicalizationMethod", DSIG_NS)?
        .map(|e| parse_algorithm_method(doc, e))
        .transpose()?;
    let signature_method = child_in_ns(doc, elem, "SignatureMethod", DSIG_NS)?
        .map(|e| parse_algorithm_method(doc, e))
        .transpose()?;
    let mut references = Vec::new();
    for r in children_in_ns(doc, elem, "Reference", DSIG_NS)? {
        references.push(parse_reference(doc, r)?);
    }
    Ok(SignedInfo {
        id: attr(doc, elem, "Id"),
        canonicalization_method,
        signature_method,
        references,
    })
}

fn parse_signature_value(doc: &Document, elem: NodeId) -> Result<SignatureValue, SignatureError> {
    let text = strip_b64(&text_of(doc, elem));
    let value = if text.is_empty() {
        None
    } else {
        Some(B64.decode(text.as_bytes()).map_err(|e| {
            SignatureError::Malformed(format!("SignatureValue is not valid base64: {e}"))
        })?)
    };
    Ok(SignatureValue {
        id: attr(doc, elem, "Id"),
        value,
    })
}

fn parse_x509_data(doc: &Document, elem: NodeId) -> DocResult<X509Data> {
    let mut data = X509Data::default();
    for cert in children_in_ns(doc, elem, "X509Certificate", DSIG_NS)? {
        data.certificates.push(strip_b64(&text_of(doc, cert)));
    }
    if let Some(sn) = child_in_ns(doc, elem, "X509SubjectName", DSIG_NS)? {
        data.subject_name = Some(text_of(doc, sn));
    }
    if let Some(ser) = child_in_ns(doc, elem, "X509IssuerSerial", DSIG_NS)? {
        let issuer = child_in_ns(doc, ser, "X509IssuerName", DSIG_NS)?.map(|e| text_of(doc, e));
        let serial = child_in_ns(doc, ser, "X509SerialNumber", DSIG_NS)?.map(|e| text_of(doc, e));
        if let (Some(issuer_name), Some(serial_number)) = (issuer, serial) {
            data.issuer_serial = Some(X509IssuerSerial {
                issuer_name,
                serial_number,
            });
        }
    }
    if let Some(ski) = child_in_ns(doc, elem, "X509SKI", DSIG_NS)? {
        data.subject_key_id = Some(strip_b64(&text_of(doc, ski)));
    }
    for crl in children_in_ns(doc, elem, "X509CRL", DSIG_NS)? {
        data.crls.push(strip_b64(&text_of(doc, crl)));
    }
    for d in children_in_ns(doc, elem, "X509Digest", DSIG11_NS)? {
        data.digests.push(X509Digest {
            algorithm: attr(doc, d, "Algorithm"),
            digest: Some(strip_b64(&text_of(doc, d))),
        });
    }
    Ok(data)
}

fn parse_key_value(doc: &Document, elem: NodeId) -> DocResult<KeyValue> {
    let mut kv = KeyValue::default();
    if let Some(rsa) = child_in_ns(doc, elem, "RSAKeyValue", DSIG_NS)? {
        kv.rsa_key_value = Some(RsaKeyValue {
            modulus: child_in_ns(doc, rsa, "Modulus", DSIG_NS)?.map(|e| text_of(doc, e)),
            exponent: child_in_ns(doc, rsa, "Exponent", DSIG_NS)?.map(|e| text_of(doc, e)),
        });
    }
    if let Some(dsa) = child_in_ns(doc, elem, "DSAKeyValue", DSIG_NS)? {
        let field = |name: &str| -> DocResult<Option<String>> {
            Ok(child_in_ns(doc, dsa, name, DSIG_NS)?.map(|e| text_of(doc, e)))
        };
        kv.dsa_key_value = Some(DsaKeyValue {
            p: field("P")?,
            q: field("Q")?,
            g: field("G")?,
            y: field("Y")?,
            j: field("J")?,
            seed: field("Seed")?,
            pgen_counter: field("PgenCounter")?,
        });
    }
    if let Some(ec) = child_in_ns(doc, elem, "ECKeyValue", DSIG11_NS)? {
        let curve = child_in_ns(doc, ec, "NamedCurve", DSIG11_NS)?;
        let public = child_in_ns(doc, ec, "PublicKey", DSIG11_NS)?;
        kv.ec_key_value = Some(EcKeyValue {
            named_curve_uri: curve.and_then(|c| attr(doc, c, "URI")),
            public_key: public.map(|p| strip_b64(&text_of(doc, p))),
        });
    }
    Ok(kv)
}

pub(crate) fn parse_key_info(doc: &Document, elem: NodeId) -> DocResult<KeyInfo> {
    let key_name = child_in_ns(doc, elem, "KeyName", DSIG_NS)?.map(|e| text_of(doc, e));
    let x509_data = child_in_ns(doc, elem, "X509Data", DSIG_NS)?
        .map(|e| parse_x509_data(doc, e))
        .transpose()?;
    let key_value = child_in_ns(doc, elem, "KeyValue", DSIG_NS)?
        .map(|e| parse_key_value(doc, e))
        .transpose()?;
    Ok(KeyInfo {
        id: attr(doc, elem, "Id"),
        key_name,
        x509_data,
        key_value,
    })
}

/// Parses a `ds:Signature` element into the model.
pub fn parse_signature(doc: &Document, elem: NodeId) -> SignatureResult<Signature> {
    if !qname_is(doc, elem, "Signature", DSIG_NS) {
        return Err(SignatureError::Malformed(
            "element is not ds:Signature".into(),
        ));
    }
    let signed_info = child_in_ns(doc, elem, "SignedInfo", DSIG_NS)
        .map_err(SignatureError::from)?
        .map(|e| parse_signed_info(doc, e))
        .transpose()
        .map_err(SignatureError::from)?;
    let signature_value = child_in_ns(doc, elem, "SignatureValue", DSIG_NS)
        .map_err(SignatureError::from)?
        .map(|e| parse_signature_value(doc, e))
        .transpose()?;
    let key_info = child_in_ns(doc, elem, "KeyInfo", DSIG_NS)
        .map_err(SignatureError::from)?
        .map(|e| parse_key_info(doc, e))
        .transpose()
        .map_err(SignatureError::from)?;
    let mut objects = Vec::new();
    for obj in children_in_ns(doc, elem, "Object", DSIG_NS).map_err(SignatureError::from)? {
        objects.push(ObjectElement {
            id: attr(doc, obj, "Id"),
            mime_type: attr(doc, obj, "MimeType"),
            encoding: attr(doc, obj, "Encoding"),
        });
    }
    Ok(Signature {
        id: attr(doc, elem, "Id"),
        signed_info,
        signature_value,
        key_info,
        objects,
    })
}

// ---- serialization ----------------------------------------------------

fn ds(local: &str) -> QName {
    QName::ns(Some("ds"), local, DSIG_NS)
}

fn append_ds(doc: &mut Document, parent: NodeId, local: &str) -> DocResult<NodeId> {
    doc.append_element(parent, ds(local))
}

fn set_attr(doc: &mut Document, id: NodeId, name: &str, value: &str) -> DocResult<()> {
    doc.set_attribute(id, QName::local(name), value)
}

fn append_text(doc: &mut Document, parent: NodeId, text: &str) -> DocResult<()> {
    if !text.is_empty() {
        doc.append_text(parent, text)?;
    }
    Ok(())
}

fn build_algorithm_method(
    doc: &mut Document,
    parent: NodeId,
    local: &str,
    method: &AlgorithmMethod,
) -> DocResult<()> {
    let id = append_ds(doc, parent, local)?;
    set_attr(doc, id, "Algorithm", &method.algorithm)?;
    if let Some(len) = method.hmac_output_length {
        let len_el = append_ds(doc, id, "HMACOutputLength")?;
        append_text(doc, len_el, &len.to_string())?;
    }
    if let SignatureContextParam::Present(bytes) = &method.signature_context {
        let ctx_el = doc.append_element(
            id,
            QName::ns(Some("more26"), "SignatureContext", DSIG_MORE_2026_NS),
        )?;
        if !bytes.is_empty() {
            append_text(doc, ctx_el, &B64.encode(bytes))?;
        }
    }
    Ok(())
}

fn populate_transforms(
    doc: &mut Document,
    parent: NodeId,
    transforms: &Transforms,
) -> DocResult<()> {
    if transforms.transforms.is_empty() {
        return Ok(());
    }
    let tf = append_ds(doc, parent, "Transforms")?;
    for transform in &transforms.transforms {
        let tr = append_ds(doc, tf, "Transform")?;
        set_attr(doc, tr, "Algorithm", &transform.algorithm)?;
        for xpath in &transform.xpaths {
            let xp = append_ds(doc, tr, "XPath")?;
            append_text(doc, xp, xpath)?;
        }
        if !transform.inclusive_namespaces.is_empty() {
            let ns = doc.append_element(
                tr,
                QName::ns(
                    Some("ec"),
                    "InclusiveNamespaces",
                    "http://www.w3.org/2001/10/xml-exc-c14n#",
                ),
            )?;
            set_attr(
                doc,
                ns,
                "PrefixList",
                &transform.inclusive_namespaces.join(" "),
            )?;
        }
    }
    Ok(())
}

fn populate_reference(doc: &mut Document, parent: NodeId, reference: &Reference) -> DocResult<()> {
    let el = append_ds(doc, parent, "Reference")?;
    if let Some(v) = &reference.id {
        set_attr(doc, el, "Id", v)?;
    }
    if let Some(v) = &reference.uri {
        set_attr(doc, el, "URI", v)?;
    }
    if let Some(v) = &reference.type_ {
        set_attr(doc, el, "Type", v)?;
    }
    if let Some(transforms) = &reference.transforms {
        populate_transforms(doc, el, transforms)?;
    }
    if let Some(dm) = &reference.digest_method {
        let dm_el = append_ds(doc, el, "DigestMethod")?;
        set_attr(doc, dm_el, "Algorithm", &dm.algorithm)?;
    }
    let dv = append_ds(doc, el, "DigestValue")?;
    append_text(doc, dv, &reference.digest_value)?;
    Ok(())
}

fn populate_signed_info(doc: &mut Document, root: NodeId, si: &SignedInfo) -> DocResult<()> {
    if let Some(v) = &si.id {
        set_attr(doc, root, "Id", v)?;
    }
    if let Some(c14n) = &si.canonicalization_method {
        build_algorithm_method(doc, root, "CanonicalizationMethod", c14n)?;
    }
    if let Some(sm) = &si.signature_method {
        build_algorithm_method(doc, root, "SignatureMethod", sm)?;
    }
    for reference in &si.references {
        populate_reference(doc, root, reference)?;
    }
    Ok(())
}

/// Serializes a standalone `ds:SignedInfo` document (the Signer's
/// canonicalization input).
pub fn serialize_signed_info(si: &SignedInfo) -> SignatureResult<Document> {
    let mut doc = Document::with_root(ds("SignedInfo")).map_err(SignatureError::from)?;
    let root = doc.root();
    doc.declare_namespace(root, Some("ds"), DSIG_NS)
        .map_err(SignatureError::from)?;
    populate_signed_info(&mut doc, root, si).map_err(SignatureError::from)?;
    Ok(doc)
}

pub(crate) fn build_key_info_node(
    doc: &mut Document,
    parent: NodeId,
    key_info: &KeyInfo,
) -> DocResult<NodeId> {
    let el = append_ds(doc, parent, "KeyInfo")?;
    if let Some(v) = &key_info.id {
        set_attr(doc, el, "Id", v)?;
    }
    append_key_info_children(doc, el, key_info)?;
    Ok(el)
}

pub(crate) fn append_key_info_children(
    doc: &mut Document,
    el: NodeId,
    key_info: &KeyInfo,
) -> DocResult<()> {
    if let Some(name) = &key_info.key_name {
        let kn = append_ds(doc, el, "KeyName")?;
        append_text(doc, kn, name)?;
    }
    if let Some(x509) = &key_info.x509_data {
        let xd = append_ds(doc, el, "X509Data")?;
        for cert in &x509.certificates {
            let c = append_ds(doc, xd, "X509Certificate")?;
            append_text(doc, c, cert)?;
        }
        if let Some(sn) = &x509.subject_name {
            let e = append_ds(doc, xd, "X509SubjectName")?;
            append_text(doc, e, sn)?;
        }
        if let Some(ser) = &x509.issuer_serial {
            let e = append_ds(doc, xd, "X509IssuerSerial")?;
            let issuer = append_ds(doc, e, "X509IssuerName")?;
            append_text(doc, issuer, &ser.issuer_name)?;
            let serial = append_ds(doc, e, "X509SerialNumber")?;
            append_text(doc, serial, &ser.serial_number)?;
        }
        if let Some(ski) = &x509.subject_key_id {
            let e = append_ds(doc, xd, "X509SKI")?;
            append_text(doc, e, ski)?;
        }
        for crl in &x509.crls {
            let e = append_ds(doc, xd, "X509CRL")?;
            append_text(doc, e, crl)?;
        }
        for digest in &x509.digests {
            let e = doc.append_element(xd, QName::ns(Some("dsig11"), "X509Digest", DSIG11_NS))?;
            if let Some(algo) = &digest.algorithm {
                set_attr(doc, e, "Algorithm", algo)?;
            }
            if let Some(d) = &digest.digest {
                append_text(doc, e, d)?;
            }
        }
    }
    if let Some(kv) = &key_info.key_value {
        let el_kv = append_ds(doc, el, "KeyValue")?;
        if let Some(rsa) = &kv.rsa_key_value {
            let r = append_ds(doc, el_kv, "RSAKeyValue")?;
            if let Some(m) = &rsa.modulus {
                let el = append_ds(doc, r, "Modulus")?;
                append_text(doc, el, m)?;
            }
            if let Some(e) = &rsa.exponent {
                let el = append_ds(doc, r, "Exponent")?;
                append_text(doc, el, e)?;
            }
        }
        if let Some(dsa) = &kv.dsa_key_value {
            let d = append_ds(doc, el_kv, "DSAKeyValue")?;
            for (name, value) in [
                ("P", &dsa.p),
                ("Q", &dsa.q),
                ("G", &dsa.g),
                ("Y", &dsa.y),
                ("J", &dsa.j),
                ("Seed", &dsa.seed),
                ("PgenCounter", &dsa.pgen_counter),
            ] {
                if let Some(v) = value {
                    let el = append_ds(doc, d, name)?;
                    append_text(doc, el, v)?;
                }
            }
        }
        if let Some(ec) = &kv.ec_key_value {
            let e =
                doc.append_element(el_kv, QName::ns(Some("dsig11"), "ECKeyValue", DSIG11_NS))?;
            let nc = doc.append_element(e, QName::ns(Some("dsig11"), "NamedCurve", DSIG11_NS))?;
            if let Some(uri) = &ec.named_curve_uri {
                set_attr(doc, nc, "URI", uri)?;
            }
            let pk = doc.append_element(e, QName::ns(Some("dsig11"), "PublicKey", DSIG11_NS))?;
            if let Some(p) = &ec.public_key {
                append_text(doc, pk, p)?;
            }
        }
    }
    Ok(())
}

fn build_key_info(doc: &mut Document, parent: NodeId, key_info: &KeyInfo) -> DocResult<()> {
    build_key_info_node(doc, parent, key_info).map(|_| ())
}

/// Serializes a model into a standalone `ds:Signature` document.
pub fn serialize_signature(signature: &Signature) -> SignatureResult<Document> {
    let mut doc = Document::with_root(ds("Signature")).map_err(SignatureError::from)?;
    let root = doc.root();
    doc.declare_namespace(root, Some("ds"), DSIG_NS)
        .map_err(SignatureError::from)?;
    if let Some(id) = &signature.id {
        set_attr(&mut doc, root, "Id", id).map_err(SignatureError::from)?;
    }
    if let Some(si) = &signature.signed_info {
        let el = append_ds(&mut doc, root, "SignedInfo").map_err(SignatureError::from)?;
        populate_signed_info(&mut doc, el, si).map_err(SignatureError::from)?;
    }
    if let Some(sv) = &signature.signature_value {
        let el = append_ds(&mut doc, root, "SignatureValue").map_err(SignatureError::from)?;
        if let Some(id) = &sv.id {
            set_attr(&mut doc, el, "Id", id).map_err(SignatureError::from)?;
        }
        if let Some(bytes) = &sv.value {
            append_text(&mut doc, el, &B64.encode(bytes)).map_err(SignatureError::from)?;
        }
    }
    if let Some(ki) = &signature.key_info {
        build_key_info(&mut doc, root, ki).map_err(SignatureError::from)?;
    }
    for obj in &signature.objects {
        let el = append_ds(&mut doc, root, "Object").map_err(SignatureError::from)?;
        if let Some(id) = &obj.id {
            set_attr(&mut doc, el, "Id", id).map_err(SignatureError::from)?;
        }
        if let Some(mime) = &obj.mime_type {
            set_attr(&mut doc, el, "MimeType", mime).map_err(SignatureError::from)?;
        }
        if let Some(enc) = &obj.encoding {
            set_attr(&mut doc, el, "Encoding", enc).map_err(SignatureError::from)?;
        }
    }
    Ok(doc)
}
