use artiferris_domain::npm_package::{NpmPackageName, NpmProvenance, NpmVersion};
use base64::Engine;
use serde_json::Value;

use crate::error::ApplicationError;

/// Real bundles take 10 to 20 KiB. This one is stored outside the repository's quota and served to anonymous readers.
const MAX_BUNDLE_BYTES: usize = 64 * 1024;

const PREDICATE_TYPES: [&str; 2] = ["https://slsa.dev/provenance/v0.2", "https://slsa.dev/provenance/v1"];

fn invalid(reason: impl Into<String>) -> ApplicationError {
    ApplicationError::InvalidNpmProvenance(reason.into())
}

/// Reads the Sigstore bundle npm sends next to a tarball, and checks that it speaks of this very tarball. Its signature,
/// certificate and transparency log entry are **not** verified: anyone who can publish can write such a bundle.
pub(crate) fn parse_provenance(raw: &str, name: &NpmPackageName, version: &NpmVersion, tarball_sha512: &[u8]) -> Result<NpmProvenance, ApplicationError> {
    if raw.len() > MAX_BUNDLE_BYTES {
        return Err(invalid(format!("the bundle is larger than {MAX_BUNDLE_BYTES} bytes")));
    }
    // PostgreSQL's JSONB cannot hold it.
    if raw.contains("\\u0000") {
        return Err(invalid("the bundle contains a null character"));
    }
    let bundle: Value = serde_json::from_str(raw).map_err(|_| invalid("the bundle is not valid JSON"))?;
    if !bundle["mediaType"].as_str().is_some_and(|media_type| media_type.starts_with("application/vnd.dev.sigstore.bundle")) {
        return Err(invalid("this is not a Sigstore bundle"));
    }
    let envelope = &bundle["dsseEnvelope"];
    // Clients read the first signature without checking that there is one.
    if !envelope["signatures"].as_array().is_some_and(|signatures| signatures.first().is_some_and(Value::is_object)) {
        return Err(invalid("the bundle carries no signature"));
    }
    let statement: Value = envelope["payload"]
        .as_str()
        .and_then(|payload| base64::engine::general_purpose::STANDARD.decode(payload).ok())
        .and_then(|payload| serde_json::from_slice(&payload).ok())
        .ok_or_else(|| invalid("the bundle carries no readable statement"))?;

    let subject = match statement["subject"].as_array().map(Vec::as_slice) {
        Some([only]) => only,
        _ => return Err(invalid("the statement must have exactly one subject")),
    };
    let expected_name = format!("pkg:npm/{}@{}", name.as_str().replacen('@', "%40", 1), version.as_str());
    if subject["name"].as_str() != Some(expected_name.as_str()) {
        return Err(invalid(format!("the statement is not about {expected_name}")));
    }
    if subject["digest"]["sha512"].as_str() != Some(hex::encode(tarball_sha512).as_str()) {
        return Err(invalid("the statement is about another tarball: the sha512 digests differ"));
    }
    let predicate_type = statement["predicateType"]
        .as_str()
        .filter(|claimed| PREDICATE_TYPES.contains(claimed))
        .ok_or_else(|| invalid("the statement is not an SLSA provenance (v0.2 or v1)"))?
        .to_string();
    Ok(NpmProvenance { predicate_type, bundle })
}

#[cfg(test)]
pub(crate) fn sample_bundle(subject: &str, tarball: &[u8]) -> Value {
    use sha2::Digest;
    bundle_for(&serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{ "name": subject, "digest": { "sha512": hex::encode(sha2::Sha512::digest(tarball)) } }],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {},
    }))
}

#[cfg(test)]
fn bundle_for(statement: &Value) -> Value {
    serde_json::json!({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {},
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64::engine::general_purpose::STANDARD.encode(statement.to_string()),
            "signatures": [{ "sig": "c2ln", "keyid": "" }],
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sha2::{Digest, Sha512};

    const TARBALL: &[u8] = b"tarball-bytes";

    fn parse(raw: &str, name: &str) -> Result<NpmProvenance, String> {
        let version = NpmVersion::parse("1.0.0").unwrap();
        parse_provenance(raw, &NpmPackageName::parse(name).unwrap(), &version, &Sha512::digest(TARBALL)).map_err(|e| e.to_string())
    }

    fn statement() -> Value {
        json!({
            "subject": [{ "name": "pkg:npm/widget@1.0.0", "digest": { "sha512": hex::encode(Sha512::digest(TARBALL)) } }],
            "predicateType": "https://slsa.dev/provenance/v1",
        })
    }

    #[test]
    fn a_bundle_about_this_tarball_is_kept_as_sent() {
        let bundle = sample_bundle("pkg:npm/widget@1.0.0", TARBALL);
        let provenance = parse(&bundle.to_string(), "widget").unwrap();
        assert_eq!(provenance.predicate_type, "https://slsa.dev/provenance/v1");
        assert_eq!(provenance.bundle, bundle);
    }

    #[test]
    fn a_scoped_name_is_percent_encoded_in_the_subject() {
        assert!(parse(&sample_bundle("pkg:npm/%40acme/widget@1.0.0", TARBALL).to_string(), "@acme/widget").is_ok());
        assert!(parse(&sample_bundle("pkg:npm/@acme/widget@1.0.0", TARBALL).to_string(), "@acme/widget").is_err());
    }

    #[test]
    fn a_bundle_about_something_else_is_refused() {
        for (raw, reason) in [
            (sample_bundle("pkg:npm/other@1.0.0", TARBALL), "not about pkg:npm/widget@1.0.0"),
            (sample_bundle("pkg:npm/widget@1.0.1", TARBALL), "not about pkg:npm/widget@1.0.0"),
            (sample_bundle("pkg:npm/widget@1.0.0", b"other bytes"), "another tarball"),
        ] {
            let error = parse(&raw.to_string(), "widget").unwrap_err();
            assert!(error.contains(reason), "{error}");
        }
    }

    #[test]
    fn a_malformed_bundle_is_refused() {
        let with = |change: fn(&mut Value)| {
            let mut statement = statement();
            change(&mut statement);
            bundle_for(&statement).to_string()
        };
        let edited = |change: fn(&mut Value)| {
            let mut bundle = bundle_for(&statement());
            change(&mut bundle);
            bundle.to_string()
        };
        for (raw, reason) in [
            ("not json".to_string(), "not valid JSON"),
            ("[]".to_string(), "not a Sigstore bundle"),
            (edited(|b| b["mediaType"] = json!("text/plain")), "not a Sigstore bundle"),
            (edited(|b| b["dsseEnvelope"]["signatures"] = json!([])), "no signature"),
            (edited(|b| b["dsseEnvelope"]["payload"] = json!("%%%")), "no readable statement"),
            (edited(|b| b["note"] = json!("\0")), "null character"),
            (with(|s| s["subject"] = json!([])), "exactly one subject"),
            (with(|s| s["subject"] = json!([s["subject"][0], s["subject"][0]])), "exactly one subject"),
            (with(|s| s["predicateType"] = json!("https://spdx.dev/Document")), "not an SLSA provenance"),
            ("x".repeat(MAX_BUNDLE_BYTES + 1), "larger than"),
        ] {
            let error = parse(&raw, "widget").unwrap_err();
            assert!(error.contains(reason), "{reason}: {error}");
        }
    }
}
