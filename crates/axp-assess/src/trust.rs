//! Verifier-controlled cryptographic trust policy and canonical signing for AXP Native audit reports.

use std::fs;
use std::io::Read;
use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const RUBRIC_JSON: &str = include_str!("../../../spec/v1.0/rubric.json");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustPolicy {
    pub policy_version: String,
    #[serde(default = "default_true")]
    pub require_non_expired: bool,
    #[serde(default = "default_true")]
    pub allow_self_assessed: bool,
    #[serde(default)]
    pub revoked_key_ids: Vec<String>,
    #[serde(default)]
    pub revoked_digests: Vec<String>,
    pub trusted_signers: Vec<TrustedSigner>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedSigner {
    pub key_id: String,
    pub public_key: String,
    pub allowed_issuers: Vec<String>,
    pub allowed_projects: Vec<String>,
    pub allowed_workflows: Vec<String>,
    #[serde(default)]
    pub not_before: Option<String>,
    #[serde(default)]
    pub not_after: Option<String>,
    #[serde(default)]
    pub revoked: bool,
}

fn default_true() -> bool {
    true
}

/// Deterministic SHA-256 digest of the authoritative embedded `rubric.json`.
pub fn rubric_digest_sha256() -> String {
    let digest = Sha256::digest(RUBRIC_JSON.as_bytes());
    format!("sha256:{}", hex_encode(&digest))
}

/// Fail-closed loader for verifier-controlled `trust-policy.json`.
/// Any missing, unreadable, malformed, or unsupported policy MUST return an actionable error.
pub fn load_trust_policy(path: &Path) -> Result<TrustPolicy, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("read trust policy '{}': {e}", path.display()))?;
    let policy: TrustPolicy = serde_json::from_str(&raw)
        .map_err(|e| format!("parse trust policy '{}': {e}", path.display()))?;
    if policy.policy_version != "1.0" {
        return Err(format!(
            "trust policy '{}': unsupported policy_version '{}' (expected '1.0')",
            path.display(),
            policy.policy_version
        ));
    }
    Ok(policy)
}

/// Cryptographic authentication envelope for portable evidence (`ConformanceEvidence`, `CiEvidence`, `ScenarioEvidence`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceAuth {
    pub key_id: String,
    pub public_key: String,
    pub signature_digest: String,
    pub signature: String,
}

/// Sign an arbitrary evidence JSON object (excluding its `auth` field) with an Ed25519 signing seed.
pub fn sign_evidence_payload(
    payload_bytes: &[u8],
    signing_key_hex: &str,
    key_id: &str,
) -> Result<EvidenceAuth, String> {
    let seed = hex_decode_exact::<32>(signing_key_hex)
        .ok_or_else(|| "signing key must be 64 lowercase hex chars".to_string())?;
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    let digest = format!("sha256:{}", hex_encode(&Sha256::digest(payload_bytes)));
    let sig = sk.sign(payload_bytes);
    Ok(EvidenceAuth {
        key_id: key_id.to_string(),
        public_key: hex_encode(vk.as_bytes()),
        signature_digest: digest,
        signature: hex_encode(&sig.to_bytes()),
    })
}

/// Verify an `EvidenceAuth` envelope against a verifier-controlled `TrustPolicy`.
pub fn verify_evidence_auth(
    payload_bytes: &[u8],
    auth: &EvidenceAuth,
    policy: &TrustPolicy,
    now_unix: u64,
) -> Result<(), String> {
    if policy
        .revoked_digests
        .iter()
        .any(|d| d == &auth.signature_digest)
    {
        return Err(format!(
            "evidence digest '{}' is revoked",
            auth.signature_digest
        ));
    }
    let signer = policy
        .trusted_signers
        .iter()
        .find(|s| s.key_id == auth.key_id && s.public_key.eq_ignore_ascii_case(&auth.public_key))
        .ok_or_else(|| {
            format!(
                "evidence signer '{}' not authorized by trust policy",
                auth.key_id
            )
        })?;
    if signer.revoked || policy.revoked_key_ids.iter().any(|k| k == &signer.key_id) {
        return Err(format!("evidence signer '{}' is revoked", signer.key_id));
    }
    if let Some(nb) = signer.not_before.as_deref() {
        let nb_ts = parse_rfc3339_utc(nb).ok_or_else(|| format!("invalid not_before '{nb}'"))?;
        if now_unix < nb_ts {
            return Err(format!(
                "evidence signer '{}' is not yet valid",
                signer.key_id
            ));
        }
    }
    if let Some(na) = signer.not_after.as_deref() {
        let na_ts = parse_rfc3339_utc(na).ok_or_else(|| format!("invalid not_after '{na}'"))?;
        if now_unix > na_ts {
            return Err(format!("evidence signer '{}' has expired", signer.key_id));
        }
    }
    let expected_digest = format!("sha256:{}", hex_encode(&Sha256::digest(payload_bytes)));
    if auth.signature_digest != expected_digest {
        return Err(format!(
            "evidence signature_digest '{}' does not match canonical payload '{}'",
            auth.signature_digest, expected_digest
        ));
    }
    let pk_bytes = hex_decode_exact::<32>(&signer.public_key)
        .ok_or_else(|| "policy signer public_key invalid".to_string())?;
    let sig_bytes = hex_decode_exact::<64>(&auth.signature)
        .ok_or_else(|| "evidence signature invalid hex".to_string())?;
    let vk =
        VerifyingKey::from_bytes(&pk_bytes).map_err(|e| format!("invalid Ed25519 key: {e}"))?;
    vk.verify_strict(payload_bytes, &Signature::from_bytes(&sig_bytes))
        .map_err(|e| format!("evidence Ed25519 signature verification failed: {e}"))
}

/// Default environment variable read for Ed25519 signing keys when `--key-file` / `--key-env` are omitted.
pub const DEFAULT_SIGNING_KEY_ENV: &str = "AXP_SIGNING_KEY_HEX";

/// Load a 64-char hex Ed25519 signing seed securely from a file (`-` for stdin) or environment variable.
/// Never passes raw private key material through CLI arguments.
pub fn load_signing_key(key_file: Option<&Path>, key_env: Option<&str>) -> Result<String, String> {
    if key_file.is_some() && key_env.is_some() {
        return Err("specify only one of --key-file or --key-env".to_string());
    }
    let raw = if let Some(path) = key_file {
        if path == Path::new("-") {
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("read signing key from stdin: {e}"))?;
            buf
        } else {
            fs::read_to_string(path)
                .map_err(|e| format!("read signing key file {}: {e}", path.display()))?
        }
    } else {
        let var = key_env.unwrap_or(DEFAULT_SIGNING_KEY_ENV);
        std::env::var(var).map_err(|_| {
            format!(
                "missing signing key: set env var `{var}` or pass --key-file <PATH|-> / --key-env <VAR>"
            )
        })?
    };
    let trimmed = raw.trim().to_string();
    if hex_decode_exact::<32>(&trimmed).is_none() {
        return Err("signing key must be 64 hex chars (32-byte Ed25519 seed)".to_string());
    }
    Ok(trimmed)
}

/// Load an optional Ed25519 signing seed when either `--sign-key-file` or `--sign-key-env` is specified.
pub fn load_optional_signing_key(
    key_file: Option<&Path>,
    key_env: Option<&str>,
) -> Result<Option<String>, String> {
    if key_file.is_none() && key_env.is_none() {
        return Ok(None);
    }
    load_signing_key(key_file, key_env).map(Some)
}

/// Version of the signed report payload. Format 1 did not cover `verification` or
/// `scoring_trace`, so its signatures are refused and such reports must be signed again.
pub const SIGNATURE_FORMAT: u64 = 2;

/// Refuse to sign a report that `verify` would reject because of how it was produced.
pub fn ensure_signable(report: &Value) -> Result<(), String> {
    let class = report["verification"]["evidence_class"]
        .as_str()
        .unwrap_or("unit_test");
    if !matches!(class, "live_production" | "independent_challenge") {
        return Err(format!(
            "cannot sign a report with evidence class '{class}': only live or independent evidence can be verified"
        ));
    }
    let context = report["verification"]["assessment_context"]
        .as_str()
        .unwrap_or("local_development");
    if context != "independently_verified" {
        return Err(format!(
            "cannot sign a report from context '{context}': only independently verified reports can be signed"
        ));
    }
    Ok(())
}

/// Canonical JSON signing payload binding candidate, protocol, rubric, timestamps, expiry, surfaces,
/// conformance, dimensions, invariants, audits, tickets, capabilities, verdict, friction budgets,
/// scoring trace, evidence class and context, and who made the report.
pub fn canonical_signing_payload(report: &Value) -> Vec<u8> {
    let mut canonical = json!({
        "standard_version": report.get("standard_version").cloned().unwrap_or(Value::Null),
        "protocol_version": report.get("protocol_version").cloned().unwrap_or(Value::Null),
        "rubric_digest": report.get("rubric_digest").cloned().unwrap_or(Value::Null),
        "assessed_at": report.get("assessed_at").cloned().unwrap_or(Value::Null),
        "valid_until": report.get("valid_until").cloned().unwrap_or(Value::Null),
        "app": report.get("app").cloned().unwrap_or(Value::Null),
        "app_surfaces": report.get("app_surfaces").cloned().unwrap_or(Value::Null),
        "conformance": report.get("conformance").cloned().unwrap_or(Value::Null),
        "dimensions": report.get("dimensions").cloned().unwrap_or(Value::Null),
        "platinum_invariants": report.get("platinum_invariants").cloned().unwrap_or(Value::Null),
        "ui_ux_audit": report.get("ui_ux_audit").cloned().unwrap_or(Value::Null),
        "media_artifact_audit": report.get("media_artifact_audit").cloned().unwrap_or(Value::Null),
        "blind_agent_friction": report.get("blind_agent_friction").cloned().unwrap_or(Value::Null),
        "tickets": report.get("tickets").cloned().unwrap_or(Value::Null),
        "capabilities": report.get("capabilities").cloned().unwrap_or(Value::Null),
        "computed_verdict": report.get("computed_verdict").cloned().unwrap_or(Value::Null),
    });
    // Everything a verifier decides on must be signed, also the parts of `verification`.
    // The signature itself and its digest cannot sign themselves; the key is pinned by policy.
    let ver = &report["verification"];
    canonical["attestation"] = json!({
        "format": SIGNATURE_FORMAT,
        "status": ver["status"],
        "evidence_class": ver["evidence_class"],
        "assessment_context": ver["assessment_context"],
        "key_id": ver["provenance"]["key_id"],
        "issuer": ver["provenance"]["issuer"],
        "workflow": ver["provenance"]["workflow"],
        "run_id": ver["provenance"]["run_id"],
        "commit_sha": ver["provenance"]["commit_sha"],
    });
    canonical["scoring_trace"] = report["scoring_trace"].clone();
    if let Some(anas) = report.get("anas") {
        canonical["anas"] = anas.clone();
    }
    serde_json::to_vec(&canonical).unwrap_or_default()
}

/// Sign an audit report with an Ed25519 signing key (32-byte hex seed) and populate
/// `verification` with `status: "verified"` and complete provenance fields.
#[allow(clippy::too_many_arguments)]
pub fn sign_report(
    report: &mut Value,
    signing_key_hex: &str,
    key_id: &str,
    issuer: &str,
    workflow: &str,
    run_id: &str,
    valid_until: Option<&str>,
) -> Result<(), String> {
    let seed = hex_decode_exact::<32>(signing_key_hex).ok_or_else(|| {
        "signing key must be 64 lowercase hex chars (32-byte Ed25519 seed)".to_string()
    })?;
    let sk = SigningKey::from_bytes(&seed);
    let vk = sk.verifying_key();
    let commit_sha = report["app"]["commit_sha"]
        .as_str()
        .ok_or_else(|| "report missing app.commit_sha".to_string())?
        .to_string();
    if report
        .get("rubric_digest")
        .and_then(Value::as_str)
        .is_none()
    {
        report["rubric_digest"] = json!(rubric_digest_sha256());
    }
    if let Some(vu) = valid_until {
        report["valid_until"] = json!(vu);
    }
    let existing_ec = report.pointer("/verification/evidence_class").cloned();
    let existing_ctx = report.pointer("/verification/assessment_context").cloned();
    let mut ver = json!({
        "status": "verified",
        "provenance": {
            "key_id": key_id,
            "issuer": issuer,
            "workflow": workflow,
            "run_id": run_id,
            "commit_sha": commit_sha,
            "public_key": hex_encode(vk.as_bytes()),
        }
    });
    if let Some(ec) = existing_ec {
        ver["evidence_class"] = ec;
    }
    if let Some(ctx) = existing_ctx {
        ver["assessment_context"] = ctx;
    }
    report["verification"] = ver;
    let payload = canonical_signing_payload(report);
    let sig = sk.sign(&payload);
    let prov = &mut report["verification"]["provenance"];
    prov["signature_digest"] = json!(format!("sha256:{}", hex_encode(&Sha256::digest(&payload))));
    prov["signature"] = json!(hex_encode(&sig.to_bytes()));
    Ok(())
}

/// Verify an audit report's `verification` block against a verifier-controlled `TrustPolicy`.
///
/// Fail-closed rules:
/// - `status == "verified"` WITHOUT a `TrustPolicy` ALWAYS fails (applicant keys cannot self-authorize).
/// - `provenance.public_key` MUST match a non-revoked signer in `policy.trusted_signers`.
/// - `issuer`, `org/name`, `workflow`, `commit_sha`, key validity window, `valid_until`,
///   `revoked_key_ids`, `revoked_digests`, SHA-256 canonical digest, and Ed25519 `verify_strict`
///   must all pass.
pub fn verify_report_trust(
    report: &Value,
    policy: Option<&TrustPolicy>,
    now_unix: u64,
) -> Result<(), String> {
    let status = report["verification"]["status"]
        .as_str()
        .unwrap_or("self_assessed");
    if status != "verified" {
        if let Some(pol) = policy
            && !pol.allow_self_assessed
        {
            return Err("trust policy rejects self_assessed reports".to_string());
        }
        return Ok(());
    }

    let Some(pol) = policy else {
        return Err(
            "verification.status is 'verified' but no verifier trust policy (--trust-policy) was provided; applicant-carried keys cannot self-authorize"
                .to_string(),
        );
    };

    if pol.policy_version != "1.0" {
        return Err(format!(
            "unsupported trust policy version '{}'",
            pol.policy_version
        ));
    }

    let prov = &report["verification"]["provenance"];
    if !prov.is_object() {
        return Err("verified report missing verification.provenance object".to_string());
    }

    let issuer = prov["issuer"].as_str().unwrap_or("");
    let workflow = prov["workflow"].as_str().unwrap_or("");
    let run_id = prov["run_id"].as_str().unwrap_or("");
    let prov_sha = prov["commit_sha"].as_str().unwrap_or("");
    let sig_digest = prov["signature_digest"].as_str().unwrap_or("");
    let pub_hex = prov["public_key"].as_str().unwrap_or("");
    let sig_hex = prov["signature"].as_str().unwrap_or("");
    let key_id_opt = prov["key_id"].as_str();

    if issuer.is_empty() || workflow.is_empty() || run_id.is_empty() {
        return Err("provenance missing required issuer, workflow, or run_id".to_string());
    }

    let app_sha = report["app"]["commit_sha"].as_str().unwrap_or("");
    if app_sha.is_empty() || prov_sha != app_sha {
        return Err(format!(
            "provenance commit_sha '{prov_sha}' does not match app.commit_sha '{app_sha}'"
        ));
    }

    if pol.revoked_digests.iter().any(|d| d == sig_digest) {
        return Err(format!("signature digest '{sig_digest}' is revoked"));
    }

    // Resolve signer strictly from verifier-controlled TrustPolicy (never trust an unlisted applicant key).
    let signer = pol
        .trusted_signers
        .iter()
        .find(|s| {
            let pk_match = s.public_key.eq_ignore_ascii_case(pub_hex);
            let kid_match = key_id_opt.is_none_or(|kid| s.key_id == kid);
            pk_match && kid_match
        })
        .ok_or_else(|| {
            format!(
                "signer public key / key_id ({}) is not authorized by verifier trust policy",
                key_id_opt.unwrap_or("<unspecified>")
            )
        })?;

    if signer.revoked || pol.revoked_key_ids.iter().any(|k| k == &signer.key_id) {
        return Err(format!("signer key '{}' is revoked", signer.key_id));
    }

    if !signer.allowed_issuers.iter().any(|i| i == issuer) {
        return Err(format!(
            "issuer '{issuer}' is not authorized for signer '{}'",
            signer.key_id
        ));
    }

    let project = format!(
        "{}/{}",
        report["app"]["org"].as_str().unwrap_or(""),
        report["app"]["name"].as_str().unwrap_or("")
    );
    if !signer
        .allowed_projects
        .iter()
        .any(|p| p == "*" || p == &project)
    {
        return Err(format!(
            "project '{project}' is not authorized for signer '{}'",
            signer.key_id
        ));
    }

    if !signer
        .allowed_workflows
        .iter()
        .any(|w| w == "*" || w == workflow)
    {
        return Err(format!(
            "workflow '{workflow}' is not authorized for signer '{}'",
            signer.key_id
        ));
    }

    if let Some(nb) = signer.not_before.as_deref() {
        let nb_ts = parse_rfc3339_utc(nb)
            .ok_or_else(|| format!("invalid signer not_before timestamp '{nb}'"))?;
        if now_unix < nb_ts {
            return Err(format!("signer key '{}' is not yet valid", signer.key_id));
        }
    }
    if let Some(na) = signer.not_after.as_deref() {
        let na_ts = parse_rfc3339_utc(na)
            .ok_or_else(|| format!("invalid signer not_after timestamp '{na}'"))?;
        if now_unix > na_ts {
            return Err(format!("signer key '{}' has expired", signer.key_id));
        }
    }

    if pol.require_non_expired {
        let Some(vu) = report.get("valid_until").and_then(Value::as_str) else {
            return Err(
                "verified report missing mandatory valid_until expiration timestamp".to_string(),
            );
        };
        let vu_ts =
            parse_rfc3339_utc(vu).ok_or_else(|| format!("invalid valid_until timestamp '{vu}'"))?;
        if now_unix > vu_ts {
            return Err(format!("report credential expired at '{vu}'"));
        }
    }

    let expected_rd = rubric_digest_sha256();
    match report.get("rubric_digest").and_then(Value::as_str) {
        Some(rd) if rd == expected_rd => {}
        // The predecessor differs only by the explicit aggregate description.
        // Restrict compatibility to this exact pair. No bypass of trust checks.
        Some("sha256:799d59bade4c36152fce31f18710ccb9efef01d8ce654d2de03a48edc3e03a7f")
            if report.get("anas").is_none()
                && expected_rd
                    == "sha256:145e366316ad33b2ad0c2e8d5fb30cde309ae1169776b9e5e039aa0fcb315fc7" => {
        }
        Some(rd) => {
            return Err(format!(
                "rubric_digest '{rd}' does not match authoritative rubric '{expected_rd}'"
            ));
        }
        None => {
            return Err("verified report missing mandatory rubric_digest binding".to_string());
        }
    }

    let payload = canonical_signing_payload(report);
    let expected_digest = format!("sha256:{}", hex_encode(&Sha256::digest(&payload)));
    if sig_digest != expected_digest {
        return Err(format!(
            "signature_digest '{sig_digest}' does not match canonical report digest '{expected_digest}' (the report was changed, or signed in an older format and must be signed again)"
        ));
    }

    let pk_bytes = hex_decode_exact::<32>(&signer.public_key)
        .ok_or_else(|| "policy signer public_key must be 64 hex chars".to_string())?;
    let sig_bytes = hex_decode_exact::<64>(sig_hex)
        .ok_or_else(|| "provenance.signature must be 128 hex chars".to_string())?;

    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| format!("invalid Ed25519 verifying key: {e}"))?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(&payload, &sig)
        .map_err(|e| format!("Ed25519 signature verification failed: {e}"))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn hex_decode_exact<const N: usize>(hex: &str) -> Option<[u8; N]> {
    if hex.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    let bytes = hex.as_bytes();
    for i in 0..N {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Minimal dependency-free RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) to Unix seconds parser.
pub fn parse_rfc3339_utc(s: &str) -> Option<u64> {
    let s = s.strip_suffix('Z')?;
    let (date, time) = s.split_once('T')?;
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;
    if d.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let time_main = time.split('.').next()?;
    let mut t = time_main.split(':');
    let hour: u64 = t.next()?.parse().ok()?;
    let min: u64 = t.next()?.parse().ok()?;
    let sec: u64 = t.next()?.parse().ok()?;
    if t.next().is_some() || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hour * 3_600 + min * 60 + sec)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + (doe as i64) - 719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_report() -> Value {
        json!({
            "standard_version": "1.0.0",
            "protocol_version": "1.0.0",
            "app": {
                "org": "axp-foundation",
                "name": "demo",
                "commit_sha": "a".repeat(40)
            },
            "app_surfaces": { "gui": false, "media": false, "streams": false, "mutations": false, "human_codriving": false },
            "conformance": { "passed": true },
            "dimensions": {},
            "platinum_invariants": {},
            "computed_verdict": { "total_score": 100, "tier": "platinum", "platinum_eligible": true },
            "blind_agent_friction": { "scenarios_run": 3, "scenarios_passed": 3, "total_jobs": 10, "failed_jobs": 0, "retry_count": 0, "schema_errors": 0 }
        })
    }

    fn test_key_hex() -> String {
        hex_encode(&[0x42u8; 32])
    }

    fn test_policy(pub_hex: &str) -> TrustPolicy {
        TrustPolicy {
            policy_version: "1.0".to_string(),
            require_non_expired: true,
            allow_self_assessed: true,
            revoked_key_ids: vec![],
            revoked_digests: vec![],
            trusted_signers: vec![TrustedSigner {
                key_id: "ci-signer-2026".to_string(),
                public_key: pub_hex.to_string(),
                allowed_issuers: vec!["https://token.actions.githubusercontent.com".to_string()],
                allowed_projects: vec!["axp-foundation/demo".to_string()],
                allowed_workflows: vec!["axp-assess.yml".to_string()],
                not_before: Some("2026-01-01T00:00:00Z".to_string()),
                not_after: Some("2027-01-01T00:00:00Z".to_string()),
                revoked: false,
            }],
        }
    }

    #[test]
    fn trust_policy_valid_and_defective_pairs() {
        let mut rep = sample_report();
        let sk_hex = test_key_hex();
        sign_report(
            &mut rep,
            &sk_hex,
            "ci-signer-2026",
            "https://token.actions.githubusercontent.com",
            "axp-assess.yml",
            "run-100",
            Some("2026-12-31T00:00:00Z"),
        )
        .unwrap();
        let pub_hex = rep["verification"]["provenance"]["public_key"]
            .as_str()
            .unwrap()
            .to_string();
        let policy = test_policy(&pub_hex);
        let now = parse_rfc3339_utc("2026-06-15T00:00:00Z").unwrap();

        // 1. Valid authorized signer & matching evidence -> PASS
        assert!(verify_report_trust(&rep, Some(&policy), now).is_ok());

        let mut historical = sample_report();
        historical["rubric_digest"] =
            json!("sha256:799d59bade4c36152fce31f18710ccb9efef01d8ce654d2de03a48edc3e03a7f");
        sign_report(
            &mut historical,
            &sk_hex,
            "ci-signer-2026",
            "https://token.actions.githubusercontent.com",
            "axp-assess.yml",
            "run-100",
            Some("2026-12-31T00:00:00Z"),
        )
        .unwrap();
        assert!(verify_report_trust(&historical, Some(&policy), now).is_ok());
        historical["anas"] = crate::anas::reference();
        assert!(verify_report_trust(&historical, Some(&policy), now).is_err());
        let mut edited = rep.clone();
        edited["anas"] = crate::anas::reference();
        assert!(verify_report_trust(&edited, Some(&policy), now).is_err());

        // 2. Missing trust policy -> FAIL (cannot self-authorize)
        assert!(verify_report_trust(&rep, None, now).is_err());

        // 3. Applicant-selected unlisted key -> FAIL
        let mut rogue = sample_report();
        sign_report(
            &mut rogue,
            &hex_encode(&[0x99u8; 32]),
            "rogue-key",
            "https://token.actions.githubusercontent.com",
            "axp-assess.yml",
            "run-101",
            Some("2026-12-31T00:00:00Z"),
        )
        .unwrap();
        assert!(verify_report_trust(&rogue, Some(&policy), now).is_err());

        // 4. Wrong project -> FAIL
        let mut wrong_proj = rep.clone();
        wrong_proj["app"]["name"] = json!("other-app");
        assert!(verify_report_trust(&wrong_proj, Some(&policy), now).is_err());

        // 5. Expired credential -> FAIL
        let after_exp = parse_rfc3339_utc("2027-02-01T00:00:00Z").unwrap();
        assert!(verify_report_trust(&rep, Some(&policy), after_exp).is_err());

        // 6. Revoked key_id -> FAIL
        let mut rev_pol = policy.clone();
        rev_pol.revoked_key_ids.push("ci-signer-2026".to_string());
        assert!(verify_report_trust(&rep, Some(&rev_pol), now).is_err());

        // 7. Revoked digest (replay protection) -> FAIL
        let mut rev_dig = policy.clone();
        rev_dig.revoked_digests.push(
            rep["verification"]["provenance"]["signature_digest"]
                .as_str()
                .unwrap()
                .to_string(),
        );
        assert!(verify_report_trust(&rep, Some(&rev_dig), now).is_err());

        // 8. Tampered evidence after signing -> FAIL
        let mut tampered = rep.clone();
        tampered["computed_verdict"]["total_score"] = json!(99);
        assert!(verify_report_trust(&tampered, Some(&policy), now).is_err());

        // 8b. Everything `verify` decides on is signed too -> FAIL when edited
        for (pointer, value) in [
            ("/verification/evidence_class", json!("live_production")),
            (
                "/verification/assessment_context",
                json!("independently_verified"),
            ),
            ("/verification/provenance/run_id", json!("run-999")),
            ("/scoring_trace", json!([])),
        ] {
            let mut rep = sample_report();
            rep["scoring_trace"] = json!([{ "check_id": "x" }]);
            rep["verification"] = json!({
                "evidence_class": "integration_mock",
                "assessment_context": "local_development"
            });
            assert!(ensure_signable(&rep).is_err());
            sign_report(
                &mut rep,
                &sk_hex,
                "ci-signer-2026",
                "https://token.actions.githubusercontent.com",
                "axp-assess.yml",
                "run-100",
                Some("2026-12-31T00:00:00Z"),
            )
            .unwrap();
            assert!(verify_report_trust(&rep, Some(&policy), now).is_ok());
            *rep.pointer_mut(pointer).expect(pointer) = value;
            let err = verify_report_trust(&rep, Some(&policy), now).expect_err(pointer);
            assert!(err.contains("signature_digest"), "{pointer}: {err}");
        }
        assert!(
            ensure_signable(&json!({ "verification": {
                "evidence_class": "live_production",
                "assessment_context": "independently_verified"
            } }))
            .is_ok()
        );

        // 9. Missing valid_until when require_non_expired=true -> FAIL
        let mut no_exp = sample_report();
        sign_report(
            &mut no_exp,
            &sk_hex,
            "ci-signer-2026",
            "https://token.actions.githubusercontent.com",
            "axp-assess.yml",
            "run-102",
            None,
        )
        .unwrap();
        assert!(verify_report_trust(&no_exp, Some(&policy), now).is_err());

        // 10. Tampered top-level valid_until after signing -> FAIL (bound in canonical payload!)
        assert_eq!(rep["valid_until"], "2026-12-31T00:00:00Z");
        assert!(
            rep["verification"].get("valid_until").is_none(),
            "sign_report must write top-level valid_until, never verification.valid_until"
        );
        let mut extended = rep.clone();
        extended["valid_until"] = json!("2099-01-01T00:00:00Z");
        assert!(verify_report_trust(&extended, Some(&policy), now).is_err());
    }
}
