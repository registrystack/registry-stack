use std::{
    env,
    error::Error,
    fs::{self, DirBuilder, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
};

use chrono::{DateTime, Utc};
use registry_evidence_client::{
    EvidenceClient, EvidenceClientConfig, EvidenceClientError, EvidenceRequestSpec,
    EvidenceResponseFormat, EvidenceVerificationPolicyDocument, PeerPolicy, PublicValue,
    RetainedEvidenceVerification, StaticToken, SubjectExpectations, SubjectRequest,
    VerificationError, VerifiedEvidence,
};
use serde_json::Value;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    match env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [command] if command == "replay" => replay(),
        [url, headers] => request(url, headers).await,
        _ => Err("use cargo run -- <evidence-url> <age-headers> or cargo run -- replay".into()),
    }
}

async fn request(url: &str, headers: &str) -> Result<()> {
    let port = url
        .strip_prefix("http://127.0.0.1:")
        .and_then(|port| port.parse::<u16>().ok())
        .filter(|&port| port != 0 && url == format!("http://127.0.0.1:{port}"))
        .ok_or("use the run's Evidence URL, http://127.0.0.1:<port>")?;
    if Path::new("decision").try_exists()? {
        return Err("move the previous decision directory before requesting another answer".into());
    }

    let bytes = fs::read("../age-check/.evidence/requests/age-checker/verification.json")?;
    RetainedEvidenceVerification::from_slice(&bytes)?;
    let mut context: Value = serde_json::from_slice(&bytes)?;
    if context["subjectExpectation"]["mode"] != "pinned"
        || context["responseFormat"] != "signed-jws"
    {
        return Err("prepare a pinned signed JWS request for the age checker".into());
    }
    let policy: EvidenceVerificationPolicyDocument =
        serde_json::from_value(context["verificationPolicy"].take())?;
    let header = fs::read_to_string(headers)?;
    let token = header
        .strip_suffix('\n')
        .unwrap_or(&header)
        .strip_prefix("Authorization: Bearer ")
        .filter(|token| {
            let value = token.trim_end_matches('=');
            !value.is_empty()
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
        })
        .ok_or("expected a single bearer header from rstack dev token")?;
    let client = EvidenceClient::new(EvidenceClientConfig::new(
        format!("http://127.0.0.1:{port}").parse()?,
        Arc::new(StaticToken::new(token)?),
        serde_json::from_value(context["trustedJwks"].take())?,
        policy.revoked_key_ids.clone(),
        PeerPolicy::AcceptDevelopmentPeer,
    ))?;

    // Use the local policy and subject binding, but let the SDK generate a fresh nonce.
    let prepared = client.prepare(adult_status(policy))?;
    let retained = client.retain_verification(&prepared);
    let response = client.send(&prepared).await?;
    let verified = client.verify(&prepared, &response)?;
    let decided_at = Utc::now().timestamp();
    require_adult(&verified)?;

    DirBuilder::new().mode(0o700).create("decision")?;
    save("decision/context.json", &serde_json::to_vec(&retained)?)?;
    save("decision/response.jws", response.body())?;
    save("decision/time.txt", format!("{decided_at}\n").as_bytes())?;
    println!("VERIFIED adult=true");
    Ok(())
}

fn adult_status(policy: EvidenceVerificationPolicyDocument) -> EvidenceRequestSpec {
    EvidenceRequestSpec {
        response_format: EvidenceResponseFormat::SignedJws,
        requirement: policy.requirement,
        purpose: policy.purpose,
        audience: policy.audience,
        evidence_type: policy.evidence_type,
        issued_by: policy.issued_by,
        provided_by: policy.provided_by,
        configuration_revision: policy.configuration_revision,
        expected_assurance_profile: policy.expected_assurance_profile,
        subjects: vec![SubjectRequest {
            role: "subject".into(),
            selector_profile: "record-by-id".into(),
            selector_values: Some(vec![("record-id".into(), "adult".into())]),
        }],
        holder_keys: vec![],
        expected_outputs: policy.expected_outputs,
        maximum_assertion_lifetime_seconds: policy.maximum_assertion_lifetime_seconds,
        clock_skew_seconds: policy.clock_skew_seconds,
        subject_expectations: SubjectExpectations::Pinned(policy.expected_subjects),
    }
}

fn require_adult(verified: &VerifiedEvidence) -> Result<()> {
    match verified.evidence().supported_values.as_slice() {
        [answer]
            if answer.provides_value_for == "urn:example:concept:adult-status:v1"
                && answer.value == PublicValue::Boolean(true) =>
        {
            Ok(())
        }
        _ => Err("expected a verified adult status of true".into()),
    }
}

fn save(path: &str, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    Ok(())
}

fn replay() -> Result<()> {
    let context = RetainedEvidenceVerification::from_slice(&fs::read("decision/context.json")?)?;
    let response = fs::read("decision/response.jws")?;
    let seconds = fs::read_to_string("decision/time.txt")?.trim().parse()?;
    let at = DateTime::from_timestamp(seconds, 0).ok_or("invalid decision time")?;
    let verified = context.verify_as_of(&response, at)?;
    require_adult(&verified)?;
    println!("REPLAYED adult=true");

    // Change a single base64url character in memory. Keep the stored answer intact.
    let mut changed: Value = serde_json::from_slice(&response)?;
    let payload = changed["payload"]
        .as_str()
        .ok_or("missing signed payload")?;
    let first = if payload.starts_with('A') { 'B' } else { 'A' };
    changed["payload"] = Value::String(format!("{first}{}", &payload[1..]));
    match context.verify_as_of(&serde_json::to_vec(&changed)?, at) {
        Err(EvidenceClientError::Verification(VerificationError::Signature)) => {
            println!("REFUSED signature");
            Ok(())
        }
        Err(error) => Err(error.into()),
        Ok(_) => Err("accepted a changed signed payload".into()),
    }
}
