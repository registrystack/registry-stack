use registry_breg_client::{
    BRegActionInvocationRequest, BRegActionTargetConditionsRequest, BRegCreateRequest,
    BRegDirectWrite, BRegIdempotencyKey, BRegListRequest, BRegProposalState, BRegRecordFormat,
    BRegRecordOptions, BaseRegistryClient, BaseRegistryClientConfig, BaseRegistryClientError,
    BearerToken, PeerPolicy,
};
use serde_json::{json, Map, Value};
use std::{env, fs, process::ExitCode, time::Duration};

const PROFILE: &str = "directory-editor";

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let args = args.iter().map(String::as_str).collect::<Vec<_>>();
    if let Err(error) = run(&args).await {
        if let Some(client_error) = error.downcast_ref::<BaseRegistryClientError>() {
            if client_error.is_outcome_unknown() {
                eprintln!("Outcome unknown. Read the contacts before retrying.");
                return ExitCode::FAILURE;
            }
            if let Some(code) = client_error.problem_code_str() {
                eprintln!("refused: {} ({code})", client_error.kind());
                return ExitCode::FAILURE;
            }
        }
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn contact(name: &str, email: &str) -> Map<String, Value> {
    Map::from_iter([
        ("name".into(), json!(name)),
        ("email".into(), json!(email)),
        ("jurisdiction".into(), json!("zone-a")),
    ])
}

async fn run(args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    if !matches!(args, ["read"] | ["add"] | ["change", _, _] | ["register"]) {
        return Err("Usage: cargo run -- read | add | change ID EMAIL | register".into());
    }
    let url = env::var("REGISTRY_URL")?.parse()?;
    let config = BaseRegistryClientConfig::new(url, PeerPolicy::AcceptDevelopmentPeer);
    let header = fs::read_to_string(env::var("EDITOR_FILE")?)?;
    let token = header
        .trim()
        .strip_prefix("Authorization: Bearer ")
        .ok_or("Expected a bearer token in EDITOR_FILE")?;
    let client = BaseRegistryClient::new(config)?.with_bearer_token(BearerToken::new(token)?);
    let contract = client.registry_contract(Some(PROFILE)).await?.value;
    let options = BRegRecordOptions::default().access_profile(PROFILE)?;

    match args {
        ["read"] => {
            println!(
                "{} version {}",
                contract.registry_identifier(),
                contract.registry_version()
            );
            let request = BRegListRequest::default().options(options);
            let page = client.list_records("contacts", &request).await?.value;
            let mut contacts = Vec::new();
            for record in page.value.items {
                let fields = record.domain_data;
                let text = |key| fields.get(key).and_then(Value::as_str);
                let name = text("name").ok_or("Expected a name")?;
                let email = text("email").ok_or("Expected an email")?;
                contacts.push(format!("{name} {email}"));
            }
            contacts.sort();
            for line in contacts {
                println!("{line}");
            }
        }
        ["add"] => {
            let BRegDirectWrite::Create(create) =
                contract.select_direct_write("records.contact.create", PROFILE)?
            else {
                return Err("Expected a create operation".into());
            };
            let request = BRegCreateRequest::new(contact("Ada Lovelace", "ada@example.test"))?;
            let key = BRegIdempotencyKey::parse("add-ada-lovelace")?;
            let created = client
                .create_record(&create, &request, &key, BRegRecordFormat::Json)
                .await?;
            println!("{}", created.value.data.record_id);
        }
        ["change", id, email] => {
            let action = contract.select_action("update-contact-email", PROFILE)?;
            let record = client.get_record("contacts", id, &options).await?;
            let revision = record.value.data.revision_id;
            let key = BRegIdempotencyKey::parse(format!("change-email-{id}-{revision}"))?;
            let mut input = Map::from_iter([("contactId".into(), json!(id))]);
            let target = BRegActionTargetConditionsRequest::new(&action, input.clone())?;
            let conditions = client
                .action_target_conditions(&action, &target)
                .await?
                .value;
            input.insert("email".into(), json!(email));
            let request = BRegActionInvocationRequest::new(&action, input, Some(&conditions))?;
            let receipt = client.invoke_action(&action, &request, &key).await?;
            println!("{}", serde_json::to_string(&receipt.value)?);
        }
        ["register"] => {
            let action = contract.select_action("register-contact", PROFILE)?;
            let input = contact("Grace Hopper", "grace@example.test");
            let request = BRegActionInvocationRequest::new(&action, input, None)?;
            let key = BRegIdempotencyKey::parse("register-grace-hopper")?;
            let draft = client.start_proposal(&action, &request, &key).await?.value;
            if draft.state() != BRegProposalState::Draft {
                return Err("Expected a draft Proposal".into());
            }
            println!("{} draft", draft.id());
            let key = BRegIdempotencyKey::parse("submit-grace-hopper")?;
            let submit = client.prepare_proposal(&draft, "submit", json!({}), &key)?;
            let mut proposal = client.execute_proposal(&submit).await?.value;
            for _ in 0..30 {
                if proposal.state() != BRegProposalState::Submitted {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
                proposal = client.read_proposal(&proposal).await?.value;
            }
            if proposal.state() != BRegProposalState::Applied {
                let state = proposal.state();
                return Err(format!("Proposal {} is {state:?}", proposal.id()).into());
            }
            let result = proposal
                .application()
                .and_then(|app| app.result_links.first())
                .ok_or("Missing contact result")?;
            let cancel = proposal
                .link("cancel")
                .and_then(|link| link.availability())
                .ok_or("Missing cancel availability")?;
            println!("applied {}", serde_json::to_string(result)?);
            println!("{}", serde_json::to_string(cancel)?);
        }
        _ => unreachable!(),
    }
    Ok(())
}
