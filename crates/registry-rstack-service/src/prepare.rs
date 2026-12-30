// SPDX-License-Identifier: Apache-2.0
//! What `rstack service prepare` asks and writes.
//!
//! [`questions`] lists what only an operator can know of an installation.
//! [`documents`] turns the answers and the facts of the service into runtime
//! files, and [`merge`] keeps what an operator changed in an earlier version.
//! Nothing here reads a file or knows a secret.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use registry_platform_config::identity_facts::{valid_client_id, ActorKind};
use registry_platform_config::service_roles::{assign_roles, connection_profiles, ServiceRoles};
use registry_platform_yaml::{ApiVersion, EnvelopeRule, FormatSpec, LocalId, Url};
use serde_json::{json, Map, Value};

use crate::installation as files;

mod answers;
#[cfg(feature = "schema")]
pub use answers::schema;
pub use answers::InstallationAnswers;
use answers::{FlowAnswers, RegisterAnswers};

const ANSWERS_API_VERSION: &str =
    "id.registrystack.org/formats/rstack/installation-answers/v1alpha1";
const ANSWERS_KIND: &str = "RStackInstallationAnswers";

/// The file with the answers of an operator.
pub const ANSWERS_FORMAT: FormatSpec = FormatSpec {
    kind: ANSWERS_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(ANSWERS_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

/// The answer when nobody may release a blocked run.
const NOBODY: &str = "nobody";
/// The algorithms that a register accepts for an access token.
const ALGORITHMS: [&str; 5] = ["EdDSA", "ES256", "ES384", "RS256", "RS384"];
const SECONDS_OF_A_DAY: u32 = 86_400;
/// Where `bregctl package --output build` puts the package of a register.
const BUILT_PACKAGE: &str = "build/package";

/// A register of the service.
pub struct Register {
    pub name: String,
    /// What `bregctl explain model` says of it.
    pub model: Value,
    /// The claims that its access profiles read, from `bregctl explain access`.
    pub claims: Value,
    /// The version of the installation whose folder holds its package. A
    /// register that has not changed keeps the package of an earlier version.
    pub package_version: u32,
}

/// A Flow project of the service.
pub struct Flow {
    pub name: String,
    pub manifest: Value,
    /// The connections of the project by their alias.
    pub connections: BTreeMap<String, Connection>,
    pub package_digest: String,
}

pub struct Connection {
    pub provider: String,
    pub contract: Value,
    pub contract_digest: String,
}

impl Connection {
    fn operations(&self) -> impl Iterator<Item = (&String, &Vec<Value>)> {
        self.contract["operations"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(name, offers)| Some((name, offers.as_array()?)))
    }

    /// The name of the secret file that holds the contract. Requests that are
    /// still open keep the contract they began with, so each has its own file.
    pub fn contract_secret(&self, alias: &str) -> String {
        let digest = self.contract_digest.trim_start_matches("sha256:");
        format!("contract-{alias}-{}", digest.get(..16).unwrap_or(digest))
    }

    fn product(&self) -> &str {
        self.provider
            .split_once('.')
            .map_or(self.provider.as_str(), |(product, _)| product)
    }

    fn outside(&self) -> bool {
        self.operations().any(|(_, offers)| {
            offers
                .iter()
                .any(|offer| offer["activity"] == "call-external")
        })
    }
}

/// What is known of a service before anyone is asked.
pub struct Facts {
    pub registers: Vec<Register>,
    pub flows: Vec<Flow>,
    pub roles: ServiceRoles,
}

impl Facts {
    /// The register that a connection of a flow reaches.
    fn register_of(&self, connection: &Connection) -> Option<&Register> {
        let (_, offers) = connection.operations().next()?;
        let project = &offers.first()?["native"]["project"];
        self.registers
            .iter()
            .find(|register| register.model["registryId"] == *project)
    }

    /// The registers by name, in the form that names the connections of a
    /// service.
    fn register_names(&self) -> BTreeMap<&str, &str> {
        self.registers
            .iter()
            .map(|register| (register.name.as_str(), "breg"))
            .collect()
    }

    /// The roles that hold an access profile of `register`.
    fn roles_at(&self, register: &Register) -> Vec<&str> {
        let registers = self.register_names();
        self.roles
            .keys()
            .filter(|role| !self.profiles(role, &registers, &register.name).is_empty())
            .map(String::as_str)
            .collect()
    }

    fn profiles(
        &self,
        role: &str,
        connections: &BTreeMap<&str, &str>,
        alias: &str,
    ) -> BTreeSet<String> {
        assign_roles(&self.roles, &[role.to_owned()])
            .ok()
            .and_then(|assigned| {
                let profiles = connection_profiles(&self.roles, &assigned, connections, alias)?;
                Some(profiles.iter().map(|name| (*name).to_owned()).collect())
            })
            .unwrap_or_default()
    }

    /// The roles of machines that may start a run of `flow`.
    fn callers<'a>(&self, flow: &'a Flow) -> BTreeSet<&'a str> {
        processes(flow)
            .flat_map(|process| {
                process["callers"]["machine"]["roles"]
                    .as_array()
                    .into_iter()
                    .flatten()
            })
            .filter_map(Value::as_str)
            .collect()
    }

    /// The machines that sign in at a program of this installation. An
    /// operator may trust one of them with a blocked run.
    fn machines(&self) -> Vec<String> {
        self.roles
            .iter()
            .filter(|(name, role)| role.actor_kind == ActorKind::Service && takes_part(self, name))
            .map(|(name, _)| name.clone())
            .collect()
    }
}

fn processes(flow: &Flow) -> impl Iterator<Item = &Value> {
    flow.manifest["processes"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(_, process)| process)
}

/// Something that only the operator can say. The answer stands at `pointer`.
#[derive(Debug)]
pub struct Question {
    pub pointer: String,
    pub text: String,
    kind: Kind,
}

#[derive(Debug)]
enum Kind {
    Text,
    Client,
    Id,
    Url,
    File,
    Listen,
    Server,
    Days,
    Networks,
    OneOf(Vec<String>),
}

impl Kind {
    /// Says what is wrong with an answer.
    fn refuse(&self, answer: &Value) -> Option<String> {
        let text = answer.as_str().unwrap_or_default();
        let plain = !text.is_empty() && !text.contains(|c: char| c.is_control());
        let (accepted, expected) = match self {
            Self::Text => (plain, "a text"),
            Self::Client => (valid_client_id(text), "the name of a client"),
            Self::Id => (
                LocalId::new(text).is_ok(),
                "small letters, digits and hyphens, with a letter first",
            ),
            Self::Url => (
                Url::new(text).is_ok(),
                "an address that begins with https:// or http://",
            ),
            Self::File => (
                plain && Path::new(text).is_absolute(),
                "the absolute path of a file",
            ),
            Self::Listen => (
                text.parse::<SocketAddr>()
                    .is_ok_and(|address| address.port() != 0),
                "an IP address and a port, for example 127.0.0.1:8080",
            ),
            Self::Server => (
                text.rsplit_once(':').is_some_and(|(host, port)| {
                    !host.is_empty()
                        && host
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b".-[]:".contains(&b))
                        && port.parse::<u16>().is_ok_and(|port| port != 0)
                }),
                "a host and a port, for example database.example.org:5432",
            ),
            Self::Days => (
                answer
                    .as_u64()
                    .is_some_and(|days| (1..=3650).contains(&days)),
                "a number of days from 1 to 3650",
            ),
            Self::Networks => (
                answer.as_array().is_some_and(|networks| {
                    networks
                        .iter()
                        .all(|network| network.as_str().is_some_and(|text| text.contains('/')))
                }),
                "a list of address ranges such as [10.0.0.0/8], or [] for a public address",
            ),
            Self::OneOf(names) => {
                return (!names.iter().any(|name| name == text))
                    .then(|| format!("Write one of: {}.", names.join(", ")))
            }
        };
        (!accepted).then(|| format!("Write {expected}."))
    }
}

/// The questions of an installation of `facts`, in the order of the file.
pub fn questions(facts: &Facts) -> Vec<Question> {
    let mut asked = Vec::new();
    let mut ask = |pointer: String, kind: Kind, text: &str| {
        asked.push(Question {
            pointer,
            text: text.to_owned(),
            kind,
        });
    };
    ask(
        "/office/name".into(),
        Kind::Id,
        "Short name of the office that runs this installation, for example water-office.",
    );
    ask(
        "/office/environment".into(),
        Kind::Id,
        "Name of this environment, for example production or test.",
    );
    ask(
        "/database/server".into(),
        Kind::Server,
        "Host and port of the PostgreSQL server.",
    );
    ask(
        "/database/authorityFile".into(),
        Kind::File,
        "File with the certificate authority of the PostgreSQL server (PEM).",
    );
    ask(
        "/signIn/issuer".into(),
        Kind::Url,
        "Address that the sign-in service writes as issuer into its tokens.",
    );
    if !facts.registers.is_empty() {
        ask(
            "/signIn/algorithm".into(),
            Kind::OneOf(ALGORITHMS.map(str::to_owned).to_vec()),
            "Algorithm that the sign-in service signs its tokens with: EdDSA, ES256, ES384, RS256 or RS384.",
        );
    }
    if !facts.flows.is_empty() {
        ask("/signIn/keysFile".into(), Kind::File, "File with the public keys of the sign-in service (JSON Web Key Set). Flow reads a copy, once at each start.");
    }
    for role in facts.roles.keys().filter(|role| takes_part(facts, role)) {
        ask(
            format!("/signIn/clients/{role}"),
            Kind::Client,
            &format!("Client that the sign-in service gives to the role {role}. For people it is the client of the program that they sign in with."),
        );
    }
    for register in &facts.registers {
        let at = format!("/registers/{}", register.name);
        ask(format!("{at}/listen"), Kind::Listen, "IP address and port that this register listens on. Your proxy ends TLS in front of it.");
        ask(
            format!("{at}/audience"),
            Kind::Text,
            "Name that the sign-in service writes as audience into a token for this register.",
        );
        if facts
            .flows
            .iter()
            .any(|flow| reaches(facts, flow, register))
        {
            ask(
                format!("{at}/url"),
                Kind::Url,
                "Address under which Flow reaches this register.",
            );
        }
        ask(
            format!("{at}/auditRetentionDays"),
            Kind::Days,
            "How many days this register keeps its audit file. This is a rule of your office.",
        );
    }
    for flow in &facts.flows {
        let at = format!("/flows/{}", flow.name);
        ask(
            format!("{at}/listen"),
            Kind::Listen,
            "IP address and port that Flow listens on. Your proxy ends TLS in front of it.",
        );
        ask(
            format!("{at}/audience"),
            Kind::Text,
            "Name that the sign-in service writes as audience into a token for Flow.",
        );
        let mut releasers = facts.machines();
        releasers.push(NOBODY.to_owned());
        ask(
            format!("{at}/releasedBy"),
            Kind::OneOf(releasers),
            "Role that may read all requests and release one that is blocked, or nobody. Without one, a blocked request stays blocked.",
        );
        for (days, text) in RETENTION {
            ask(format!("{at}/retention/{days}"), Kind::Days, text);
        }
        for (alias, connection) in &flow.connections {
            if connection.outside() {
                let at = format!("{at}/outside/{alias}");
                ask(
                    format!("{at}/url"),
                    Kind::Url,
                    "Address of this system outside the service.",
                );
                ask(format!("{at}/networks"), Kind::Networks, "Private address ranges that this system may answer from, for example [10.0.0.0/8]. Write [] if its address is public.");
            }
        }
    }
    asked
}

/// The times of Flow. Each text says what is deleted and proposes nothing.
const RETENTION: [(&str, &str); 4] = [
    ("contentDays", "How many days after its end a request keeps its content: what was filed, the answers and the results. Then Flow deletes them. This is a rule of your office."),
    ("historyDays", "How many days Flow keeps the history of a request: its steps and receipts. Then Flow deletes them."),
    ("auditListDays", "How many days Flow keeps an entry of the audit list in its database after writing it to the audit file. Then Flow deletes the entry, and never the file."),
    ("backupDays", "How many days you keep backups of the database of Flow. Flow deletes nothing by this number. It stands in the plan that you approve."),
];

fn reaches(facts: &Facts, flow: &Flow, register: &Register) -> bool {
    flow.connections.values().any(|connection| {
        facts
            .register_of(connection)
            .is_some_and(|found| found.name == register.name)
    })
}

/// Whether a role signs in at a program of this installation.
fn takes_part(facts: &Facts, role: &str) -> bool {
    let profiles = facts.roles.get(role).map(|role| &role.access_profiles);
    facts
        .registers
        .iter()
        .any(|register| facts.roles_at(register).contains(&role))
        || facts.flows.iter().any(|flow| {
            facts.callers(flow).contains(role)
                || profiles.is_some_and(|profiles| {
                    profiles.contains_key("flow") || profiles.contains_key(&flow.name)
                })
        })
}

/// The answers file with every question as a comment above an empty value.
pub fn template(questions: &[Question]) -> String {
    let mut text = format!(
        "# Answer each question behind its colon, then run the command again.\n\
         # Leave a value empty as long as nobody has decided it. The command then\n\
         # names the question and writes no installation.\n\
         apiVersion: {ANSWERS_API_VERSION}\nkind: {ANSWERS_KIND}\n"
    );
    let mut open: Vec<&str> = Vec::new();
    for question in questions {
        let path: Vec<&str> = question.pointer.split('/').skip(1).collect();
        let (last, parents) = path.split_last().expect("a pointer names a member");
        let shared = open
            .iter()
            .zip(parents)
            .take_while(|(open, parent)| open == parent)
            .count();
        for (depth, parent) in parents.iter().enumerate().skip(shared) {
            text.push_str(&format!("{}{}:\n", "  ".repeat(depth), key(parent)));
        }
        open = parents.to_vec();
        let indent = "  ".repeat(parents.len());
        text.push_str(&format!(
            "{indent}# {}\n{indent}{}:\n",
            question.text,
            key(last)
        ));
    }
    text
}

/// A name as a YAML key. A name that YAML reads as another value is quoted.
fn key(name: &str) -> String {
    let word = ["y", "n", "yes", "no", "on", "off", "true", "false", "null"].contains(&name);
    if word {
        format!("\"{name}\"")
    } else {
        name.to_owned()
    }
}

/// Something that the operator has to settle first.
#[derive(Debug, PartialEq, Eq)]
pub struct Problem {
    pub pointer: String,
    pub message: String,
    pub action: String,
}

/// What stands between `answers` and an installation.
pub fn check_answers(questions: &[Question], answers: &Value) -> Vec<Problem> {
    let mut problems = Vec::new();
    for question in questions {
        match answers.pointer(&question.pointer) {
            None => problems.push(Problem {
                pointer: question.pointer.clone(),
                message: format!("This question is not in the file: {}", question.text),
                action: "Add the member with its answer.".into(),
            }),
            Some(Value::Null) => problems.push(Problem {
                pointer: question.pointer.clone(),
                message: format!("This question has no answer: {}", question.text),
                action: "Write the answer behind the colon.".into(),
            }),
            Some(answer) => {
                if let Some(action) = question.kind.refuse(answer) {
                    problems.push(Problem {
                        pointer: question.pointer.clone(),
                        message: "This answer cannot be used.".into(),
                        action,
                    });
                }
            }
        }
    }
    let known: BTreeSet<&str> = questions.iter().map(|q| q.pointer.as_str()).collect();
    unknown(answers, "", &known, &mut problems);
    problems
}

fn unknown(value: &Value, at: &str, known: &BTreeSet<&str>, problems: &mut Vec<Problem>) {
    for (name, member) in value.as_object().into_iter().flatten() {
        let pointer = format!("{at}/{}", name.replace('~', "~0").replace('/', "~1"));
        if known.contains(pointer.as_str())
            || (at.is_empty() && ["apiVersion", "kind"].contains(&name.as_str()))
        {
            continue;
        }
        let above = format!("{pointer}/");
        if known.iter().any(|question| question.starts_with(&above)) {
            unknown(member, &pointer, known, problems);
        } else {
            problems.push(Problem {
                pointer,
                message: "The service does not ask for this.".into(),
                action: "Remove the member, or correct its name.".into(),
            });
        }
    }
}

/// Where an installation stands, and which version of it is meant.
#[derive(Clone, Copy)]
pub struct Place<'a> {
    pub folder: &'a Path,
    pub version: u32,
}

impl Place<'_> {
    pub fn version_folder(&self) -> PathBuf {
        self.folder.join("versions").join(self.version.to_string())
    }

    /// The copy of the service file that belongs to this version.
    pub fn service(&self) -> PathBuf {
        self.version_folder().join("service.yaml")
    }

    /// The secret files of one program. Every version uses the same ones.
    pub fn keys(&self, program: &str) -> PathBuf {
        self.folder.join("keys").join(program)
    }

    fn at(self, version: u32) -> Self {
        Self { version, ..self }
    }

    fn register_package(&self, register: &str, version: u32) -> PathBuf {
        self.at(version)
            .version_folder()
            .join(register)
            .join(BUILT_PACKAGE)
    }
}

/// The version that runs today.
pub struct Previous {
    pub version: u32,
    /// The version that packaged each register, by its name.
    pub registers: BTreeMap<String, u32>,
    pub flows: BTreeSet<String>,
}

/// The name of the database of a program. Its two logins are named after it.
pub fn database(program: &str) -> String {
    let name = program.replace('-', "_");
    if name.len() <= 40 {
        return format!("registry_{name}");
    }
    let digest = registry_platform_config::sha256_uri(program.as_bytes());
    let digest = digest.trim_start_matches("sha256:");
    format!("registry_{}_{}", &name[..30], &digest[..8])
}

impl InstallationAnswers {
    fn register(&self, name: &str) -> &RegisterAnswers {
        named(&self.registers, name)
    }

    fn flow(&self, name: &str) -> &FlowAnswers {
        named(&self.flows, name)
    }

    fn client(&self, role: &str) -> &str {
        named(&self.sign_in.clients, role)
    }
}

fn named<'a, T>(answers: &'a BTreeMap<LocalId, T>, name: &str) -> &'a T {
    LocalId::new(name)
        .ok()
        .and_then(|name| answers.get(&name))
        .expect("the answers are checked")
}

fn listener(listen: &str) -> Value {
    files::listener(listen.parse().expect("the answers are checked"))
}

/// The files of an installation by their path below the folder of the
/// version. `answers` must have passed [`check_answers`].
pub fn documents(
    facts: &Facts,
    answers: &InstallationAnswers,
    place: Place,
) -> Result<BTreeMap<String, Value>, Vec<Problem>> {
    let mut documents = BTreeMap::new();
    let mut problems = Vec::new();
    for register in &facts.registers {
        for (file, test) in [("runtime.yaml", false), ("runtime-test.yaml", true)] {
            match register_document(facts, answers, place, register, test) {
                Ok(document) => {
                    documents.insert(format!("{}/{file}", register.name), document);
                }
                Err(message) => problems.push(refusal("breg", &register.name, message)),
            }
        }
    }
    for flow in &facts.flows {
        match flow_providers(facts, answers, flow) {
            Ok(installation) => {
                let document =
                    files::flow_installation(&place.keys(&flow.name), &installation.borrowed());
                documents.insert(format!("{}/installation.yaml", flow.name), document);
            }
            Err(found) => problems.extend(found),
        }
        match flow_document(facts, answers, place, flow) {
            Ok(document) => {
                documents.insert(format!("{}/runtime.yaml", flow.name), document);
            }
            Err(message) => problems.push(refusal("flow", &flow.name, message)),
        }
    }
    if problems.is_empty() {
        Ok(documents)
    } else {
        problems.dedup();
        Err(problems)
    }
}

/// A refusal at a project of the service file.
fn refusal(product: &str, project: &str, message: impl Into<String>) -> Problem {
    Problem {
        pointer: format!("/products/{product}/projects/{project}"),
        message: message.into(),
        action: "Change the project, or write this installation by hand.".into(),
    }
}

fn register_document(
    facts: &Facts,
    answers: &InstallationAnswers,
    place: Place,
    register: &Register,
    test: bool,
) -> Result<Value, &'static str> {
    let name = &register.name;
    let given = answers.register(name);
    let algorithm = answers.sign_in.algorithm.as_deref();
    let algorithm = algorithm.expect("the answers are checked");
    let principal = match register.claims["principalClaims"]
        .as_array()
        .map(Vec::as_slice)
    {
        Some([claim]) => claim.as_str().unwrap_or_default(),
        _ => {
            return Err(
                "The access profiles of the register name their caller with different claims.",
            )
        }
    };
    if register.model["requiresPostgis"] == true {
        return Err("A register with places on a map cannot be prepared yet.");
    }
    let database = if test {
        format!("{}_test", database(name))
    } else {
        database(name)
    };
    let clients: BTreeSet<&str> = facts
        .roles_at(register)
        .into_iter()
        .map(|role| answers.client(role))
        .collect();
    let keys = place.keys(name);
    let package = if test {
        place.version_folder().join(name).join("test-package")
    } else {
        place.register_package(name, register.package_version)
    };
    let audit = place.folder.join("audit").join(if test {
        format!("{name}-test.jsonl")
    } else {
        format!("{name}.jsonl")
    });
    let kind = if test { "test" } else { "live" };
    let (runtime, migration) = (
        format!("runtime-url-{kind}"),
        format!("migration-url-{kind}"),
    );
    let shared = files::ProductRuntime {
        secrets: &keys,
        package: &package,
        database: files::verified_database(&runtime, &migration, Some("database-authority")),
        audit_key: "audit-key",
        audit_file: &audit,
        audit_days: given.audit_retention_days,
        issuer: answers.sign_in.issuer.as_str(),
        audience: &given.audience,
        clients,
        keys: None,
    };
    let encrypted = register.model["recordTypes"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|record| record["fields"].as_array().into_iter().flatten())
        .any(|field| field["encrypted"] == true);
    let login = self::database(name);
    Ok(files::breg_runtime(
        shared.parts(),
        &files::BregRuntime {
            listener: listener(&given.listen),
            environment: answers.office.environment.as_str(),
            instance: name,
            database_id: &database,
            runtime_role: &format!("{login}_run"),
            migration_role: &format!("{login}_owner"),
            connections: 8,
            algorithm,
            token_lifetime_seconds: 3600,
            leeway_milliseconds: 60_000,
            principal_claim: principal,
            requires_purpose: register.claims["purposeRequired"] == true,
            cursor_key: "cursor-key",
            field_key: encrypted.then_some("field-key"),
        },
    ))
}

/// The connections of a flow with the names that the installation file
/// borrows.
struct Providers<'a>(BTreeMap<&'a str, Provider<'a>>);

struct Provider<'a> {
    connection: &'a Connection,
    contract: String,
    destination: Option<(&'a str, &'a str, Map<String, Value>)>,
}

impl Providers<'_> {
    fn borrowed(&self) -> BTreeMap<&str, files::FlowConnection<'_>> {
        self.0
            .iter()
            .map(|(alias, provider)| {
                let destination =
                    provider
                        .destination
                        .as_ref()
                        .map(|(endpoint, audience, operations)| files::FlowDestination {
                            endpoint,
                            audience,
                            operations: operations.clone(),
                        });
                let connection = files::FlowConnection {
                    provider: &provider.connection.provider,
                    contract: &provider.contract,
                    contract_digest: &provider.connection.contract_digest,
                    destination,
                };
                (*alias, connection)
            })
            .collect()
    }
}

fn flow_providers<'a>(
    facts: &'a Facts,
    answers: &'a InstallationAnswers,
    flow: &'a Flow,
) -> Result<Providers<'a>, Vec<Problem>> {
    let mut providers = BTreeMap::new();
    let mut problems = Vec::new();
    for (alias, connection) in &flow.connections {
        let destination = match destination(facts, answers, flow, alias, connection) {
            Ok(destination) => destination,
            Err(messages) => {
                problems.extend(
                    messages
                        .into_iter()
                        .map(|message| refusal("flow", &flow.name, message)),
                );
                continue;
            }
        };
        let provider = Provider {
            connection,
            contract: connection.contract_secret(alias),
            destination,
        };
        providers.insert(alias.as_str(), provider);
    }
    if problems.is_empty() {
        Ok(Providers(providers))
    } else {
        Err(problems)
    }
}

type Destination<'a> = Option<(&'a str, &'a str, Map<String, Value>)>;

fn destination<'a>(
    facts: &'a Facts,
    answers: &'a InstallationAnswers,
    flow: &'a Flow,
    alias: &str,
    connection: &'a Connection,
) -> Result<Destination<'a>, Vec<String>> {
    if connection.operations().next().is_none() {
        return Ok(None);
    }
    let named = |message: &str| vec![format!("Connection {alias}: {message}")];
    let register = facts.register_of(connection);
    let (endpoint, audience, networks, token) = if let Some(register) = register {
        let given = answers.register(&register.name);
        let url = given.url.as_ref().expect("the answers are checked");
        (
            url.as_str(),
            given.audience.as_str(),
            Vec::new(),
            Some(format!("token-{alias}")),
        )
    } else if connection.outside() {
        let given = named(&answers.flow(&flow.name).outside, alias);
        let recipient = connection
            .operations()
            .next()
            .and_then(|(_, offers)| offers.first()?["recipient"].as_str())
            .ok_or_else(|| named("The contract does not name the system that it reaches."))?;
        (
            given.url.as_str(),
            recipient,
            given.networks.iter().map(String::as_str).collect(),
            None,
        )
    } else {
        return Err(named(&format!(
            "{} cannot be prepared yet.",
            connection.product()
        )));
    };
    let (role, profile) = serving_role(facts, flow, alias).map_err(named)?;
    let step = files::StepFacts {
        register: register.map(|register| &register.model),
        networks: &networks,
        ..Default::default()
    };
    let mut operations = Map::new();
    let mut problems = Vec::new();
    for (name, offers) in connection.operations() {
        let variants: Result<Vec<_>, _> = offers
            .iter()
            .map(|offer| files::flow_variant(offer, &connection.contract, &step))
            .collect();
        match variants {
            Ok(variants) => {
                let operation = files::flow_operation(role, &profile, token.as_deref(), variants);
                operations.insert(name.clone(), operation);
            }
            Err(message) => problems.push(format!("Step {alias}.{name}: {message}")),
        }
    }
    if problems.is_empty() {
        Ok(Some((endpoint, audience, operations)))
    } else {
        Err(problems)
    }
}

/// The role that a flow uses at a connection, and its access profile there.
fn serving_role<'a>(
    facts: &Facts,
    flow: &'a Flow,
    alias: &str,
) -> Result<(&'a str, String), &'static str> {
    let connections: BTreeMap<&str, &str> = flow
        .connections
        .iter()
        .map(|(alias, connection)| (alias.as_str(), connection.product()))
        .collect();
    let roles: BTreeSet<&str> = processes(flow)
        .map(|process| &process["asService"])
        .filter(|service| {
            service["products"].as_array().is_some_and(|products| {
                products.iter().any(|product| {
                    product == alias || connections.get(alias).is_some_and(|kind| product == kind)
                })
            })
        })
        .filter_map(|service| service["role"].as_str())
        .collect();
    let mut roles = roles.into_iter();
    let (Some(role), None) = (roles.next(), roles.next()) else {
        return Err("The flow must use exactly one role at this connection.");
    };
    let mut profiles = facts.profiles(role, &connections, alias).into_iter();
    match (profiles.next(), profiles.next()) {
        (Some(profile), None) => Ok((role, profile)),
        _ => Err(
            "The role that the flow uses must hold exactly one access profile at this connection.",
        ),
    }
}

/// The roles that sign in at `flow`, each with its scopes and what they permit.
fn flow_access<'a>(
    facts: &Facts,
    answers: &'a InstallationAnswers,
    flow: &'a Flow,
) -> BTreeMap<&'a str, BTreeMap<&'static str, &'static str>> {
    let mut access: BTreeMap<_, BTreeMap<_, _>> = BTreeMap::new();
    for role in facts.callers(flow) {
        access.entry(role).or_default().extend([
            ("flow:start", "start"),
            ("flow:own", "read-own"),
            ("flow:result", "read-result"),
        ]);
    }
    let releaser = answers.flow(&flow.name).released_by.as_str();
    if releaser != NOBODY {
        access
            .entry(releaser)
            .or_default()
            .extend([("flow:all", "read-all"), ("flow:reconcile", "reconcile")]);
    }
    access
}

fn flow_document(
    facts: &Facts,
    answers: &InstallationAnswers,
    place: Place,
    flow: &Flow,
) -> Result<Value, &'static str> {
    let given = answers.flow(&flow.name);
    let access = flow_access(facts, answers, flow);
    if facts.callers(flow).is_empty() {
        return Err("No machine may start the flow. Name a role under callers in flow.yaml.");
    }
    let mut clients = BTreeMap::new();
    for (role, scopes) in access {
        let entry = files::FlowClient {
            role,
            scopes,
            may_name_person: false,
        };
        if clients.insert(answers.client(role), entry).is_some() {
            return Err("Two roles have the same client, and Flow needs one client for each role.");
        }
    }
    let database = database(&flow.name);
    Ok(files::flow_runtime(&files::FlowRuntime {
        institution: answers.office.name.as_str(),
        database_id: &database,
        secrets: &place.keys(&flow.name),
        database: files::verified_database(
            "runtime-url",
            "migration-url",
            Some("database-authority"),
        ),
        package: &place.version_folder().join(&flow.name).join("package"),
        package_digest: &flow.package_digest,
        service: &place.service(),
        listener: listener(&given.listen),
        issuer: answers.sign_in.issuer.as_str(),
        audience: &given.audience,
        issuer_keys: "sign-in-keys",
        call_context: None,
        clients,
        recognition_key: None,
        audit_key: "audit-key",
        audit_file: &place
            .folder
            .join("audit")
            .join(format!("{}.jsonl", flow.name)),
        sweep_seconds: 5,
        maximum_delay_seconds: 120,
        retention: files::FlowRetention {
            payload_seconds: given.retention.content_days * SECONDS_OF_A_DAY,
            history_seconds: given.retention.history_days * SECONDS_OF_A_DAY,
            audit_seconds: given.retention.audit_list_days * SECONDS_OF_A_DAY,
            backup_seconds: given.retention.backup_days * SECONDS_OF_A_DAY,
        },
    }))
}

/// The files that Flow needs from the operator, because this command cannot
/// make them: an access token for each register. By program and file name,
/// with the role that the token is for.
pub fn tokens(facts: &Facts) -> Vec<(String, String, String)> {
    let mut tokens = Vec::new();
    for flow in &facts.flows {
        for (alias, connection) in &flow.connections {
            if facts.register_of(connection).is_none() {
                continue;
            }
            if let Ok((role, _)) = serving_role(facts, flow, alias) {
                tokens.push((flow.name.clone(), format!("token-{alias}"), role.to_owned()));
            }
        }
    }
    tokens
}

/// The list for the administrator of the sign-in service: which client gets a
/// token for which program, and what the token must say. `answers` must have
/// passed [`check_answers`].
pub fn sign_in(facts: &Facts, answers: &InstallationAnswers) -> String {
    let mut text = "# What the sign-in service must know\n\n\
         Create each client below. Give it a token for each program in its rows, with the audience \
         and the content of that row.\n\n\
         | Client | Role | Program | Audience | The token must hold |\n\
         | --- | --- | --- | --- | --- |\n"
        .to_owned();
    let mut row = |role: &str, program: &str, audience: &str, holds: String| {
        text.push_str(&format!(
            "| `{}` | {role} | {program} | `{audience}` | {holds} |\n",
            answers.client(role),
        ));
    };
    let registers = facts.register_names();
    for register in &facts.registers {
        for role in facts.roles_at(register) {
            let profiles: Vec<_> = facts
                .profiles(role, &registers, &register.name)
                .into_iter()
                .map(|profile| format!("`{profile}`"))
                .collect();
            row(
                role,
                &register.name,
                &answers.register(&register.name).audience,
                format!(
                    "What `{}/identity-facts.yaml` lists for the access profile {}",
                    register.name,
                    profiles.join(" and ")
                ),
            );
        }
    }
    for flow in &facts.flows {
        for (role, scopes) in flow_access(facts, answers, flow) {
            let scopes: Vec<_> = scopes.keys().map(|scope| format!("`{scope}`")).collect();
            row(
                role,
                &flow.name,
                &answers.flow(&flow.name).audience,
                format!("The scopes {}", scopes.join(", ")),
            );
        }
    }
    text
}

/// Brings a file to a new version. `written` is what this command wrote
/// before, `standing` what stands there now and `needed` what it would write
/// today. What only the operator changed stays. The error names the places
/// that both changed.
pub fn merge(written: &Value, standing: &Value, needed: &Value) -> Result<Value, Vec<String>> {
    let mut conflicts = Vec::new();
    let merged = merge_at(
        Some(written),
        Some(standing),
        Some(needed),
        "",
        &mut conflicts,
    );
    if conflicts.is_empty() {
        Ok(merged.unwrap_or(Value::Null))
    } else {
        Err(conflicts)
    }
}

fn merge_at(
    written: Option<&Value>,
    standing: Option<&Value>,
    needed: Option<&Value>,
    at: &str,
    conflicts: &mut Vec<String>,
) -> Option<Value> {
    if standing == written || standing == needed {
        return needed.cloned();
    }
    if needed == written {
        return standing.cloned();
    }
    let (Some(Value::Object(now)), Some(Value::Object(new))) = (standing, needed) else {
        conflicts.push(at.to_owned());
        return needed.cloned();
    };
    let names: BTreeSet<&String> = now.keys().chain(new.keys()).collect();
    let members = names
        .into_iter()
        .filter_map(|name| {
            let at = format!("{at}/{}", name.replace('~', "~0").replace('/', "~1"));
            let before = written.and_then(|value| value.get(name));
            let member = merge_at(before, now.get(name), new.get(name), &at, conflicts)?;
            Some((name.clone(), member))
        })
        .collect::<Map<_, _>>();
    Some(json!(members))
}

/// The commands that bring version `place` into use, in their order.
pub fn steps(facts: &Facts, place: Place, previous: Option<&Previous>) -> String {
    let mut text = format!(
        "# Bring version {} into use\n\n\
         Run each program and each command with the account that prepared this installation. Only \
         that account can read `keys/`.\n",
        place.version
    );
    let mut number = 0;
    let mut step = |title: &str, body: String| {
        number += 1;
        text.push_str(&format!("\n## {number}. {title}\n\n{}\n", body.trim_end()));
    };
    let changed = |register: &Register| {
        previous.is_some_and(|previous| {
            previous
                .registers
                .get(&register.name)
                .is_some_and(|version| *version != register.package_version)
        })
    };
    let registers_change = facts.registers.iter().any(changed);
    if let Some(previous) = previous.filter(|previous| !previous.flows.is_empty()) {
        let plans: Vec<_> = previous
            .flows
            .iter()
            .map(|flow| format!("{} plan", flow_host(place.at(previous.version), flow, None)))
            .collect();
        if registers_change {
            step(
                "Let every open request end",
                format!(
                    "Do this before you change a register. An open request cannot continue once an \
                     action that it uses has changed. The only way back is a backup of the register.\n\n\
                     Stop taking new requests. Then list the open ones:\n\n{}\n\
                     The plan names them under `inventory.open`. Go on when that list is empty.",
                    shell(&plans)
                ),
            );
        }
        step(
            "Make a backup",
            "Back up the databases of all programs, `keys/` and `audit/`. Keep the backup of the keys \
             apart from the backup of the databases."
                .to_owned(),
        );
    }
    for (program, file, role) in tokens(facts) {
        step(
            &format!("Give {program} the token {file}"),
            format!(
                "Get an access token for the role {role} from your sign-in service and write it to \
                 `{}`. Only the account that runs Flow may read the file.\n\nFlow does not renew \
                 the token. Before it expires, write the next one to another file in the same folder \
                 and rename that file over the old one. With an expired token, requests stop with the \
                 reason `authority-denied`, and Flow does not start.",
                place.keys(&program).join(file).display()
            ),
        );
    }
    for register in &facts.registers {
        let before = previous.and_then(|previous| {
            let package = previous.registers.get(&register.name)?;
            Some((previous.version, *package))
        });
        step(
            &format!("Install the register {}", register.name),
            register_steps(place, register, before),
        );
    }
    for flow in &facts.flows {
        let before = previous.filter(|previous| previous.flows.contains(&flow.name));
        // After a change of a register no request is open, so no earlier
        // version has to be named.
        let prior = before
            .filter(|_| !registers_change)
            .map(|previous| previous.version);
        step(
            &format!("Install the flow {}", flow.name),
            flow_steps(place, &flow.name, before.is_none(), prior),
        );
    }
    let gone = previous.into_iter().flat_map(|previous| {
        previous
            .registers
            .keys()
            .chain(&previous.flows)
            .filter(|name| {
                !facts
                    .registers
                    .iter()
                    .any(|register| register.name == **name)
                    && !facts.flows.iter().any(|flow| flow.name == **name)
            })
    });
    for name in gone {
        step(
            &format!("Stop {name}"),
            "The service no longer names it. Its database and its keys stay until you remove them."
                .to_owned(),
        );
    }
    text
}

fn shell(commands: &[String]) -> String {
    format!("```sh\n{}\n```\n", commands.join("\n"))
}

fn flow_host(place: Place, flow: &str, prior: Option<u32>) -> String {
    let folder = place.version_folder().join(flow);
    let folder = folder.display();
    let prior = prior.map_or(String::new(), |version| {
        let before = place.at(version).version_folder().join(flow);
        format!(
            " --prior-installation {}/installation.yaml",
            before.display()
        )
    });
    format!(
        "flow-host --installation {folder}/installation.yaml --runtime {folder}/runtime.yaml{prior}"
    )
}

fn flow_steps(place: Place, flow: &str, first: bool, prior: Option<u32>) -> String {
    let mut body = String::new();
    if first {
        body.push_str(&format!(
            "Run this file once as a database administrator. `$ADMIN_URL` is the address of the \
             server. The file holds passwords.\n\n{}\n",
            shell(&[format!(
                "psql \"$ADMIN_URL\" --set ON_ERROR_STOP=1 --file {}",
                place.keys(flow).join("database.sql").display()
            )])
        ));
    } else {
        body.push_str("Stop Flow.\n\n");
    }
    let host = flow_host(place, flow, prior);
    let before = prior.map_or(String::new(), |version| {
        let before = place.at(version).version_folder().join(flow);
        format!(" --prior {}/runtime.yaml", before.display())
    });
    body.push_str(&shell(&[
        format!("{} migrate", flow_host(place, flow, None)),
        format!("{host} plan{before}"),
    ]));
    if prior.is_some() {
        body.push_str(
            "\nThe plan lists the open requests under `inventory.open`. A request ends on the version \
             that it began with. If one of them began before the previous version, name that version \
             too: add its files with `--prior-installation` and `--prior`, oldest first, to each \
             command below.\n",
        );
    }
    body.push_str(&format!(
        "\nRead the plan. If you approve it, write its `planDigest` and your name into the next \
         command.\n\n{}",
        shell(&[
            format!(
                "{host} apply{before} --approved-plan \"$PLAN_DIGEST\" --operator \"$YOUR_NAME\""
            ),
            format!("{host} serve{before}"),
        ])
    ));
    body
}

/// The steps of one register. `before` names the version that runs today and
/// the version that packaged the register for it.
fn register_steps(place: Place, register: &Register, before: Option<(u32, u32)>) -> String {
    let name = &register.name;
    let folder = place.version_folder().join(name);
    let folder = folder.display();
    let serve = format!("breg --runtime-config {folder}/runtime.yaml");
    if before.is_some_and(|(_, package)| package == register.package_version) {
        return format!(
            "The register itself has not changed. Restart it with the settings of this version.\n\n{}",
            shell(&[serve])
        );
    }
    let baseline = before.map_or(String::new(), |(_, package)| {
        format!(
            " --baseline-package {}",
            place.register_package(name, package).display()
        )
    });
    // Until the package is applied, the active one is that of the version before.
    let active = match before {
        Some((version, _)) => place.at(version).version_folder().join(name),
        None => place.version_folder().join(name),
    };
    let active = active.join("runtime.yaml");
    let active = active.display();
    let package = place.register_package(name, place.version);
    let package = package.display();
    let mut prepare = vec![
        format!("bregctl check \"$PROJECT\" --runtime-config {folder}/runtime.yaml"),
        format!("bregctl provision \"$PROJECT\" --runtime-config {folder}/runtime-test.yaml --admin-url-file \"$ADMIN_URL_FILE\"{baseline}"),
    ];
    let mut body =
        "`$PROJECT` is the absolute path of the register in the service. `$ADMIN_URL_FILE` is a \
         file with the address of a database administrator. `$TEST_CREDENTIALS` is a file with a \
         token for each step of the tests of the register.\n\n"
            .to_owned();
    let mut reviewed = String::new();
    if before.is_some() {
        prepare.push(format!("bregctl migration draft \"$PROJECT\"{baseline} --runtime-config {folder}/runtime-test.yaml --output {folder}/reviewed --id version-{}", place.version));
        reviewed = format!(" --reviewed-migrations {folder}/reviewed");
        body.push_str(&shell(&prepare));
        body.push_str(&format!(
            "\nThe files under `{folder}/reviewed` name every change of access. Somebody who may decide \
             that must read them now. If the command answers that there is nothing to review, leave \
             out `--reviewed-migrations` below.\n\n"
        ));
        prepare.clear();
    }
    prepare.extend([
        format!("bregctl test \"$PROJECT\" --runtime-config {folder}/runtime-test.yaml --credentials \"$TEST_CREDENTIALS\" --output {folder}/test-receipt.json{baseline}{reviewed}"),
        format!("bregctl package \"$PROJECT\" --test-receipt {folder}/test-receipt.json --output {folder}/build{baseline}{reviewed}"),
        format!("bregctl provision --runtime-config {active} --package {package} --admin-url-file \"$ADMIN_URL_FILE\""),
        format!("bregctl plan --runtime-config {active} --package {package}"),
    ]);
    body.push_str(&shell(&prepare));
    let initial = if before.is_some() { "" } else { " --initial" };
    body.push_str(&format!(
        "\nRead the plan. If you approve it, go on.\n\n{}",
        shell(&[
            format!("bregctl apply{initial} --runtime-config {active} --package {package}"),
            serve,
        ])
    ));
    body
}

/// The names of the secret files that `document` refers to.
pub fn references(document: &Value) -> BTreeSet<String> {
    match document {
        Value::String(text) => text
            .strip_prefix("secret:file/")
            .map(str::to_owned)
            .into_iter()
            .collect(),
        Value::Array(items) => items.iter().flat_map(references).collect(),
        Value::Object(members) => members.values().flat_map(references).collect(),
        _ => BTreeSet::new(),
    }
}

#[cfg(test)]
mod tests;
