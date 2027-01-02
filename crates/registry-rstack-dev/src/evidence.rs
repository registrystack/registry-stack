// SPDX-License-Identifier: Apache-2.0
//! Evidence under `rstack dev`: a local target for the project, its package and
//! authority, and the loopback key set that stands in for the identity provider.
//! The runner serves only the source mocks declared in the plan. Evidence
//! keeps no database unless the target declares credential status, so a run
//! of Evidence alone needs neither PostgreSQL nor Docker. With credential
//! status, the run makes the status keys but not the database: the project
//! supplies the database URL secrets. This module is part of `products`,
//! which owns the run's directory, tool spawning and logs.

use std::{
    io::{Read, Write},
    net::TcpStream,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::JoinHandle,
};

use super::*;

/// How long the key set server waits on one client before it drops it.
const JWKS_CLIENT_TIMEOUT: Duration = Duration::from_secs(2);
/// The largest request head the key set server reads.
const JWKS_REQUEST_LIMIT: usize = 8 * 1024;

/// A loopback HTTP server on the run issuer's reserved listener that answers
/// every GET with the issuer's public key set. The generated Evidence target
/// fetches the keys by URI, and nothing else serves them when Evidence runs
/// alone, so the runner serves them for as long as Evidence runs.
pub(super) struct JwksServer {
    origin: String,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl JwksServer {
    pub(super) fn start(listener: TcpListener, jwks: &Value) -> Result<Self> {
        listener.set_nonblocking(true)?;
        let origin = format!("http://{}", listener.local_addr()?);
        let body = serde_json::to_vec(jwks)?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread = thread::Builder::new()
            .name("rstack-dev-jwks".into())
            .spawn({
                let stop = stop.clone();
                move || {
                    while !stop.load(Ordering::Relaxed) {
                        match listener.accept() {
                            Ok((stream, _)) => serve_jwks(stream, &body),
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(10));
                            }
                            Err(_) => break,
                        }
                    }
                }
            })?;
        Ok(Self {
            origin,
            stop,
            thread: Some(thread),
        })
    }

    fn uri(&self) -> String {
        format!("{}/jwks", self.origin)
    }
}

impl Drop for JwksServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            // The accept loop polls the flag and ends within a poll interval.
            let _ = thread.join();
        }
    }
}

/// Answers one request: the key set for a GET, nothing else. A client that
/// stalls or sends more than a request head is dropped.
fn serve_jwks(mut stream: TcpStream, body: &[u8]) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(JWKS_CLIENT_TIMEOUT));
    let _ = stream.set_write_timeout(Some(JWKS_CLIENT_TIMEOUT));
    let mut head = Vec::new();
    let mut chunk = [0_u8; 1024];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(read) => head.extend_from_slice(&chunk[..read]),
        }
        if head.len() > JWKS_REQUEST_LIMIT {
            return;
        }
    }
    let response = if head.starts_with(b"GET ") {
        let mut response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        response
    } else {
        b"HTTP/1.1 405 Method Not Allowed\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            .to_vec()
    };
    // A client that left early is the client's loss.
    let _ = stream.write_all(&response);
}

/// The listener stays reserved while the run generates its connection tokens.
pub(super) struct ReservedSourceMock {
    connection: LocalId,
    listener: ReservedListener,
    token_file: Option<PathBuf>,
}

impl ProductRunner<'_> {
    /// Prepares the project for a run and returns the runtime configuration
    /// `evidence serve` reads. The project is copied so the run never writes
    /// into the adopter's tree. The project must supply `local-target.yaml`;
    /// that target and the authority it names are passed to `evidencectl
    /// target new --settings`, with development secrets generated for every
    /// secret it references. The target is pointed at the run's listener,
    /// issuer and key set, and the package and authority are built and
    /// activated the way a deployment would.
    pub(super) fn activate_evidence(
        &mut self,
        entry: &plan::ProductPlan,
        project: &Path,
        bind: &str,
    ) -> Result<PathBuf> {
        let work_root = if entry.id.is_some() {
            let path = self.root.join(entry.resource_name());
            private_directory(&path)?;
            path
        } else {
            self.root.to_owned()
        };
        let plan = &self.input.plan;
        let work = work_root.join("evidence-project");
        copy_project(project, &work)?;
        let target_dir = work_root.join("evidence-target");
        let candidate = work_root.join(CANDIDATE_DIRECTORY);
        let package_root = work_root.join(PACKAGE_DIRECTORY);
        // `target new` prints no JSON report, so it runs without `--format json`.
        self.ensure_active()?;
        let secrets = work.join(".generated").join("secrets");
        plan::require_file_inside(
            &work,
            Path::new(AUTHORED_TARGET_FILE),
            "/products",
            "Evidence local target (local-target.yaml)",
        )?;
        let authored_target = work.join(AUTHORED_TARGET_FILE);
        if let Some(bindings) = &mut self.bindings {
            bindings.configure_evidence(&authored_target, &secrets)?;
        }
        self.generate_authored_secrets(&authored_target, &work, &secrets)?;
        let new_target = [
            "target".as_ref(),
            "new".as_ref(),
            target_dir.as_os_str(),
            "--settings".as_ref(),
            authored_target.as_os_str(),
        ];
        run_logged_tool(
            &self.input.binaries[&Product::Evidence].tool,
            &new_target,
            self.root,
            (&entry.resource_name(), "target"),
            false,
            || self.ensure_active(),
        )?;
        if plan.jwks_uri().is_none() && self.jwks.is_none() && self.input.session_binary.is_none() {
            let listener = self
                .issuer_listener
                .take()
                .context("the run issuer listener is not reserved")?;
            self.jwks = Some(JwksServer::start(listener, &self.issuer_jwks()?)?);
        }
        let jwks_uri = self
            .jwks
            .as_ref()
            .map(JwksServer::uri)
            .or_else(|| plan.jwks_uri().map(str::to_owned))
            .or_else(|| {
                self.input
                    .session_binary
                    .as_ref()
                    .map(|_| format!("{}/jwks", plan.issuer))
            })
            .context("missing Evidence key endpoint")?;
        let target_file = target_dir.join("target.yaml");
        let (missing, mocks) = self.point_target_at_run(
            &target_file,
            (bind, &jwks_uri),
            &secrets,
            &package_root,
            entry,
        )?;
        for name in missing {
            self.tool(
                Product::Evidence,
                "keygen",
                &[
                    "token".as_ref(),
                    "--output".as_ref(),
                    secrets.join(name).as_os_str(),
                ],
            )?;
        }
        for mock in mocks {
            self.start_source_mock(mock, &entry.project, &work)?;
        }
        let target_argument = ["--target".as_ref(), target_file.as_os_str()];
        self.tool(
            Product::Evidence,
            "check",
            &[&[work.as_os_str()], &target_argument[..]].concat(),
        )?;
        self.tool(
            Product::Evidence,
            "package",
            &[
                &[work.as_os_str()][..],
                &target_argument[..],
                &["--output".as_ref(), candidate.as_os_str()][..],
            ]
            .concat(),
        )?;
        // The runtime reads the package from the target's package root, which
        // is not the packaging output.
        copy_project(&candidate.join("bundle"), &package_root)?;
        set_tree_mode(&package_root, 0o555, 0o444)?;
        let config = candidate.join("runtime.yaml");
        let document = candidate.join("compiled-authority.yaml");
        run_logged_tool(
            &self.input.binaries[&Product::Evidence].runtime,
            &[
                "authority".as_ref(),
                "activate".as_ref(),
                "--runtime-config".as_ref(),
                config.as_os_str(),
                "--document".as_ref(),
                document.as_os_str(),
            ],
            self.root,
            (&entry.resource_name(), "activate"),
            false,
            || self.ensure_active(),
        )?;
        Ok(config)
    }

    fn start_source_mock(
        &mut self,
        mock: ReservedSourceMock,
        project: &Path,
        work: &Path,
    ) -> Result<()> {
        self.ensure_active()?;
        let config = self.input.plan.source_mocks[&mock.connection]
            .project_config(project)
            .context("the source mock configuration must be inside the Evidence project")?;
        let address = mock.listener.local_addr()?;
        let kind = RuntimeKind::SourceMock {
            connection: mock.connection,
            authenticated: mock.token_file.is_some(),
            address,
        };
        let mut command = guard::Command::isolated(
            self.root,
            &format!("runtime-{}", kind.name()),
            &self.input.binaries[&Product::Evidence].tool,
            work,
            &BTreeMap::new(),
        )
        .map_err(operational)?;
        command
            .args(["source", "mock", "serve", "--config"])
            .arg(config)
            .arg("--http-addr")
            .arg(address.to_string());
        if let Some(path) = mock.token_file {
            command.arg("--bearer-token-file").arg(path);
        }
        self.start_runtime(kind, command, mock.listener, "/")
    }

    /// Makes the development secrets an authored target references, in the
    /// secret root the run points the target at: the signing keypair at the
    /// target's own `publicJwkFile`, the subject-binding and audit hash keys,
    /// and the credential status keys. Source tokens are made after the target
    /// is pointed at the run. A secret that already exists is kept.
    fn generate_authored_secrets(
        &self,
        authored_target: &Path,
        work: &Path,
        secrets: &Path,
    ) -> Result<()> {
        let target = read_yaml(authored_target)?;
        let secret_name = |reference: &Value| {
            reference
                .as_str()
                .and_then(|text| text.strip_prefix("secret:file/"))
                .map(str::to_owned)
        };
        if target["signer"]["type"] == "local-jwk" {
            let private = secret_name(&target["signer"]["privateKeyRef"]).context(
                "the authored target's signer privateKeyRef must be a secret:file/ reference",
            )?;
            let public = Path::new(
                target["signer"]["publicJwkFile"]
                    .as_str()
                    .context("the authored target's signer needs a publicJwkFile")?,
            );
            ensure!(
                public.is_relative()
                    && public
                        .components()
                        .all(|part| matches!(part, std::path::Component::Normal(_))),
                "the authored target's publicJwkFile must be a path inside the project"
            );
            ensure!(
                private == GENERATED_SIGNING_KEY,
                "the run generates its signing key as secret:file/{GENERATED_SIGNING_KEY}; \
                 name that key as the authored target's signer privateKeyRef"
            );
            if !secrets.join(&private).exists() {
                self.tool(
                    Product::Evidence,
                    "keygen",
                    &[
                        "signing".as_ref(),
                        "--output-dir".as_ref(),
                        secrets.as_os_str(),
                        "--public-output".as_ref(),
                        work.join(public).as_os_str(),
                    ],
                )?;
            }
        }
        for name in authored_key_secrets(&target) {
            if !secrets.join(&name).exists() {
                self.tool(
                    Product::Evidence,
                    "keygen",
                    &[
                        "secret".as_ref(),
                        "--output".as_ref(),
                        secrets.join(name).as_os_str(),
                    ],
                )?;
            }
        }
        Ok(())
    }

    fn issuer_jwks(&self) -> Result<Value> {
        self.issuer
            .as_ref()
            .map(|issuer| issuer.public_jwks())
            .context("the run issuer is not ready")
    }

    /// Rewrites the generated target for this run and returns the names of the
    /// missing development secrets and the reservations for declared mocks.
    pub(super) fn point_target_at_run(
        &self,
        target_file: &Path,
        (bind, jwks_uri): (&str, &str),
        secrets: &Path,
        package: &Path,
        entry: &plan::ProductPlan,
    ) -> Result<(Vec<String>, Vec<ReservedSourceMock>)> {
        let mut target = read_yaml(target_file)?;
        let oidc = &mut target["authentication"]["oidc"];
        // The run issuer is the key set server's own origin: a local Evidence
        // target accepts only a canonical loopback issuer whose key set is
        // served from that origin.
        configure_run_oidc(
            oidc,
            &self.input.plan.issuer,
            jwks_uri,
            &entry.audience,
            self.input.plan.jwks_uri().is_some(),
        )?;
        if let Some(exchanges) = self
            .external_preview_session
            .as_ref()
            .and_then(|session| session.assertion_issuers_for(entry.key()))
        {
            let issuer = oidc["issuers"]
                .as_object_mut()
                .and_then(|entries| entries.values_mut().next())
                .and_then(Value::as_object_mut)
                .context("rstack dev needs exactly one Evidence caller issuer entry")?;
            admit_exchange_clients(issuer, exchanges);
        }
        target["authentication"]["callContext"] = self.call_context()?.verifier();
        copy_session_jwks(self.root, secrets, entry.key())?;
        target["listener"]["bind"] = json!(bind);
        target["service"]["publicOrigin"] = json!(format!("http://{bind}"));
        target["package"]["root"] = json!(package);
        target["secretProviders"]["file"]["root"] = json!(secrets);
        target["audit"]["path"] = json!(package.with_file_name("evidence-audit.jsonl"));
        target["audit"]["retentionDays"] = json!(90);
        let mut mocks = Vec::new();
        for connection in self.input.plan.source_mocks.keys() {
            let token_file = plan::validate_mock_connection(
                &target,
                connection,
                &format!("/sourceMocks/{connection}"),
            )?
            .map(|reference| secrets.join(reference.name()));
            let listener = ReservedListener::bind((Ipv4Addr::LOCALHOST, 0))
                .context("reserve a loopback listener for the source mock")
                .map_err(operational)?;
            let origin = format!("http://{}", listener.local_addr()?);
            let endpoints = target["connections"][connection.as_str()]["endpoints"]
                .as_object_mut()
                .context("missing Evidence source mock endpoints")?;
            for endpoint in endpoints.values_mut() {
                endpoint["origin"] = json!(origin);
            }
            mocks.push(ReservedSourceMock {
                connection: connection.clone(),
                listener,
                token_file,
            });
        }
        let mut references = BTreeSet::new();
        collect_file_secrets(&target["connections"], &mut references);
        write_private(target_file, &generated_yaml(&target)?)?;
        let missing = references
            .into_iter()
            .filter(|name| !secrets.join(name).exists())
            .collect();
        Ok((missing, mocks))
    }
}

/// Evidence resolves file references under its own project copy. Keep that
/// root and place only Session's public key set beside its existing files.
fn copy_session_jwks(run: &Path, secrets: &Path, project: &str) -> Result<()> {
    use session_run::PreviewCallContext;

    let bytes = crate::read_private(&PreviewCallContext::public_jwks_path(run))?
        .context("missing Session call-context public key set")?;
    crate::ensure_private(
        secrets.parent().context("missing generated directory")?,
        true,
    )?;
    crate::ensure_private(secrets, true)?;
    let path = PreviewCallContext::public_jwks_path(secrets);
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
    {
        Ok(mut file) => file
            .write_all(&bytes)
            .context("cannot write Session's public key set"),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let collision = format!(
                "Evidence project {project} already has .generated/secrets/session-call-context-jwks. \
                 rstack dev writes Session's public key set under that name. \
                 Rename or delete that file in the project."
            );
            let existing = crate::read_private(&path).with_context(|| collision.clone())?;
            ensure!(existing == Some(bytes), "{collision}");
            Ok(())
        }
        Err(error) => Err(error).context("cannot create Session's public key set for Evidence"),
    }
}

/// Points the target's sole issuer entry at the issuer and resource of this
/// run. An external issuer keeps its authored token and claim settings.
pub(crate) fn configure_run_oidc(
    oidc: &mut Value,
    issuer: &str,
    jwks_uri: &str,
    audience: &str,
    external: bool,
) -> Result<()> {
    let entry = oidc["issuers"]
        .as_object_mut()
        .filter(|entries| entries.len() == 1)
        .and_then(|entries| entries.values_mut().next())
        .and_then(Value::as_object_mut)
        .context("rstack dev needs exactly one Evidence caller issuer entry")?;
    entry.insert("issuer".into(), json!(issuer));
    entry.insert("jwksSource".into(), json!({"type": "uri", "uri": jwks_uri}));
    entry.insert("audience".into(), json!(audience));
    if !external {
        entry.insert(
            "maximumTokenLifetimeSeconds".into(),
            json!(crate::issuer::TOKEN_LIFETIME_SECONDS),
        );
        entry.insert("accessTokenType".into(), json!("at+jwt"));
        entry.insert("algorithms".into(), json!(["ES256"]));
        oidc["principalClaim"] = json!("sub");
        oidc["requesterTagsClaim"] = json!("evidence_tags");
        oidc["evidenceAudienceClaim"] = json!("evidence_audience");
    }
    Ok(())
}

/// The target a project authors beside its Sources.
const AUTHORED_TARGET_FILE: &str = "local-target.yaml";

/// The signing key's file name in the secret root, which `evidencectl keygen
/// signing` fixes.
const GENERATED_SIGNING_KEY: &str = "signing-p256-private-jwk";

/// Reads a YAML file as JSON.
pub(crate) fn read_yaml(path: &Path) -> Result<Value> {
    let text =
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    Ok(
        registry_platform_yaml::Reader::new(path.display().to_string())
            .scan(text.as_bytes())
            .map_err(|_| anyhow::anyhow!("{} is not valid YAML", path.display()))?
            .with_context(|| format!("{} is empty", path.display()))?
            .to_json_value(),
    )
}

/// The run's Evidence package directory name, inside the run directory.
const PACKAGE_DIRECTORY: &str = "evidence-package";

/// The run's Evidence packaging output directory name, inside the run directory.
const CANDIDATE_DIRECTORY: &str = "evidence-candidate";

/// Makes the run's Evidence package and packaging output writable again so the
/// run directory can be removed. Evidence refuses a package that is not
/// read-only, and `evidencectl package` writes its output read-only.
pub(super) fn unlock_package(root: &Path) -> Result<()> {
    unlock_outputs(root)?;
    // A named project stages the same two outputs one directory deeper.
    // Recovery can reach a partially removed run without its captured plan.
    // Never descend through links or into the copied, authored project.
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_prefix("project-"))
                .is_some_and(|id| LocalId::new(id).is_ok())
        {
            unlock_outputs(&entry.path())?;
        }
    }
    Ok(())
}

fn unlock_outputs(root: &Path) -> Result<()> {
    for name in [PACKAGE_DIRECTORY, CANDIDATE_DIRECTORY] {
        let directory = root.join(name);
        match fs::symlink_metadata(&directory) {
            Ok(meta) => {
                ensure!(meta.is_dir(), "expected an Evidence package directory");
                unlock_directories(&directory)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

// Only directories need write permission to remove entries. Do not chmod
// files, including files that could have other links outside this run.
fn unlock_directories(path: &Path) -> Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            unlock_directories(&entry.path())?;
        }
    }
    Ok(())
}

/// Sets every directory under `path`, itself included, to `directory_mode` and
/// every file to `file_mode`. A directory is opened up before its entries are
/// read and closed after, so both directions can walk the tree.
fn set_tree_mode(path: &Path, directory_mode: u32, file_mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        !metadata.file_type().is_symlink(),
        "the Evidence package contains a symlink"
    );
    if metadata.is_dir() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        for entry in fs::read_dir(path)? {
            set_tree_mode(&entry?.path(), directory_mode, file_mode)?;
        }
        fs::set_permissions(path, fs::Permissions::from_mode(directory_mode))?;
    } else {
        fs::set_permissions(path, fs::Permissions::from_mode(file_mode))?;
    }
    Ok(())
}

/// The `secret:file/` names of the keys an authored target references that the
/// run makes with `evidencectl keygen secret` when they are missing: the
/// subject-binding and audit hash keys, and the credential status key rings
/// and hook keys. The status database URLs are not keys and are never made.
fn authored_key_secrets(target: &Value) -> BTreeSet<String> {
    let status = &target["credentialStatus"];
    let mut references = vec![
        &target["subjectBinding"]["secretRef"],
        &target["audit"]["hashKeyRef"],
    ];
    for ring in ["pseudonymKeys", "holderDigestKeys"] {
        references.push(&status[ring]["current"]["keyRef"]);
        if let Some(retained) = status[ring]["retained"].as_array() {
            references.extend(retained.iter().map(|key| &key["keyRef"]));
        }
    }
    for source in status["hookSources"].as_array().into_iter().flatten() {
        references.push(&source["hmacSha256KeyRef"]);
        references.push(&source["previousHmacSha256KeyRef"]);
    }
    references
        .into_iter()
        .filter_map(|reference| reference.as_str()?.strip_prefix("secret:file/"))
        .map(str::to_owned)
        .collect()
}

/// The names of every `secret:file/<name>` reference under `value`.
fn collect_file_secrets(value: &Value, names: &mut BTreeSet<String>) {
    match value {
        Value::String(text) => {
            if let Some(name) = text.strip_prefix("secret:file/") {
                names.insert(name.to_owned());
            }
        }
        Value::Array(items) => items
            .iter()
            .for_each(|item| collect_file_secrets(item, names)),
        Value::Object(map) => map
            .values()
            .for_each(|item| collect_file_secrets(item, names)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authored_oidc() -> Value {
        json!({
            "issuers": {"primary": {
                "issuer": "https://unused.example.test",
                "jwksSource": {"type": "uri", "uri": "https://unused.example.test/keys"},
                "accessTokenType": "JWT",
                "algorithms": ["RS256"],
                "allowedClients": ["reader"],
            }},
            "principalClaim": "client_id",
            "requesterTagsClaim": "roles",
            "evidenceAudienceClaim": "aud_evidence",
        })
    }

    #[test]
    fn pointing_the_target_at_the_run_rewrites_only_the_declared_connection_origin() {
        let run = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(run.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let root = run.path();
        let bind = format!("{}:8080", Ipv4Addr::LOCALHOST);
        let issuer = format!("http://{}:8082", Ipv4Addr::LOCALHOST);
        let audience = "urn:test:evidence";
        let input: RunInput = serde_json::from_value(json!({
            "run_id": "0123456789abcdef0123456789abcdef",
            "project": root,
            "ttl_seconds": 300,
            "plan": {
                "issuer": issuer,
                "products": [{"product": "evidence", "project": ".", "audience": audience}],
                "people": {},
                "journeyFile": "dev-journeys.yaml",
                "sourceMocks": {"synthetic-register": {"configFile": "mocks/source.yaml"}}
            },
            "schema_people": [],
            "casework_principals": {},
            "binaries": {}
        }))
        .unwrap();
        let terminate = AtomicBool::new(false);
        let mut runner = ProductRunner::new(Arc::new(input), root, &terminate).unwrap();
        runner.call_context = Some(session_run::PreviewCallContext::unserved(root).unwrap());
        let entry = &runner.input.plan.products[0];
        let mut target = read_yaml(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/evidence/examples/standalone/local-target.yaml"),
        )
        .unwrap();
        let connections = &mut target["connections"];
        connections["other"] = connections["synthetic-register"].clone();
        let endpoints = &mut connections["synthetic-register"]["endpoints"];
        endpoints["lookup"] = endpoints["register"].clone();
        endpoints["lookup"]["origin"] = json!(format!("http://{}:8083", Ipv4Addr::LOCALHOST));
        endpoints["lookup"]["attemptTimeoutMilliseconds"] = json!(500);
        let target_file = root.join("target.yaml");
        write_private(&target_file, &generated_yaml(&target).unwrap()).unwrap();

        let point_target = || {
            runner.point_target_at_run(
                &target_file,
                (&bind, &format!("{issuer}/jwks")),
                &root.join("secrets"),
                &root.join(PACKAGE_DIRECTORY),
                entry,
            )
        };
        let (missing, mocks) = point_target().unwrap();

        let actual = read_yaml(&target_file).unwrap();
        let origin = actual["connections"]["synthetic-register"]["endpoints"]["register"]["origin"]
            .as_str()
            .unwrap();
        assert!(is_loopback_run_issuer(origin));
        assert_ne!(origin, issuer);
        assert_ne!(origin, format!("http://{bind}"));
        for name in ["register", "lookup"] {
            let endpoint = &mut target["connections"]["synthetic-register"]["endpoints"][name];
            assert_ne!(endpoint["origin"], origin);
            endpoint["origin"] = json!(origin);
        }
        assert_eq!(actual["connections"], target["connections"]);
        assert_eq!(mocks.len(), 1);
        let mock = &mocks[0];
        assert_eq!(mock.connection.as_str(), "synthetic-register");
        assert_eq!(
            origin,
            format!("http://{}", mock.listener.local_addr().unwrap())
        );
        assert_eq!(
            mock.token_file,
            Some(root.join("secrets/synthetic-source-token"))
        );
        // Key generation refuses to overwrite an existing file.
        assert_eq!(missing.len(), 1);

        // The private copy may differ from the target checked before launch.
        target["connections"]["synthetic-register"]["endpoints"]["lookup"]["authentication"]
            ["tokenRef"] = json!("secret:file/other-token");
        write_private(&target_file, &generated_yaml(&target).unwrap()).unwrap();
        let refusal = point_target()
            .err()
            .expect("the mock must not select one of two different tokens");
        assert!(refusal
            .to_string()
            .contains("do not share one authentication"));
        assert_eq!(read_yaml(&target_file).unwrap(), target);
    }

    #[test]
    fn credential_status_keys_are_generated_but_not_the_database_urls() {
        let names = authored_key_secrets(&json!({
            "subjectBinding": {"secretRef": "secret:file/subject-binding-hmac-key"},
            "audit": {"hashKeyRef": "secret:file/audit-hmac-key"},
            "credentialStatus": {
                "database": {
                    "runtimeUrlRef": "secret:file/status-runtime-url",
                    "migrationUrlRef": "secret:file/status-migration-url",
                    "caBundleRef": "secret:file/status-ca"
                },
                "pseudonymKeys": {
                    "current": {"version": 2, "keyRef": "secret:file/pseudonym-2"},
                    "retained": [{"version": 1, "keyRef": "secret:file/pseudonym-1"}]
                },
                "holderDigestKeys": {
                    "current": {"version": 1, "keyRef": "secret:file/holder-digest-1"}
                },
                "hookSources": [
                    {
                        "publisher": "https://registry.example.org",
                        "hmacSha256KeyRef": "secret:file/hook-current",
                        "previousHmacSha256KeyRef": "secret:file/hook-previous"
                    },
                    {
                        "publisher": "https://other.example.org",
                        "hmacSha256KeyRef": "secret:env/OTHER_HOOK_KEY"
                    }
                ]
            }
        }));
        assert_eq!(
            names.into_iter().collect::<Vec<_>>(),
            [
                "audit-hmac-key",
                "holder-digest-1",
                "hook-current",
                "hook-previous",
                "pseudonym-1",
                "pseudonym-2",
                "subject-binding-hmac-key",
            ]
        );
    }

    #[test]
    fn a_target_without_credential_status_generates_only_its_hash_keys() {
        let names = authored_key_secrets(&json!({
            "subjectBinding": {"secretRef": "secret:file/subject-binding-hmac-key"},
            "audit": {"hashKeyRef": "secret:env/AUDIT_KEY"}
        }));
        assert_eq!(
            names.into_iter().collect::<Vec<_>>(),
            ["subject-binding-hmac-key"]
        );
    }

    #[test]
    fn shared_source_token_is_generated_only_once() {
        let mut names = BTreeSet::new();
        collect_file_secrets(
            &json!({"endpoints": {
                "first": {"authentication": {"tokenRef": "secret:file/source-token"}},
                "second": {"authentication": {"tokenRef": "secret:file/source-token"}}
            }}),
            &mut names,
        );
        assert_eq!(names.len(), 1);
    }

    #[test]
    fn an_authored_target_reads_the_run_issuer_claims() {
        let mut oidc = authored_oidc();
        let issuer = "http://127.0.0.1:36001";
        let key_set = format!("{issuer}/jwks");
        configure_run_oidc(&mut oidc, issuer, &key_set, "urn:example:evidence", false).unwrap();
        assert_eq!(
            oidc,
            json!({
                "issuers": {"primary": {
                    "issuer": issuer,
                    "jwksSource": {"type": "uri", "uri": key_set},
                    "audience": "urn:example:evidence",
                    "maximumTokenLifetimeSeconds": 3600,
                    "accessTokenType": "at+jwt",
                    "algorithms": ["ES256"],
                    "allowedClients": ["reader"],
                }},
                "principalClaim": "sub",
                "requesterTagsClaim": "evidence_tags",
                "evidenceAudienceClaim": "evidence_audience",
            })
        );
    }

    #[test]
    fn an_external_issuer_keeps_its_authored_claims_and_token_profile() {
        let mut oidc = authored_oidc();
        let issuer = "https://issuer.example.test";
        let key_set = format!("{issuer}/jwks");
        let mut expected = oidc.clone();
        expected["issuers"]["primary"]["issuer"] = json!(issuer);
        expected["issuers"]["primary"]["jwksSource"] = json!({"type": "uri", "uri": key_set});
        expected["issuers"]["primary"]["audience"] = json!("urn:example:evidence");

        configure_run_oidc(&mut oidc, issuer, &key_set, "urn:example:evidence", true).unwrap();
        assert_eq!(oidc, expected);
    }

    #[test]
    fn a_run_refuses_to_select_an_issuer_from_an_ambiguous_target() {
        let mut oidc = authored_oidc();
        oidc["issuers"]["secondary"] = oidc["issuers"]["primary"].clone();
        let before = oidc.clone();
        assert!(configure_run_oidc(
            &mut oidc,
            "https://issuer.example.test",
            "https://issuer.example.test/jwks",
            "urn:example:evidence",
            false,
        )
        .is_err());
        assert_eq!(oidc, before);
    }
}
