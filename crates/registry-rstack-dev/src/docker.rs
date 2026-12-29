// SPDX-License-Identifier: Apache-2.0
//! PostgreSQL containers published on loopback, serving verified TLS and
//! removed by run label when the run stops, expires or is recovered.

use registry_platform_provision::{
    sql::{create_function_role_sql, quote_identifier, quote_literal},
    FunctionPlan, Scope,
};
use serde::Serialize;

use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

use super::{connections::HostInput, database, operational, write_private};

/// The label every managed run's container carries, valued with the run ID.
pub(super) const LABEL: &str = "org.registrystack.rstack.dev-run";
const PROJECT_LABEL: &str = "org.registrystack.rstack.development-project";
const PG_VOLUME_PATH: &str = "/var/lib/postgresql";

pub(super) fn volume_name(key: &str) -> String {
    format!("rstack-development-project-{key}")
}

fn state_root_label(root: &Path) -> Result<String> {
    let state = root.parent().context("missing development state root")?;
    Ok(format!(
        "org.registrystack.rstack.state-root={}",
        state.display()
    ))
}

/// The official multi-arch PostgreSQL image.
const DEFAULT_IMAGE: &str =
    "postgres:18.7@sha256:2ea8630df176ad090ec92136dee850397c5af8781e4bcf2e4162593691c61bbc";
/// The PostGIS image a run starts only when a BReg project in the plan
/// requires PostGIS. It is published for linux/amd64 only, so Apple Silicon
/// runs it under emulation.
const POSTGIS_IMAGE: &str =
    "postgis/postgis:18-3.6@sha256:4a43e3c3e5d55b9208240fc71db543b79c638766280c625a425bd0a2390989c4";
const POSTGIS_PLATFORM: &str = "linux/amd64";
/// The mail sink a run starts when a Notifications project declares an `smtp`
/// provider.
const MAILPIT_IMAGE: &str =
    "ghcr.io/axllent/mailpit:v1.31.2@sha256:74d609a42ec279aa63c6b4622a6fa9b5408d1ad5b1d76a1c4be40a265ce0863d";
const MAILPIT_SMTP_PORT: &str = "1025";
const MAILPIT_UI_PORT: &str = "8025";

/// How long the server may take to accept connections, and then to serve TLS.
const READY_DEADLINE: Duration = Duration::from_secs(60);
const READY_POLL: Duration = Duration::from_millis(250);
/// How long Docker may take to answer whether its daemon runs.
const PROBE_DEADLINE: Duration = Duration::from_secs(30);
/// How long one Docker command other than a pull may take.
const COMMAND_DEADLINE: Duration = Duration::from_secs(120);
const PULL_DEADLINE: Duration = Duration::from_secs(600);
/// Docker output a run reads, and the stderr an error repeats.
const MAXIMUM_OUTPUT_BYTES: u64 = 1024 * 1024;
const MAXIMUM_ERROR_CHARACTERS: usize = 400;

/// The server reopens its data volume using these PostgreSQL TLS paths.
/// Each start installs a fresh certificate and key there.
const SERVER_CERTIFICATE: &str = "/var/lib/postgresql/rstack-dev-server.crt";
const SERVER_KEY: &str = "/var/lib/postgresql/rstack-dev-server.key";
/// Local connections inside the container stay trusted for the image's own
/// tooling; every TCP connection must use TLS and a password.
const PG_HBA: &[u8] = b"local all all trust\nhostssl all all all scram-sha-256\n";

/// The image a managed run starts, and the one platform it must be pulled and
/// run for when it is published for one platform only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Image {
    pub(super) reference: &'static str,
    platform: Option<&'static str>,
}

impl Image {
    pub(super) fn for_plan(requires_postgis: bool) -> Self {
        if requires_postgis {
            Self {
                reference: POSTGIS_IMAGE,
                platform: Some(POSTGIS_PLATFORM),
            }
        } else {
            Self {
                reference: DEFAULT_IMAGE,
                platform: None,
            }
        }
    }

    pub(super) fn mailpit() -> Self {
        Self {
            reference: MAILPIT_IMAGE,
            platform: None,
        }
    }
}

/// The name of a managed run's Mailpit container.
pub(super) fn mailpit_name(run_id: &str) -> String {
    format!("rstack-dev-mailpit-{run_id}")
}

/// A started Mailpit: the loopback ports Docker published for its SMTP
/// listener and its web interface and API.
pub(super) struct Mailpit {
    pub(super) smtp_port: u16,
    pub(super) ui_port: u16,
}

/// The name of a managed run's container.
pub(super) fn container_name(run_id: &str) -> String {
    format!("rstack-dev-{run_id}")
}

/// A started server: the administrator URL the by-address path connects with
/// and the PEM of the run CA its certificate chains to.
pub(super) struct Server {
    pub(super) admin_url: Zeroizing<String>,
    pub(super) ca_pem: Vec<u8>,
}

pub(super) enum RehearsalCleanup {
    Dropped(Vec<String>),
    NotDropped(Vec<String>),
}

pub(super) struct Docker {
    program: PathBuf,
    ready_deadline: Duration,
}

impl Docker {
    /// The `docker` command `PATH` names, refused unless its daemon answers.
    pub(super) fn connect() -> Result<Self> {
        Self::at(PathBuf::from("docker"), READY_DEADLINE).answering()
    }

    fn at(program: PathBuf, ready_deadline: Duration) -> Self {
        Self {
            program,
            ready_deadline,
        }
    }

    fn answering(self) -> Result<Self> {
        match self.run(&["version", "--format", "{{.Server.Version}}"], None, PROBE_DEADLINE) {
            Ok(_) => Ok(self),
            Err(error) => Err(operational(anyhow!(
                "Docker is not available ({error:#}). Declared postgres connections and Mailpit for SMTP require Docker. Start or install Docker, or pass --database-url (or set RSTACK_DEV_DATABASE_URL) to use your own PostgreSQL server if only the product database needs Docker."
            ))),
        }
    }

    /// Pull `image` unless Docker already holds it.
    pub(super) fn ensure_image(&self, image: Image) -> Result<()> {
        let held = self.run(
            &["image", "inspect", "--format", "{{.Id}}", image.reference],
            None,
            COMMAND_DEADLINE,
        );
        if held.is_ok() {
            return Ok(());
        }
        let mut arguments = vec!["pull"];
        if let Some(platform) = image.platform {
            arguments.extend(["--platform", platform]);
        }
        arguments.push(image.reference);
        self.run(&arguments, None, PULL_DEADLINE)
            .with_context(|| format!("cannot pull the image {}", image.reference))
            .map_err(operational)?;
        Ok(())
    }

    /// `live` says whether a run ID still has its supervisor.
    pub(super) fn require_free_volume(&self, key: &str, live: impl Fn(&str) -> bool) -> Result<()> {
        let filter = format!("volume={}", volume_name(key));
        let held = self.run(
            &[
                "ps",
                "--all",
                "--format",
                &format!("{{{{.Label \"{LABEL}\"}}}} {{{{.Names}}}}"),
                "--filter",
                &filter,
            ],
            None,
            COMMAND_DEADLINE,
        )?;
        if let Some(holder) = held.lines().next() {
            let (run_id, name) = holder.rsplit_once(' ').unwrap_or(("", holder));
            if super::run_dir_name(run_id) {
                // Recovery refuses a live supervisor, so name the stop that works.
                if live(run_id) {
                    anyhow::bail!("Run {run_id} is already live for this project. Use it, or stop it with rstack dev stop {run_id}");
                }
                anyhow::bail!("run {run_id} still holds this project's volume. Run rstack dev stop {run_id} --recover");
            }
            anyhow::bail!("container {name} holds this project's volume. Stop and remove it before starting this project");
        }
        Ok(())
    }

    fn project_volumes(&self, key: &str) -> Result<String> {
        self.run(
            &[
                "volume",
                "ls",
                "--quiet",
                "--filter",
                &format!("label={PROJECT_LABEL}={key}"),
            ],
            None,
            COMMAND_DEADLINE,
        )
    }

    pub(super) fn has_project_volume(&self, key: &str) -> Result<bool> {
        let volume = volume_name(key);
        if self
            .project_volumes(key)?
            .lines()
            .any(|line| line == volume)
        {
            return Ok(true);
        }
        let named = self.run(
            &[
                "volume",
                "ls",
                "--quiet",
                "--filter",
                &format!("name={volume}"),
            ],
            None,
            COMMAND_DEADLINE,
        )?;
        ensure!(
            !named.lines().any(|line| line == volume),
            "volume {volume} has no development project label. Remove the unrelated volume before starting this project"
        );
        Ok(false)
    }

    pub(super) fn daemon_id(&self) -> Result<String> {
        let output = self.run(&["info", "--format", "{{.ID}}"], None, COMMAND_DEADLINE)?;
        let id = output.trim();
        ensure!(
            id.len() <= 128
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_:".contains(&byte)),
            "Docker did not report a usable daemon ID. Check the active Docker context"
        );
        Ok(id.to_owned())
    }

    pub(super) fn volume_generation(&self, key: &str) -> Result<String> {
        let output = self.run(
            &[
                "volume",
                "inspect",
                "--format",
                "{{or (index .Labels \"org.registrystack.rstack.generation\") (index .Labels \"org.registrystack.dev.generation\")}}",
                &volume_name(key),
            ],
            None,
            COMMAND_DEADLINE,
        )?;
        Ok(output.trim().to_owned())
    }

    pub(super) fn remove_project_volume(&self, key: &str) -> Result<()> {
        let volume = volume_name(key);
        if self.has_project_volume(key)? {
            self.run(&["volume", "rm", &volume], None, COMMAND_DEADLINE)?;
        }
        Ok(())
    }

    /// Start the run's PostgreSQL server on its project's labelled volume.
    /// Leave any started container under the run's label for cleanup.
    pub(super) fn start_server(
        &self,
        root: &Path,
        project: &Path,
        run_id: &str,
        image: Image,
        key: &str,
        generation: &str,
    ) -> Result<Server> {
        self.start_labelled(root, project, run_id, image, key, generation)
            .map_err(operational)
    }

    fn start_labelled(
        &self,
        root: &Path,
        project: &Path,
        run_id: &str,
        image: Image,
        key: &str,
        generation: &str,
    ) -> Result<Server> {
        let state = root.with_file_name(format!("development-project-{key}"));
        let volume = volume_name(key);
        self.run(
            &[
                "volume",
                "create",
                "--label",
                &format!("{PROJECT_LABEL}={key}"),
                "--label",
                &format!("org.registrystack.rstack.generation={generation}"),
                "--label",
                &format!(
                    "org.registrystack.rstack.project-path={}",
                    project.display()
                ),
                "--label",
                &state_root_label(root)?,
                &volume,
            ],
            None,
            COMMAND_DEADLINE,
        )?;
        ensure!(
            self.project_volumes(key)?
                .lines()
                .any(|line| line == volume),
            "the PostgreSQL volume {volume} is missing the development project label"
        );
        ensure!(
            self.volume_generation(key)? == generation,
            "volume {volume} and development state directory {} have different generations. Start with --clean",
            state.display()
        );
        let mount = format!("{volume}:{PG_VOLUME_PATH}");
        let name = container_name(run_id);
        let label = format!("{LABEL}={run_id}");
        let (id, password) = self.launch_postgres(root, image, &name, &[&label], Some(&mount))?;

        let attached_generation = self.volume_generation(key).with_context(|| {
            format!("Cannot inspect the attached PostgreSQL volume {volume}. Start with --clean")
        })?;
        ensure!(
            attached_generation == generation,
            "Attached PostgreSQL volume {volume} lacks the expected generation. Start with --clean"
        );

        let port = self.postgres_port(&id, &name)?;
        self.await_ready(&id, &name, &label)?;
        let verifier = Zeroizing::new(postgres_protocol::password::scram_sha_256(
            password.as_bytes(),
        ));
        self.sql(
            &id,
            &format!(
                "ALTER ROLE {} PASSWORD {};",
                quote_identifier("postgres"),
                quote_literal(verifier.as_str())
            ),
        )?;
        let tls = self.secure_postgres(root, &id, &name, &label)?;

        Ok(Server {
            admin_url: Zeroizing::new(format!(
                "postgresql://postgres:{}@127.0.0.1:{port}/postgres?sslmode=verify-full",
                password.as_str()
            )),
            ca_pem: tls.ca_pem,
        })
    }

    /// Start a separate loopback PostgreSQL for one function connection. The
    /// image's anonymous data volume is removed with the labelled container.
    pub(super) fn start_function_postgres(
        &self,
        root: &Path,
        run_id: &str,
        service: &str,
        connection: &str,
    ) -> Result<HostInput> {
        self.start_function_postgres_inner(root, run_id, service, connection)
            .map_err(operational)
    }

    fn start_function_postgres_inner(
        &self,
        root: &Path,
        run_id: &str,
        service: &str,
        connection: &str,
    ) -> Result<HostInput> {
        let credential_file = root.join(format!("connection-{connection}"));
        let state_label = state_root_label(root)?;
        let root = root.join(format!("function-postgres-{connection}"));
        super::private_directory(&root)?;
        let name = format!("rstack-dev-{run_id}-function-{connection}");
        let label = format!("{LABEL}={run_id}");
        let (id, _) = self.launch_postgres(
            &root,
            Image::for_plan(false),
            &name,
            &[&state_label, &label],
            None,
        )?;
        let port = self.postgres_port(&id, &name)?;
        self.await_ready(&id, &name, &label)?;
        let tls = self.secure_postgres(&root, &id, &name, &label)?;
        let ca = root.join("postgres-ca.crt");
        write_private(&ca, &tls.ca_pem)?;

        let plan = FunctionPlan::new(service, connection);
        let password = database::random_password()?;
        let verifier = Zeroizing::new(postgres_protocol::password::scram_sha_256(
            password.as_bytes(),
        ));
        let mut server_sql = String::new();
        let mut database_sql = String::new();
        for statement in &plan.statements {
            let sql = match statement.scope {
                Scope::Server => &mut server_sql,
                Scope::Database => &mut database_sql,
            };
            sql.push_str(&statement.printable);
            sql.push_str(";\n");
        }
        // Keep the plan's psql transaction around the role and its marker.
        let printable = create_function_role_sql(&plan.role, &plan.marker, None);
        let (before, after) = server_sql
            .split_once(&printable)
            .context("missing function role in the provisioning plan")?;
        let login = Zeroizing::new(create_function_role_sql(
            &plan.role,
            &plan.marker,
            Some(&verifier),
        ));
        let server_sql = Zeroizing::new(format!("{before}{}{after}", login.as_str()));
        self.sql(&id, &server_sql)
            .map_err(|_| anyhow!("cannot create the function connection database and role; inspect the local PostgreSQL container"))?;
        self.sql_in(&id, &plan.database, &database_sql)
            .map_err(|_| anyhow!("cannot grant public schema access for the function connection; inspect the local PostgreSQL container"))?;

        #[derive(Serialize)]
        struct Credential<'a> {
            user: &'a str,
            password: &'a str,
        }
        let credential = Zeroizing::new(serde_json::to_vec(&Credential {
            user: &plan.role,
            password: &password,
        })?);
        write_private(&credential_file, &credential)?;
        Ok(HostInput::Postgres {
            port,
            database: plan.database,
            ca_file: ca,
            credential_file,
        })
    }

    fn launch_postgres(
        &self,
        root: &Path,
        image: Image,
        name: &str,
        labels: &[&str],
        mount: Option<&str>,
    ) -> Result<(String, Zeroizing<String>)> {
        // The password reaches Docker in an owner-only file, never in an
        // argument another local user could read.
        let password = database::random_password()?;
        let env_file = root.join("postgres.env");
        write_private(
            &env_file,
            Zeroizing::new(format!("POSTGRES_PASSWORD={}\n", password.as_str())).as_bytes(),
        )
        .context("cannot write the PostgreSQL container environment")?;
        let env_file = env_file
            .to_str()
            .context("the run directory is not valid UTF-8")?;
        let mut arguments = vec![
            "run",
            "--detach",
            "--name",
            name,
            "--publish",
            "127.0.0.1::5432",
            "--env-file",
            env_file,
        ];
        for &label in labels {
            arguments.extend(["--label", label]);
        }
        if let Some(mount) = mount {
            arguments.extend(["-v", mount]);
        }
        if let Some(platform) = image.platform {
            arguments.extend(["--platform", platform]);
        }
        arguments.push(image.reference);
        let id = self
            .run(&arguments, None, COMMAND_DEADLINE)
            .context("cannot start the PostgreSQL container")?;
        let id = id.trim().to_owned();
        ensure!(
            id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "docker run did not report the ID of container {name}"
        );

        Ok((id, password))
    }

    fn postgres_port(&self, id: &str, name: &str) -> Result<u16> {
        let published = self.run(&["port", id, "5432/tcp"], None, COMMAND_DEADLINE)?;
        published
            .lines()
            .filter_map(|line| line.trim().strip_prefix("127.0.0.1:"))
            .find_map(|port| port.parse::<u16>().ok().filter(|port| *port != 0))
            .with_context(|| {
                format!(
                    "Docker did not publish the PostgreSQL port of container {name} on 127.0.0.1 (it answered {:?}); refusing to use it",
                    published.trim()
                )
            })
    }

    fn secure_postgres(&self, root: &Path, id: &str, name: &str, label: &str) -> Result<RunTls> {
        let tls = RunTls::generate()?;
        let hba_file = self.sql(id, "SHOW hba_file;")?;
        let hba_file = hba_file.trim();
        ensure!(
            hba_file.starts_with('/') && !hba_file.contains(char::is_whitespace),
            "the PostgreSQL server in container {name} reported no usable pg_hba.conf path"
        );
        let staged = [
            (
                "postgres-server.crt",
                tls.certificate_pem.as_slice(),
                SERVER_CERTIFICATE,
            ),
            ("postgres-server.key", tls.key_pem.as_slice(), SERVER_KEY),
            ("postgres-hba.conf", PG_HBA, hba_file),
        ];
        for (file, contents, target) in staged {
            let source = root.join(file);
            write_private(&source, contents)?;
            let source = source
                .to_str()
                .context("the run directory is not valid UTF-8")?;
            self.run(
                &["cp", source, &format!("{id}:{target}")],
                None,
                COMMAND_DEADLINE,
            )?;
        }
        let installed = [SERVER_CERTIFICATE, SERVER_KEY, hba_file];
        for change in [["chown", "postgres:postgres"], ["chmod", "600"]] {
            let mut arguments = vec!["exec", "--user", "root", id];
            arguments.extend(change);
            arguments.extend(installed);
            self.run(&arguments, None, COMMAND_DEADLINE)?;
        }
        // The new pg_hba.conf only allows TLS over TCP. Confirm the old
        // TLS configuration has been disabled before enabling the new one.
        self.sql(
            id,
            "ALTER SYSTEM SET ssl = 'off';\nSELECT pg_reload_conf();\n",
        )?;
        self.await_tls(id, name, label, "off")?;
        self.sql(
            id,
            &format!(
                "ALTER SYSTEM SET ssl_cert_file = '{SERVER_CERTIFICATE}';\nALTER SYSTEM SET ssl_key_file = '{SERVER_KEY}';\nALTER SYSTEM SET ssl = 'on';\nSELECT pg_reload_conf();\n"
            ),
        )?;
        self.await_tls(id, name, label, "on")?;

        Ok(tls)
    }

    /// Start the run's Mailpit container, published on loopback only and
    /// labelled with the run, and wait until it reports ready. A failure
    /// leaves the container under the run's label, for the run's cleanup to
    /// remove.
    pub(super) fn start_mailpit(&self, run_id: &str) -> Result<Mailpit> {
        self.start_mailpit_labelled(run_id).map_err(operational)
    }

    fn start_mailpit_labelled(&self, run_id: &str) -> Result<Mailpit> {
        let name = mailpit_name(run_id);
        let label = format!("{LABEL}={run_id}");
        let smtp = format!("127.0.0.1::{MAILPIT_SMTP_PORT}");
        let ui = format!("127.0.0.1::{MAILPIT_UI_PORT}");
        let id = self
            .run(
                &[
                    "run",
                    "--detach",
                    "--name",
                    &name,
                    "--label",
                    &label,
                    "--publish",
                    &smtp,
                    "--publish",
                    &ui,
                    MAILPIT_IMAGE,
                ],
                None,
                COMMAND_DEADLINE,
            )
            .context("cannot start the Mailpit container")?;
        let id = id.trim().to_owned();
        ensure!(
            id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "docker run did not report the ID of container {name}"
        );
        let published = |container_port: &str| -> Result<u16> {
            let answer = self.run(
                &["port", &id, &format!("{container_port}/tcp")],
                None,
                COMMAND_DEADLINE,
            )?;
            answer
                .lines()
                .filter_map(|line| line.trim().strip_prefix("127.0.0.1:"))
                .find_map(|port| port.parse::<u16>().ok().filter(|port| *port != 0))
                .with_context(|| {
                    format!(
                        "Docker did not publish port {container_port} of container {name} on 127.0.0.1 (it answered {:?}); refusing to use it",
                        answer.trim()
                    )
                })
        };
        let mailpit = Mailpit {
            smtp_port: published(MAILPIT_SMTP_PORT)?,
            ui_port: published(MAILPIT_UI_PORT)?,
        };
        let deadline = Instant::now() + self.ready_deadline;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let error = match self.run(
                &["exec", &id, "/mailpit", "readyz"],
                None,
                remaining.max(READY_POLL),
            ) {
                Ok(_) => return Ok(mailpit),
                Err(error) => error,
            };
            if Instant::now() >= deadline {
                bail!(
                    "Mailpit in container {name} (label {label}) was not ready within {} s: {error:#}",
                    self.ready_deadline.as_secs()
                );
            }
            thread::sleep(READY_POLL);
        }
    }

    /// Wait until the server accepts TCP connections. The image's first-start
    /// server listens on its socket only, so this waits for the final server.
    fn await_ready(&self, id: &str, name: &str, label: &str) -> Result<()> {
        let deadline = Instant::now() + self.ready_deadline;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let error = match self.run(
                &[
                    "exec",
                    id,
                    "pg_isready",
                    "-h",
                    "127.0.0.1",
                    "-p",
                    "5432",
                    "-U",
                    "postgres",
                    "-d",
                    "postgres",
                ],
                None,
                remaining.max(READY_POLL),
            ) {
                Ok(_) => return Ok(()),
                Err(error) => error,
            };
            if Instant::now() >= deadline {
                bail!(
                    "the PostgreSQL server in container {name} (label {label}) did not accept connections within {} s: {error:#}",
                    self.ready_deadline.as_secs()
                );
            }
            thread::sleep(READY_POLL);
        }
    }

    /// Wait until the reloaded server reports the expected TLS setting.
    fn await_tls(&self, id: &str, name: &str, label: &str, expected: &str) -> Result<()> {
        let deadline = Instant::now() + self.ready_deadline;
        loop {
            let answer = self.sql(id, "SHOW ssl;")?;
            if answer.trim() == expected {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!(
                    "the PostgreSQL server in container {name} (label {label}) did not report TLS {expected} within {} s. Inspect its log",
                    self.ready_deadline.as_secs()
                );
            }
            thread::sleep(READY_POLL);
        }
    }

    /// Run SQL in the container's own `psql` over its local socket. The SQL
    /// travels on stdin, never in an argument.
    fn sql(&self, id: &str, statements: &str) -> Result<String> {
        self.sql_in(id, "postgres", statements)
    }

    fn sql_in(&self, id: &str, database: &str, statements: &str) -> Result<String> {
        self.run(
            &[
                "exec",
                "-i",
                id,
                "psql",
                "-X",
                "-A",
                "-t",
                "-q",
                "-v",
                "ON_ERROR_STOP=1",
                "-U",
                "postgres",
                "-d",
                database,
            ],
            Some(statements.as_bytes()),
            COMMAND_DEADLINE,
        )
    }

    pub(super) fn drop_rehearsals(
        &self,
        run_id: &str,
        groups: Vec<Vec<String>>,
    ) -> Result<RehearsalCleanup> {
        if groups.is_empty() {
            return Ok(RehearsalCleanup::Dropped(Vec::new()));
        }
        let name = container_name(run_id);
        let name_filter = format!("name=^/{name}$");
        let label = format!("{LABEL}={run_id}");
        let label_filter = format!("label={label}");
        let listing = [
            "ps",
            "--quiet",
            "--filter",
            &name_filter,
            "--filter",
            &label_filter,
        ];
        let running = self.run(&listing, None, COMMAND_DEADLINE)?;
        if running.trim().is_empty() {
            let mut stopped = listing.to_vec();
            stopped.push("--all");
            let existing = self.run(&stopped, None, COMMAND_DEADLINE)?;
            if existing.trim().is_empty() {
                return Ok(RehearsalCleanup::NotDropped(
                    groups.into_iter().flatten().collect(),
                ));
            }
            // The data volume is retained even after Docker stopped the
            // container. Reopen it locally long enough to release the test database.
            self.run(&["start", &name], None, COMMAND_DEADLINE)?;
            self.await_ready(&name, &name, &label)?;
        }
        let mut dropped = Vec::new();
        let mut sql = String::new();
        use std::fmt::Write as _;
        for mut names in groups {
            let database = names.pop().context("missing rehearsal database name")?;
            writeln!(
                sql,
                "DROP DATABASE IF EXISTS {} WITH (FORCE);",
                quote_identifier(&database)
            )?;
            dropped.push(database);
            for role in names {
                writeln!(sql, "DROP ROLE IF EXISTS {};", quote_identifier(&role))?;
                dropped.push(role);
            }
        }
        self.sql(&name, &sql)?;
        Ok(RehearsalCleanup::Dropped(dropped))
    }

    /// Remove every container labelled with this run, with its anonymous
    /// volumes, and return the IDs removed.
    pub(super) fn remove(&self, run_id: &str) -> Result<Vec<String>> {
        let filter = format!("label={LABEL}={run_id}");
        let ids: Vec<String> = self
            .run(
                &["ps", "--all", "--quiet", "--no-trunc", "--filter", &filter],
                None,
                COMMAND_DEADLINE,
            )
            .context("cannot list the run's containers")?
            .lines()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
            .collect();
        if ids.is_empty() {
            return Ok(ids);
        }
        let mut arguments = vec!["rm", "--force", "--volumes"];
        arguments.extend(ids.iter().map(String::as_str));
        self.run(&arguments, None, COMMAND_DEADLINE)
            .context("cannot remove the run's containers")?;
        Ok(ids)
    }

    /// Run one Docker command and return its stdout. A command that exits
    /// non-zero, or outlives `deadline`, fails with its stderr.
    fn run(&self, arguments: &[&str], input: Option<&[u8]>, deadline: Duration) -> Result<String> {
        let verb = arguments.first().copied().unwrap_or_default();
        let mut child = Command::new(&self.program)
            .env(super::POSTURE_ENV, super::DEVELOPMENT)
            .args(arguments)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("cannot run docker {verb}"))?;
        let stdout = drain(child.stdout.take().context("docker stdout")?);
        let stderr = drain(child.stderr.take().context("docker stderr")?);
        // Dropping stdin after the write closes it, so the command sees the
        // end of its input.
        let written = match (input, child.stdin.take()) {
            (Some(input), Some(mut stdin)) => stdin.write_all(input),
            _ => Ok(()),
        };
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if started.elapsed() >= deadline {
                let stopped = child.kill().and_then(|()| child.wait().map(drop));
                bail!(
                    "docker {verb} did not finish within {} s{}",
                    deadline.as_secs(),
                    stopped
                        .err()
                        .map(|error| format!(" and could not be stopped: {error}"))
                        .unwrap_or_default()
                );
            }
            thread::sleep(Duration::from_millis(20));
        };
        let stdout = stdout
            .join()
            .map_err(|_| anyhow!("cannot read docker {verb} output"))??;
        let stderr = stderr
            .join()
            .map_err(|_| anyhow!("cannot read docker {verb} errors"))??;
        if !status.success() {
            let stderr = String::from_utf8_lossy(&stderr);
            let stderr: String = stderr
                .trim()
                .chars()
                .take(MAXIMUM_ERROR_CHARACTERS)
                .collect();
            bail!("docker {verb} failed with {status}: {stderr}");
        }
        written.with_context(|| format!("cannot send input to docker {verb}"))?;
        String::from_utf8(stdout).with_context(|| format!("docker {verb} output is not UTF-8"))
    }
}

/// Read a child's stream to its end, up to the output bound, on a thread so
/// neither stream can fill and block the child.
fn drain(stream: impl Read + Send + 'static) -> thread::JoinHandle<std::io::Result<Vec<u8>>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        stream
            .take(MAXIMUM_OUTPUT_BYTES)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    })
}

/// A CA drawn for one run and the server certificate it signs, for the names
/// a loopback client verifies.
struct RunTls {
    ca_pem: Vec<u8>,
    certificate_pem: Vec<u8>,
    key_pem: Zeroizing<Vec<u8>>,
}

impl RunTls {
    fn generate() -> Result<Self> {
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new())?;
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "rstack dev run PostgreSQL CA");
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_key = rcgen::KeyPair::generate()?;
        let ca = ca_params.self_signed(&ca_key)?;
        let server_key = rcgen::KeyPair::generate()?;
        let mut server_params =
            rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])?;
        server_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "rstack dev run PostgreSQL");
        server_params.use_authority_key_identifier_extension = true;
        server_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let server = server_params.signed_by(
            &server_key,
            &rcgen::Issuer::from_params(&ca_params, &ca_key),
        )?;
        Ok(Self {
            ca_pem: pem("CERTIFICATE", ca.der()).to_vec(),
            certificate_pem: pem("CERTIFICATE", server.der()).to_vec(),
            key_pem: pem("PRIVATE KEY", &Zeroizing::new(server_key.serialize_der())),
        })
    }
}

/// PEM text of `der`, in a buffer sized up front so no copy of a key is left
/// behind by a reallocation.
fn pem(label: &str, der: &[u8]) -> Zeroizing<Vec<u8>> {
    let encoded = Zeroizing::new(STANDARD.encode(der));
    let mut text = Zeroizing::new(Vec::with_capacity(
        encoded.len() + encoded.len() / 64 + 2 * label.len() + 40,
    ));
    text.extend_from_slice(format!("-----BEGIN {label}-----\n").as_bytes());
    for chunk in encoded.as_bytes().chunks(64) {
        text.extend_from_slice(chunk);
        text.push(b'\n');
    }
    text.extend_from_slice(format!("-----END {label}-----\n").as_bytes());
    text
}

#[cfg(all(test, feature = "postgres-test"))]
pub(super) fn test_ca_pem() -> Vec<u8> {
    RunTls::generate()
        .expect("synthetic test CA must generate")
        .ca_pem
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, DirBuilderExt, PermissionsExt},
    };

    const RUN_ID: &str = "0123456789abcdef0123456789abcdef";

    /// The test fake Docker CLI under the name `docker`, with its state
    /// directory beside it, and an owner-only run directory.
    struct Fake {
        scratch: tempfile::TempDir,
        docker: Docker,
    }

    impl Fake {
        fn new() -> Self {
            Self::with_state(true)
        }

        /// Give up on a server that never answers after `deadline`. The other
        /// tests keep the real deadline, which a busy machine does not reach.
        fn ready_within(mut self, deadline: Duration) -> Self {
            self.docker.ready_deadline = deadline;
            self
        }

        fn with_state(daemon: bool) -> Self {
            let scratch = tempfile::tempdir().unwrap();
            let bin = scratch.path().join("bin");
            fs::create_dir(&bin).unwrap();
            symlink(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fake-docker.sh"),
                bin.join("docker"),
            )
            .unwrap();
            if daemon {
                fs::create_dir(bin.join("fake-docker-state")).unwrap();
            }
            fs::DirBuilder::new()
                .mode(0o700)
                .create(scratch.path().join("run"))
                .unwrap();
            let docker = Docker::at(bin.join("docker"), READY_DEADLINE);
            Self { scratch, docker }
        }

        fn state(&self) -> PathBuf {
            self.scratch.path().join("bin/fake-docker-state")
        }

        fn root(&self) -> PathBuf {
            self.scratch.path().join("run")
        }

        fn argv(&self) -> String {
            fs::read_to_string(self.state().join("argv.log")).unwrap_or_default()
        }

        fn invocations(&self, verb: &str) -> Vec<String> {
            self.argv()
                .lines()
                .filter(|line| line.split(' ').next() == Some(verb))
                .map(str::to_owned)
                .collect()
        }

        fn containers(&self) -> Vec<String> {
            fs::read_dir(self.state().join("containers"))
                .map(|entries| {
                    entries
                        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                        .collect()
                })
                .unwrap_or_default()
        }

        fn start(&self, image: Image) -> Result<Server> {
            let root = self.root();
            super::super::ensure_private(
                &root.with_file_name(format!("development-project-{RUN_ID}")),
                true,
            )?;
            self.docker
                .start_server(&root, self.scratch.path(), RUN_ID, image, RUN_ID, RUN_ID)
        }
    }

    fn assert_function_statements(psql: &str, plan: &FunctionPlan) {
        // The fake appends each run's TLS setup before the provisioning SQL.
        let (_, sql) = psql.rsplit_once("SHOW ssl;\n").unwrap();
        let (before, rest) = sql.split_once(" PASSWORD '").unwrap();
        let (verifier, after) = rest.split_once('\'').unwrap();
        assert!(verifier.starts_with("SCRAM-SHA-256$"));
        let mut expected = String::new();
        for statement in &plan.statements {
            expected.push_str(&statement.printable);
            expected.push_str(";\n");
        }
        assert!(
            format!("{before}{after}") == expected,
            "function SQL differs from the provisioner plan"
        );
    }

    #[test]
    fn dev_function_database_sends_the_provisioner_statements() {
        let fake = Fake::new();
        fake.docker
            .start_function_postgres(&fake.root(), RUN_ID, "review-service", "ledger")
            .unwrap();
        let psql = fs::read_to_string(fake.state().join("psql.log")).unwrap();
        assert_function_statements(&psql, &FunctionPlan::new("review-service", "ledger"));
    }

    #[test]
    fn function_postgres_container_carries_the_state_root_label() {
        let fake = Fake::new();
        fake.docker
            .start_function_postgres(&fake.root(), RUN_ID, "review-service", "ledger")
            .unwrap();
        let runs = fake.invocations("run");
        assert_eq!(runs.len(), 1);
        assert!(runs[0].contains(&format!("--label {LABEL}={RUN_ID} ")));
        assert!(runs[0].contains(&format!(
            "--label org.registrystack.rstack.state-root={} ",
            fake.scratch.path().display()
        )));
    }

    #[test]
    fn function_databases_have_distinct_labelled_containers_and_no_retained_volume() {
        let fake = Fake::new();
        for name in ["ledger", "reports"] {
            let mapping = fake
                .docker
                .start_function_postgres(&fake.root(), RUN_ID, "review-service", name)
                .unwrap();
            let credential = fake.root().join(format!("connection-{name}"));
            assert!(
                credential.is_file(),
                "the run has no separate connection credential"
            );
            assert_eq!(
                fs::metadata(&credential).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert!(!fake
                .root()
                .join(format!("function-connection-{name}-url"))
                .exists());
            let plan = FunctionPlan::new("review-service", name);
            let database = plan.database.as_str();
            let role = plan.role.as_str();
            let saved: serde_json::Value =
                serde_json::from_slice(&fs::read(&credential).unwrap()).unwrap();
            assert_eq!(saved.as_object().unwrap().len(), 2);
            assert!(saved["user"] == role);
            let password = saved["password"]
                .as_str()
                .filter(|value| !value.is_empty())
                .unwrap();
            let serialized = serde_json::to_value(mapping).unwrap();
            assert_eq!(serialized["database"], database);
            assert_eq!(serialized["credentialFile"], credential.to_str().unwrap());
            let fields = serialized.to_string();
            assert!(
                !fields.contains(password)
                    && !fields.contains(role)
                    && !fields.contains("postgresql://")
            );
            assert!(!fake.argv().contains(password));
            let psql = fs::read_to_string(fake.state().join("psql.log")).unwrap();
            assert!(!psql.contains(password));
            assert_function_statements(&psql, &plan);
            assert!(!psql.contains(" OWNER "));
            assert!(fake
                .invocations("exec")
                .iter()
                .any(|line| line.ends_with(&format!(" -d {database}"))));
        }
        assert_eq!(fake.containers().len(), 2);
        assert!(fake.invocations("volume").is_empty());
        assert_eq!(fake.docker.remove(RUN_ID).unwrap().len(), 2);
        assert!(fake.containers().is_empty());
    }

    #[test]
    #[ignore = "requires local Docker and psql"]
    fn dev_and_provisioner_catalogs_match() -> Result<()> {
        let root = tempfile::Builder::new()
            .prefix("function connection ")
            .tempdir()?;
        let docker = Docker::connect()?;
        docker.ensure_image(Image::for_plan(false))?;
        let run_id = uuid::Uuid::new_v4().simple().to_string();
        let verify = || -> Result<()> {
            let mapping =
                docker.start_function_postgres(root.path(), &run_id, "review-service", "ledger")?;
            let HostInput::Postgres {
                port,
                database,
                ca_file,
                credential_file,
            } = mapping
            else {
                bail!("the test expected a PostgreSQL mapping");
            };
            let saved: serde_json::Value = serde_json::from_slice(&fs::read(credential_file)?)?;
            let user = saved["user"].as_str().context("missing connection role")?;
            let password = saved["password"]
                .as_str()
                .context("missing connection password")?;
            let path = std::env::var_os("PATH").context("missing PATH")?;
            let run_psql = |sql: &str| {
                Command::new("psql")
                    .env_clear()
                    .env("PATH", &path)
                    .env("PGPASSWORD", password)
                    .env("PGSSLMODE", "verify-full")
                    .env("PGSSLROOTCERT", &ca_file)
                    .args([
                        "--host",
                        "127.0.0.1",
                        "--port",
                        &port.to_string(),
                        "--dbname",
                        &database,
                        "--username",
                        user,
                        "-XAtw",
                        "-c",
                        sql,
                    ])
                    .output()
            };
            let plan = FunctionPlan::new("review-service", "ledger");
            let output = run_psql(
                "CREATE TABLE fixture (id integer); \
                 SELECT current_database(), current_user, pg_get_userbyid(d.datdba), \
                 r.rolcanlogin, r.rolsuper, r.rolcreatedb, r.rolcreaterole, r.rolconnlimit, \
                 r.rolinherit, r.rolbypassrls, r.rolreplication, \
                 EXISTS (SELECT 1 FROM pg_auth_members WHERE member = r.oid), \
                 shobj_description(r.oid, 'pg_authid'), shobj_description(d.oid, 'pg_database'), \
                 has_database_privilege(current_user, current_database(), 'CONNECT'), \
                 has_database_privilege('public', current_database(), 'CONNECT'), \
                 has_database_privilege(current_user, current_database(), 'CREATE'), \
                 has_database_privilege(current_user, current_database(), 'TEMP'), \
                 has_schema_privilege(current_user, 'public', 'USAGE'), \
                 has_schema_privilege(current_user, 'public', 'CREATE'), \
                 has_schema_privilege('public', 'public', 'CREATE'), \
                 EXISTS (SELECT 1 FROM pg_namespace n, aclexplode(n.nspacl) a WHERE n.nspname = 'public' AND a.grantee = r.oid AND a.privilege_type = 'USAGE'), \
                 EXISTS (SELECT 1 FROM pg_namespace n, aclexplode(n.nspacl) a WHERE n.nspname = 'public' AND a.grantee = r.oid AND a.privilege_type = 'CREATE'), \
                 s.ssl \
                 FROM pg_roles AS r, pg_database AS d, pg_stat_ssl AS s \
                 WHERE r.rolname = current_user \
                   AND d.datname = current_database() \
                   AND s.pid = pg_backend_pid();",
            )?;
            ensure!(
                output.status.success(),
                "the function role could not connect with verified TLS or create its table (status: {})",
                output.status
            );
            let actual = String::from_utf8(output.stdout)?;
            let expected = format!(
                "{}|{}|postgres|t|f|f|f|20|f|f|f|f|{}|{}|\
                 t|f|f|f|t|t|f|t|t|t",
                plan.database, plan.role, plan.marker, plan.marker
            );
            ensure!(
                actual.lines().last() == Some(expected.as_str()),
                "function database catalog differs from the provisioner contract"
            );
            let alter = run_psql(&format!(
                "ALTER DATABASE {} SET search_path = public;",
                quote_identifier(&database),
            ))?;
            ensure!(
                !alter.status.success(),
                "a non-owner function role must not alter its database (status: {})",
                alter.status
            );
            let stderr = String::from_utf8_lossy(&alter.stderr);
            ensure!(
                stderr.contains("must be owner of database"),
                "ALTER DATABASE failed without the expected ownership refusal (status: {})",
                alter.status
            );
            Ok(())
        };
        let checked = verify();
        let removed = docker.remove(&run_id);
        checked?;
        assert_eq!(removed?.len(), 1);
        Ok(())
    }

    #[test]
    fn daemon_identity_reads_the_connected_docker_engine() {
        let fake = Fake::new();
        fs::write(fake.state().join("daemon-id"), "fixture-daemon-2").unwrap();
        assert_eq!(fake.docker.daemon_id().unwrap(), "fixture-daemon-2");
    }

    #[test]
    fn an_engine_can_report_an_unknown_daemon_id() {
        let fake = Fake::new();
        fs::write(fake.state().join("daemon-id"), "\n").unwrap();
        assert!(fake.docker.daemon_id().unwrap().is_empty());
    }

    #[test]
    fn held_volume_names_the_run_and_recovery_command() {
        let fake = Fake::new();
        fake.start(Image::for_plan(false)).unwrap();
        fs::write(
            fake.state().join("volume-holder"),
            format!("{RUN_ID} rstack-dev-{RUN_ID}"),
        )
        .unwrap();
        let error = fake
            .docker
            .require_free_volume(RUN_ID, |_| false)
            .unwrap_err()
            .to_string();
        assert!(error.contains(&format!("rstack dev stop {RUN_ID} --recover")));
    }

    #[test]
    fn held_volume_of_a_live_run_names_plain_stop() {
        let fake = Fake::new();
        fake.start(Image::for_plan(false)).unwrap();
        fs::write(
            fake.state().join("volume-holder"),
            format!("{RUN_ID} rstack-dev-{RUN_ID}"),
        )
        .unwrap();
        let error = fake
            .docker
            .require_free_volume(RUN_ID, |run_id| run_id == RUN_ID)
            .unwrap_err()
            .to_string();
        // Recovery refuses a live supervisor, so a live holder is answered in one hop.
        assert_eq!(
            error,
            format!(
                "Run {RUN_ID} is already live for this project. Use it, or stop it with rstack dev stop {RUN_ID}"
            )
        );
    }

    #[test]
    fn recovery_reports_rehearsal_cleanup_when_the_container_is_gone() {
        let fake = Fake::new();
        let result = fake.docker.drop_rehearsals(
            RUN_ID,
            vec![vec!["role".to_owned(), "rehearsal".to_owned()]],
        );
        match result.unwrap() {
            RehearsalCleanup::NotDropped(names) => assert_eq!(names, ["role", "rehearsal"]),
            RehearsalCleanup::Dropped(_) => panic!("the container is gone"),
        }
    }

    #[test]
    fn a_volume_replaced_during_attach_is_refused_before_sql() {
        let fake = Fake::new();
        fs::write(fake.state().join("replace-volume-on-run"), "").unwrap();
        let error = fake
            .start(Image::for_plan(false))
            .err()
            .expect("the replacement volume must be refused")
            .to_string();
        assert!(error.contains("--clean"), "{error}");
        assert!(!fake.state().join("psql.log").exists());
    }

    #[test]
    fn managed_volume_labels_bind_project_path_and_state_root() {
        let fake = Fake::new();
        fake.start(Image::for_plan(false)).unwrap();
        let create = &fake.invocations("volume")[0];
        assert!(create.contains("org.registrystack.rstack.generation="));
        assert!(create.contains("org.registrystack.rstack.project-path="));
        assert!(create.contains("org.registrystack.rstack.state-root="));
    }

    #[test]
    fn managed_container_mounts_project_data() {
        let fake = Fake::new();
        fake.start(Image::for_plan(false)).unwrap();
        let runs = fake.invocations("run");
        assert!(runs[0].contains(" -v "), "{runs:?}");
        fake.docker.remove(RUN_ID).unwrap();
        let volume = volume_name(RUN_ID);
        assert!(fake.state().join("volumes").join(&volume).exists());
        fake.docker.remove_project_volume(RUN_ID).unwrap();
        assert!(!fake.state().join("volumes").join(&volume).exists());
    }

    #[test]
    fn managed_container_binds_loopback_only() {
        let fake = Fake::new();
        fs::write(fake.state().join("port-answer"), "127.0.0.1:49153\n").unwrap();

        let server = fake.start(Image::for_plan(false)).unwrap();

        let run = fake.invocations("run");
        assert_eq!(run.len(), 1, "{run:?}");
        assert!(run[0].contains(" --publish 127.0.0.1::5432 "), "{run:?}");
        assert_eq!(run[0].matches("--publish").count(), 1, "{run:?}");
        assert!(
            run[0].contains(&format!(" --label {LABEL}={RUN_ID} ")),
            "{run:?}"
        );
        assert!(
            run[0].contains(&format!(" --name {} ", container_name(RUN_ID))),
            "{run:?}"
        );
        assert!(
            server.admin_url.starts_with("postgresql://postgres:"),
            "the URL names the administrator"
        );
        assert!(
            server
                .admin_url
                .ends_with("@127.0.0.1:49153/postgres?sslmode=verify-full"),
            "the URL names the loopback port Docker published"
        );

        // Docker publishing on any other address is refused, and the
        // container it started stays labelled for removal.
        for answer in ["0.0.0.0:49154\n[::]:49154\n", ""] {
            let fake = Fake::new();
            fs::write(fake.state().join("port-answer"), answer).unwrap();
            let error = fake.start(Image::for_plan(false)).err().unwrap();
            assert!(format!("{error:#}").contains("127.0.0.1"), "{error:#}");
            assert!(error.is::<super::super::Operational>(), "{error:#}");
            assert_eq!(fake.containers().len(), 1);
        }
    }

    #[test]
    fn smtp_provider_starts_a_labelled_mailpit() {
        let fake = Fake::new();
        fs::write(fake.state().join("port-answer"), "127.0.0.1:49200\n").unwrap();

        let mailpit = fake.docker.start_mailpit(RUN_ID).unwrap();

        assert_eq!((mailpit.smtp_port, mailpit.ui_port), (49200, 49200));
        let run = fake.invocations("run");
        assert_eq!(run.len(), 1, "{run:?}");
        assert!(run[0].contains(" --publish 127.0.0.1::1025 "), "{run:?}");
        assert!(run[0].contains(" --publish 127.0.0.1::8025 "), "{run:?}");
        assert_eq!(run[0].matches("--publish").count(), 2, "{run:?}");
        assert!(
            run[0].contains(&format!(" --label {LABEL}={RUN_ID} ")),
            "{run:?}"
        );
        assert!(
            run[0].ends_with(Image::mailpit().reference),
            "the pinned image runs: {run:?}"
        );
        assert!(
            Image::mailpit().reference.contains("@sha256:"),
            "the image is pinned by digest"
        );
        assert_eq!(fake.invocations("exec").len(), 1);

        // The run's label removes it along with the run's other containers.
        let removed = fake.docker.remove(RUN_ID).unwrap();
        assert_eq!(removed.len(), 1);
        assert!(fake.containers().is_empty());
    }

    #[test]
    fn mailpit_published_off_loopback_is_refused_and_stays_labelled() {
        let fake = Fake::new();
        fs::write(fake.state().join("port-answer"), "0.0.0.0:49201\n").unwrap();

        let error = fake.docker.start_mailpit(RUN_ID).err().unwrap();

        assert!(format!("{error:#}").contains("127.0.0.1"), "{error:#}");
        assert!(error.is::<super::super::Operational>(), "{error:#}");
        assert_eq!(fake.containers().len(), 1);
    }

    #[test]
    fn the_admin_password_never_reaches_a_command_line() {
        let fake = Fake::new();

        let server = fake.start(Image::for_plan(false)).unwrap();

        let env_file = fs::read_to_string(fake.state().join("env-file")).unwrap();
        let password = env_file
            .strip_prefix("POSTGRES_PASSWORD=")
            .unwrap()
            .trim_end();
        assert!(password.len() >= 40, "the password is drawn, not fixed");
        assert!(server.admin_url.contains(&format!(":{password}@")));
        let argv = fake.argv();
        assert!(argv.contains(" --env-file "), "{argv}");
        assert!(!argv.contains(password));
        let psql = fs::read_to_string(fake.state().join("psql.log")).unwrap();
        assert!(!psql.contains(password));
        let written = fake.root().join("postgres.env");
        assert_eq!(
            fs::metadata(&written).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn tls_is_required_for_every_tcp_connection() {
        let fake = Fake::new();

        let server = fake.start(Image::for_plan(false)).unwrap();

        assert!(String::from_utf8(server.ca_pem.clone())
            .unwrap()
            .starts_with("-----BEGIN CERTIFICATE-----\n"));
        let hba = fs::read_to_string(fake.state().join("copied/pg_hba.conf")).unwrap();
        assert_eq!(
            hba,
            "local all all trust\nhostssl all all all scram-sha-256\n"
        );
        let key = fs::read_to_string(fake.state().join("copied/rstack-dev-server.key")).unwrap();
        assert!(key.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        let exec = fake.invocations("exec");
        assert!(
            exec.iter()
                .any(|line| line.contains(" --user root ")
                    && line.contains(" chown postgres:postgres ")),
            "{exec:?}"
        );
        assert!(
            exec.iter()
                .any(|line| line.contains(" --user root ") && line.contains(" chmod 600 ")),
            "{exec:?}"
        );
        let psql = fs::read_to_string(fake.state().join("psql.log")).unwrap();
        let disabled = psql.find("ALTER SYSTEM SET ssl = 'off'").unwrap();
        let enabled = psql.find("ALTER SYSTEM SET ssl = 'on'").unwrap();
        assert!(disabled < enabled && psql[disabled..enabled].contains("SHOW ssl"));
        assert!(psql.contains("ALTER SYSTEM SET ssl = 'on'"), "{psql}");
        assert!(psql.contains("SELECT pg_reload_conf()"), "{psql}");
        assert!(psql.contains("SHOW ssl"), "{psql}");
    }

    #[test]
    fn postgis_image_only_when_a_breg_project_requires_it() {
        assert_eq!(Image::for_plan(false).reference, DEFAULT_IMAGE);
        assert_eq!(Image::for_plan(true).reference, POSTGIS_IMAGE);

        let plain = Fake::new();
        plain.docker.ensure_image(Image::for_plan(false)).unwrap();
        plain.start(Image::for_plan(false)).unwrap();
        assert!(!plain.argv().contains("--platform"), "{}", plain.argv());
        assert_eq!(plain.invocations("pull"), [format!("pull {DEFAULT_IMAGE}")]);

        let spatial = Fake::new();
        spatial.docker.ensure_image(Image::for_plan(true)).unwrap();
        spatial.docker.ensure_image(Image::for_plan(true)).unwrap();
        spatial.start(Image::for_plan(true)).unwrap();
        assert_eq!(
            spatial.invocations("pull"),
            [format!("pull --platform linux/amd64 {POSTGIS_IMAGE}")],
            "a held image is not pulled again"
        );
        let run = spatial.invocations("run");
        assert!(
            run[0].ends_with(&format!(" --platform linux/amd64 {POSTGIS_IMAGE}")),
            "{run:?}"
        );
    }

    #[test]
    fn stop_removes_the_container_by_label() {
        let fake = Fake::new();
        fake.start(Image::for_plan(false)).unwrap();
        let other = "f".repeat(64);
        fs::write(
            fake.state().join("containers").join(&other),
            format!("{LABEL}=fedcba9876543210fedcba9876543210\n"),
        )
        .unwrap();
        let started = fake
            .containers()
            .into_iter()
            .find(|id| id != &other)
            .unwrap();

        let removed = fake.docker.remove(RUN_ID).unwrap();

        assert_eq!(removed, std::slice::from_ref(&started));
        assert_eq!(fake.containers(), [other]);
        assert_eq!(
            fake.invocations("ps"),
            [format!(
                "ps --all --quiet --no-trunc --filter label={LABEL}={RUN_ID}"
            )]
        );
        assert_eq!(
            fake.invocations("rm"),
            [format!("rm --force --volumes {started}")]
        );
        // Nothing left to remove is not an error, and removes nothing.
        assert_eq!(fake.docker.remove(RUN_ID).unwrap(), Vec::<String>::new());
        assert_eq!(fake.invocations("rm").len(), 1);
    }

    #[test]
    fn a_server_that_never_answers_names_its_container_label() {
        let fake = Fake::new().ready_within(Duration::from_millis(500));
        fs::write(fake.state().join("never-ready"), "").unwrap();

        let error = fake.start(Image::for_plan(false)).err().unwrap();

        assert!(error.is::<super::super::Operational>(), "{error:#}");
        let message = format!("{error:#}");
        assert!(message.contains(&format!("{LABEL}={RUN_ID}")), "{message}");
        assert_eq!(fake.containers().len(), 1, "removal is the run's cleanup");
    }

    #[test]
    fn an_unavailable_docker_names_both_ways_out() {
        let missing = Docker::at(PathBuf::from("/nonexistent/docker"), READY_DEADLINE);
        let silent = Fake::with_state(false);
        for result in [missing.answering(), silent.docker.answering()] {
            let error = result.err().unwrap();
            assert!(error.is::<super::super::Operational>(), "{error:#}");
            let message = format!("{error:#}");
            assert!(
                message.contains("install Docker, or pass --database-url"),
                "{message}"
            );
            assert!(message.contains("RSTACK_DEV_DATABASE_URL"), "{message}");
            assert!(
                message.contains("if only the product database needs Docker"),
                "{message}"
            );
            assert!(
                message
                    .contains("Declared postgres connections and Mailpit for SMTP require Docker"),
                "{message}"
            );
        }
    }
}
