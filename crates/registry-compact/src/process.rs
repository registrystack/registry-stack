// SPDX-License-Identifier: Apache-2.0
//! Supporting services that run as processes of their own beside the shared
//! one, started and restarted under the same rules.

use super::{
    instance::{answers, unused},
    log,
    supervisor::{Ended, Instance, Stop},
};
use registry_platform_config::{sha256_uri, DeclaredPosture, POSTURE_ENV};
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, PipeReader, Read},
    net::SocketAddr,
    os::unix::process::{CommandExt, ExitStatusExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::sync::oneshot;

/// The hidden first argument that turns this program into a child's launcher.
pub(super) const LAUNCH: &str = "--launch-process";

/// How one supporting service is run.
pub(super) struct Service {
    pub name: &'static str,
    /// Its command line, where `RUNTIME` stands for the runtime file.
    arguments: &'static [&'static str],
    /// Where its runtime file names a listener. The first one is always there.
    listeners: &'static [&'static str],
    /// The one variable that sets its log level.
    log: Option<&'static str>,
    /// How long the host lets it take to stop. Without a limit the service
    /// manager's own timeout is the last one.
    stop: fn(&Value) -> Result<Option<Duration>, String>,
}

const RUNTIME: &str = "RUNTIME";
const SERVE: &[&str] = &["serve", "--runtime-config", RUNTIME];
const API_AND_METRICS: &[&str] = &["/listener/bind", "/metricsListener/bind"];

/// Every service this host runs as a process. Session, the gateways, the review
/// page and the wallet services wait for their requests without a limit of their
/// own. The limit on them is this host's choice, the thirty seconds that BReg
/// by default and Casework grant theirs. A request that takes longer is cut off.
const SERVICES: &[Service] = &[
    Service {
        name: "document-generation",
        arguments: SERVE,
        listeners: API_AND_METRICS,
        log: Some("RUST_LOG"),
        // One grace for its work, one for its connections and, after both,
        // one for its metrics listener. The margin is this host's, for it to
        // end the workers of a request it gave up on.
        stop: |runtime| {
            let graces = 2 + u32::from(!runtime["metricsListener"].is_null());
            Ok(Some(grace(runtime)? * graces + MARGIN))
        },
    },
    Service {
        name: "session",
        arguments: &["--runtime-config", RUNTIME],
        listeners: &[
            "/listener/bind",
            "/checkListener",
            "/passCheckListener",
            "/machineCheckListener",
            "/webhookCheckListener",
            "/reviewCheckListener",
        ],
        log: Some("REGISTRY_SESSION_LOG"),
        // It then records the calls it had to end, for five seconds at most.
        stop: |_| Ok(Some(REQUESTS + MARGIN)),
    },
    Service {
        name: "breg-mcp",
        arguments: SERVE,
        listeners: &["/listener/bind"],
        log: Some("BREG_MCP_LOG"),
        stop: |_| Ok(Some(REQUESTS)),
    },
    Service {
        name: "registry-mcp",
        arguments: SERVE,
        listeners: &["/listener/bind"],
        log: None,
        stop: |_| Ok(Some(REQUESTS)),
    },
    Service {
        name: "breg-review",
        arguments: &["--runtime-config", RUNTIME, "serve"],
        listeners: &["/listener/bind"],
        log: Some("BREG_REVIEW_LOG"),
        stop: |_| Ok(Some(REQUESTS)),
    },
    Service {
        name: "evidence-oid4vci",
        arguments: SERVE,
        listeners: API_AND_METRICS,
        log: Some("RUST_LOG"),
        stop: |_| Ok(Some(REQUESTS)),
    },
    Service {
        name: "evidence-oid4vp",
        arguments: SERVE,
        listeners: API_AND_METRICS,
        log: Some("RUST_LOG"),
        stop: |_| Ok(Some(REQUESTS)),
    },
    Service {
        name: "evidence",
        arguments: SERVE,
        listeners: API_AND_METRICS,
        log: Some("EVIDENCE_LOG"),
        // Its grace is a target. It waits for the evaluations it admitted, to
        // sign and audit them, and also for open connections and for its own
        // initialization. The service manager's timeout is the final limit.
        stop: |_| Ok(None),
    },
];
const REQUESTS: Duration = Duration::from_secs(30);
const MARGIN: Duration = Duration::from_secs(5);
/// How long a killed process may take to leave the kernel.
const REAPED: Duration = Duration::from_secs(5);

fn grace(runtime: &Value) -> Result<Duration, String> {
    match &runtime["listener"]["shutdownGraceMilliseconds"] {
        Value::Null => Some(30_000),
        value => value.as_u64(),
    }
    .map(Duration::from_millis)
    .ok_or_else(|| "its runtime.yaml needs a literal listener.shutdownGraceMilliseconds".to_owned())
}

pub(super) fn service(name: &str) -> Option<&'static Service> {
    SERVICES.iter().find(|service| service.name == name)
}

/// One service the operator placed beside the shared process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Placed {
    pub binary: PathBuf,
    pub runtime: PathBuf,
}

/// What the host reads from a service's runtime file. The service checks the
/// file itself when it starts.
pub(super) struct Checked {
    pub service: &'static Service,
    placed: Placed,
    pub runtime_digest: String,
    pub listeners: Vec<SocketAddr>,
    pub audit: Option<PathBuf>,
    /// Whether this is an Evidence that signs status lists from its ledger.
    pub publishes_credential_status: bool,
    pub stop_within: Option<Duration>,
}

pub(super) fn check(service: &'static Service, placed: &Placed) -> Result<Checked, String> {
    if !placed.binary.is_file() {
        return Err("its binary is not a file".to_owned());
    }
    keeps_its_tie_to_the_host(&placed.binary)?;
    let bytes = std::fs::read(&placed.runtime)
        .map_err(|error| format!("cannot read its runtime file: {error}"))?;
    let runtime = registry_platform_yaml::Reader::new("runtime.yaml")
        .scan(&bytes)
        .map_err(|report| report.render_human())?
        .ok_or("its runtime file is empty")?
        .to_json_value();
    let mut listeners = Vec::new();
    for pointer in service.listeners {
        match runtime.pointer(pointer) {
            // It gets no environment to take a `${VAR}` from.
            Some(value) => listeners.push(
                value
                    .as_str()
                    .and_then(|address| address.parse().ok())
                    .ok_or_else(|| {
                        format!("its runtime file needs a literal address at {pointer}")
                    })?,
            ),
            None if listeners.is_empty() => {
                return Err(format!("its runtime file has no {pointer}"));
            }
            None => {}
        }
    }
    let audit = &runtime["audit"];
    // Its output is relayed into the host's log, which is no place for a
    // journal: an entry would count as kept once it is in the pipe.
    if !matches!(audit["destination"].as_str(), None | Some("file")) {
        return Err("audit to a file, its standard output goes to the host's log".to_owned());
    }
    Ok(Checked {
        service,
        placed: placed.clone(),
        runtime_digest: sha256_uri(&bytes),
        listeners,
        audit: audit["path"].as_str().map(PathBuf::from),
        publishes_credential_status: service.name == "evidence"
            && !runtime["credentialStatus"].is_null(),
        stop_within: (service.stop)(&runtime)?,
    })
}

/// The kernel drops the tie to the host when a program gains privileges as it
/// is started. Such a service would outlive a host that was killed.
fn keeps_its_tie_to_the_host(binary: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let unknown = |error: std::io::Error| format!("cannot read the mode of its binary: {error}");
    let mode = std::fs::metadata(binary)
        .map_err(unknown)?
        .permissions()
        .mode();
    if mode & 0o6000 != 0 {
        return Err(
            "its binary is setuid or setgid, and would keep running after a host that was \
             killed. Remove both bits, or run it as a unit of its own"
                .to_owned(),
        );
    }
    #[cfg(target_os = "linux")]
    {
        use rustix::io::Errno;
        // The largest form of the attribute.
        let mut capabilities = [0u8; 64];
        match rustix::fs::getxattr(binary, "security.capability", &mut capabilities[..]) {
            Err(Errno::NODATA | Errno::NOTSUP) => {}
            Ok(_) => {
                return Err(
                    "its binary has file capabilities, and would keep running after a host that \
                     was killed. Remove them, or run it as a unit of its own"
                        .to_owned(),
                )
            }
            Err(error) => {
                return Err(format!(
                    "cannot tell whether its binary has file capabilities: {error}"
                ))
            }
        }
    }
    Ok(())
}

/// Start one instance.
pub(super) fn start(checked: &Checked, posture: DeclaredPosture, stop: Stop) -> Instance {
    match launch(checked, posture) {
        Ok(running) => Instance {
            served: Box::pin(answers(checked.listeners[0])),
            ended: Box::pin(running.until_ended(stop, checked.stop_within)),
        },
        Err(reason) => Instance {
            served: Box::pin(std::future::pending()),
            ended: Box::pin(std::future::ready(Ended {
                result: Err(reason),
                clean: true,
            })),
        },
    }
}

struct Running {
    child: Child,
    group: rustix::process::Pid,
    /// Resolves once the child has ended, before it is reaped. Its process id
    /// names no other process until then.
    exited: oneshot::Receiver<()>,
    relayed: Vec<oneshot::Receiver<()>>,
}

fn launch(checked: &Checked, posture: DeclaredPosture) -> Result<Running, String> {
    // The kernel ends the child when the thread that started it ends, not the
    // process. Only the main thread lasts as long as the host.
    if std::thread::current().name() != Some("main") {
        return Err("the host must start it from its main thread".to_owned());
    }
    let current = check(checked.service, &checked.placed)?;
    if current.runtime_digest != checked.runtime_digest {
        return Err(
            "its runtime file changed after the host checked it, restart the host".to_owned(),
        );
    }
    unused(&checked.listeners)?;
    let name = checked.service.name;
    let failed = |error: std::io::Error| format!("the host could not start it: {error}");
    let (output, its_output) = std::io::pipe().map_err(failed)?;
    let (errors, its_errors) = std::io::pipe().map_err(failed)?;
    // The command holds the writing ends until it is dropped here. The relays
    // would never see the end of the output otherwise.
    let child = command(checked, posture)
        .stdout(its_output)
        .stderr(its_errors)
        .spawn()
        .map_err(failed)?;
    let group = rustix::process::Pid::from_child(&child);
    let (exit, exited) = oneshot::channel();
    let relayed = vec![relay(name, "stdout", output), relay(name, "stderr", errors)];
    let watching = std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            use rustix::process::{waitid, WaitId, WaitIdOptions};
            let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT;
            while let Err(rustix::io::Errno::INTR) = waitid(WaitId::Pid(group), options) {}
            let _ = exit.send(());
        });
    let mut running = Running {
        child,
        group,
        exited,
        relayed,
    };
    if watching.is_err() {
        running.kill();
        // Not waited for, since nothing here could limit the wait.
        let _ = running.child.try_wait();
        return Err("the host could not start a thread for it".to_owned());
    }
    Ok(running)
}

/// The service gets the posture, a certificate bundle and its log level from
/// the environment, and everything else from its runtime file. Secrets must be
/// files: the environment here holds those of the products in this process.
fn command(checked: &Checked, posture: DeclaredPosture) -> Command {
    let service = checked.service;
    // The path to this program itself, also after the file was replaced.
    let mut command = Command::new("/proc/self/exe");
    command
        .arg(LAUNCH)
        .arg(std::process::id().to_string())
        .arg(&checked.placed.binary)
        .args(service.arguments.iter().map(|argument| match *argument {
            RUNTIME => checked.placed.runtime.as_os_str(),
            other => other.as_ref(),
        }))
        .env_clear()
        .env(POSTURE_ENV, posture.posture.as_str())
        .envs(
            ["SSL_CERT_FILE"]
                .into_iter()
                .chain(service.log)
                .filter_map(|name| Some((name, std::env::var_os(name)?))),
        )
        .stdin(Stdio::null())
        // A stop from the terminal reaches the host alone, which then asks
        // each service. The group holds whatever the service starts.
        .process_group(0);
    command
}

/// Become the service, tied to the host. The kernel kills it when the host
/// ends, however the host ends, because the setting survives the `exec` of a
/// program that gains no privileges. This runs in the child, where the setting
/// has to be made.
///
/// It holds for the service alone. A process that the service started, such as
/// a Document Generation worker, is ended with the service's group by the host. When the
/// host itself is killed, only the service or its container can end it.
#[cfg(target_os = "linux")]
pub(super) fn become_service(mut arguments: impl Iterator<Item = std::ffi::OsString>) -> String {
    use rustix::process::{getppid, set_parent_process_death_signal, Signal};
    let host = arguments
        .next()
        .and_then(|host| host.to_str()?.parse::<i32>().ok());
    let Some(binary) = arguments.next() else {
        return "expected a binary".to_owned();
    };
    if let Err(error) = set_parent_process_death_signal(Some(Signal::KILL)) {
        return format!("could not tie it to the host: {error}");
    }
    // The host may have ended before the setting was made.
    if host.is_none() || getppid().map(|parent| parent.as_raw_nonzero().get()) != host {
        return "the host has ended".to_owned();
    }
    let error = Command::new(&binary).args(arguments).exec();
    format!("could not run {}: {error}", binary.to_string_lossy())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn become_service(_: impl Iterator<Item = std::ffi::OsString>) -> String {
    "--process needs Linux, which ends a service together with its host".to_owned()
}

impl Running {
    async fn until_ended(mut self, mut stop: Stop, stop_within: Option<Duration>) -> Ended {
        use rustix::process::{kill_process, Signal};
        let asked = tokio::select! {
            biased;
            _ = &mut self.exited => false,
            _ = stop.wait_for(|requested| *requested) => true,
        };
        let (mut ended, mut killed_after) = (!asked, None);
        if asked {
            let _ = kill_process(self.group, Signal::TERM);
            match stop_within {
                Some(limit) => {
                    let waited = tokio::time::timeout(limit, &mut self.exited).await;
                    ended = waited.is_ok();
                    killed_after = (!ended).then_some(limit);
                }
                None => {
                    let _ = (&mut self.exited).await;
                    ended = true;
                }
            }
        }
        // The group is signalled before the service is reaped, while its id
        // cannot be reused.
        self.kill();
        if !ended {
            ended = tokio::time::timeout(REAPED, &mut self.exited).await.is_ok();
        }
        // A process that hangs in the kernel does not even end when killed. A
        // wait for it here would freeze every other member's supervision.
        let status = ended.then(|| self.child.wait());
        // Its last lines usually say why it ended. Let them come first.
        for relayed in self.relayed {
            let _ = tokio::time::timeout(Duration::from_secs(1), relayed).await;
        }
        let clean = matches!(status, Some(Ok(_))) && killed_after.is_none();
        let result = match (status, killed_after) {
            (None, _) => Err("was killed and has not ended".to_owned()),
            (Some(Err(error)), _) => Err(format!("the host lost track of it: {error}")),
            (Some(Ok(_)), Some(limit)) => Err(format!(
                "did not stop within {} seconds and was killed",
                limit.as_secs_f64()
            )),
            (Some(Ok(status)), None) if status.success() => Ok(()),
            // Asked before it had installed a handler.
            (Some(Ok(status)), None) if asked && status.signal() == Some(Signal::TERM.as_raw()) => {
                Ok(())
            }
            (Some(Ok(status)), None) => Err(format!("ended with {status}, its own lines say why")),
        };
        Ended { result, clean }
    }

    /// Kill the service, if it still runs, with everything it started.
    fn kill(&self) {
        let _ = rustix::process::kill_process_group(self.group, rustix::process::Signal::KILL);
    }
}

/// The longest line passed on in one piece.
const LINE_BYTES: u64 = 64 * 1024;

/// Pass one stream on to the host's log, a whole line at a time, as a JSON
/// object that names the service. A thread of its own waits for the service. It
/// never waits for whoever reads the log, so the service does not either.
fn relay(name: &'static str, stream: &'static str, output: PipeReader) -> oneshot::Receiver<()> {
    let (done, relayed) = oneshot::channel();
    let copy = move || {
        let mut output = BufReader::new(output);
        let mut line = Vec::new();
        while matches!(
            (&mut output).take(LINE_BYTES).read_until(b'\n', &mut line),
            Ok(1..)
        ) {
            log::line(&relayed_line(name, stream, &line));
            line.clear();
        }
        let _ = done.send(());
    };
    // Without the thread the pipe closes, and the service reports that itself.
    let _ = std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(copy);
    relayed
}

fn relayed_line(name: &str, stream: &str, line: &[u8]) -> String {
    let text = String::from_utf8_lossy(line);
    json!({"product": name, "stream": stream, "line": text.trim_end()}).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime(name: &str, text: &str) -> Result<Checked, String> {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("runtime.yaml");
        std::fs::write(&path, text).unwrap();
        let placed = Placed {
            binary: path.clone(),
            runtime: path,
        };
        check(service(name).unwrap(), &placed)
    }

    #[test]
    fn the_listeners_and_the_stop_bound_come_from_the_runtime_file() {
        let document_generation = runtime(
            "document-generation",
            "listener:\n  bind: 127.0.0.1:1\n  shutdownGraceMilliseconds: 5000\n\
             metricsListener:\n  bind: 127.0.0.1:2\naudit:\n  path: /audit\n",
        )
        .unwrap();
        let ports = |checked: &Checked| {
            let ports = checked.listeners.iter().map(SocketAddr::port);
            ports.collect::<Vec<_>>()
        };
        assert_eq!(ports(&document_generation), [1, 2]);
        assert_eq!(document_generation.audit, Some("/audit".into()));
        // Three graces of five seconds and the margin.
        assert_eq!(
            document_generation.stop_within,
            Some(Duration::from_secs(20))
        );
        let without_metrics = runtime(
            "document-generation",
            "listener:\n  bind: 127.0.0.1:1\n  shutdownGraceMilliseconds: 5000\n",
        );
        assert_eq!(
            without_metrics.unwrap().stop_within,
            Some(Duration::from_secs(15))
        );
        let session = runtime(
            "session",
            "listener:\n  bind: 127.0.0.1:1\ncheckListener: 127.0.0.1:2\n\
             reviewCheckListener: 127.0.0.1:3\n",
        )
        .unwrap();
        assert_eq!(ports(&session), [1, 2, 3]);
        assert_eq!(session.stop_within, Some(Duration::from_secs(35)));
        let evidence = "listener:\n  bind: 127.0.0.1:1\n  shutdownGraceMilliseconds: 5000\n";
        assert_eq!(runtime("evidence", evidence).unwrap().stop_within, None);
    }

    #[test]
    fn a_runtime_file_the_host_cannot_place_is_refused() {
        for (name, text, reason) in [
            ("breg-mcp", "audit: {}\n", "has no /listener/bind"),
            (
                "breg-mcp",
                "listener:\n  bind: ${BIND}\n",
                "literal address at /listener/bind",
            ),
            (
                "breg-mcp",
                "listener:\n  bind: 127.0.0.1:1\naudit:\n  destination: stdout\n",
                "audit to a file",
            ),
            (
                "document-generation",
                "listener:\n  bind: 127.0.0.1:1\n  shutdownGraceMilliseconds: ${GRACE}\n",
                "literal listener.shutdownGraceMilliseconds",
            ),
        ] {
            let refusal = runtime(name, text).err().unwrap();
            assert!(refusal.contains(reason), "{refusal}");
        }
    }

    #[test]
    fn a_binary_that_gains_privileges_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let binary = directory.path().join("binary");
        std::fs::write(&binary, "").unwrap();
        for (mode, refused) in [(0o755, false), (0o4755, true), (0o2755, true)] {
            std::fs::set_permissions(&binary, PermissionsExt::from_mode(mode)).unwrap();
            let kept = keeps_its_tie_to_the_host(&binary);
            assert_eq!(kept.is_err(), refused, "{mode:o}: {kept:?}");
        }
    }

    #[test]
    fn a_service_is_not_started_from_a_thread_that_may_end_before_the_host() {
        let posture = registry_platform_config::declared(Some("development")).unwrap();
        let checked = runtime("breg-mcp", "listener:\n  bind: 127.0.0.1:1\n").unwrap();
        let refusal = std::thread::Builder::new()
            .name("tokio-runtime-worker".to_owned())
            .spawn(move || launch(&checked, posture).err())
            .unwrap()
            .join()
            .unwrap();
        assert!(refusal.unwrap().contains("main thread"));
    }

    #[test]
    fn a_relayed_line_names_its_service_and_stays_one_line() {
        let line = relayed_line("document-generation", "stderr", b"{\"a\": 1}\r\n");
        assert_eq!(line.lines().count(), 1);
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            json!({"product": "document-generation", "stream": "stderr", "line": "{\"a\": 1}"})
        );
    }
}
