// SPDX-License-Identifier: Apache-2.0
//! The built host with one real product, Discovery, which needs no database,
//! and a small HTTP server in the place of a supporting service.
#![cfg(target_os = "linux")]

use registry_platform_testing::ReservedPort;
use rustix::process::{kill_process, Pid, Signal};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::{fs::PermissionsExt, process::ExitStatusExt},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

/// Serves until SIGTERM and records what it was given. `stubborn` in its
/// runtime file makes it ignore the request, `unhurried` makes it take three
/// seconds over it, and `talkative` makes it write more than a pipe holds.
const SERVICE: &str = r#"#!/usr/bin/env python3
import http.server, json, os, signal, sys, time
here = os.path.dirname(os.path.abspath(__file__))
environment = open("/proc/self/environ").read().split("\0")
# The runtime of a host built for coverage sets this one, not the host.
coverage = "__LLVM_PROFILE_RT_INIT_ONCE=__LLVM_PROFILE_RT_INIT_ONCE"
with open(here + "/started.tmp", "w") as started:
    fds = [fd for fd in os.listdir("/proc/self/fd") if int(fd) != started.fileno()]
    json.dump({"pid": os.getpid(), "args": sys.argv[1:], "fds": len(fds),
               "environment": sorted(entry for entry in environment if entry and entry != coverage)}, started)
os.rename(here + "/started.tmp", here + "/started")
text = open(sys.argv[sys.argv.index("--runtime-config") + 1]).read()
address, port = text.split("bind: ")[1].split()[0].split(":")
def stop(*_):
    if "unhurried" in text:
        time.sleep(3)
    print("stopping", flush=True)
    os._exit(0)
signal.signal(signal.SIGTERM, signal.SIG_IGN if "stubborn" in text else stop)
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(503)
        self.end_headers()
    def log_message(self, *_):
        pass
http.server.HTTPServer.allow_reuse_address = True
server = http.server.HTTPServer((address, int(port)), Handler)
sys.stdout.write("service is up\nand a line without an end")
sys.stdout.flush()
if "talkative" in text:
    print("\n" + ("x" * 1023 + "\n") * 1024, flush=True)
    open(here + "/talked", "w").close()
server.serve_forever()
"#;

struct Deployment {
    _root: tempfile::TempDir,
    root: PathBuf,
    product: SocketAddr,
    service: SocketAddr,
    /// The ports in the runtime files, kept from any other program.
    ports: Vec<ReservedPort>,
}

fn write(path: &Path, text: impl AsRef<[u8]>, mode: u32) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Put an executable script in place through a child process, whole or not at
/// all. A concurrent test's fork then never inherits a descriptor that is open
/// for writing on it, which would refuse its start with "Text file busy", and
/// a host that restarts the service meanwhile never runs half of it.
fn write_executable(path: &Path, script: &str) {
    use std::io::Write as _;
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut writer = Command::new("sh")
        .args([
            "-c",
            "cat > \"$1.new\" && chmod 700 \"$1.new\" && mv \"$1.new\" \"$1\"",
            "sh",
        ])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    writer
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    assert!(writer.wait().unwrap().success());
}

impl Deployment {
    fn new() -> Self {
        let temporary = tempfile::tempdir().unwrap();
        fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let root = temporary.path().canonicalize().unwrap();
        let ports = vec![ReservedPort::new(), ReservedPort::new()];
        let (product, service) = (ports[0].address(), ports[1].address());
        write(
            &root.join("service.yaml"),
            "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\n\
             kind: RStackService\nproducts:\n  discovery:\n    path: discovery\n",
            0o600,
        );
        write(
            &root.join("discovery/origins.yaml"),
            "apiVersion: id.registrystack.org/formats/discovery/origins/v1\n\
             kind: DiscoveryOrigins\norigins:\n  origin-a:\n    \
             catalogUrl: https://provider.example/catalog.jsonld\n    \
             profile: registry-discovery-v1\n",
            0o600,
        );
        write(
            &root.join("discovery/mappings/mapping.yaml"),
            "apiVersion: id.registrystack.org/formats/discovery/evidence-mapping/v1\n\
             kind: DiscoveryEvidenceMapping\nmappingId: urn:example:mapping\n\
             mappingAuthorityId: urn:example:authority\n\
             requirementId: urn:example:requirement\njurisdiction: urn:example:jurisdiction\n\
             alternatives:\n  - evidenceTypeListId: urn:example:list\n    \
             evidenceTypeIds:\n      - urn:example:evidence-type\n",
            0o600,
        );
        // The index that these inputs produce.
        let fixtures =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/discovery/fixtures");
        let index = fs::read(fixtures.join("project/discovery-index.json")).unwrap();
        registry_platform_config::package::write_package(
            &root.join("package"),
            &BTreeMap::from([(registry_discovery::INDEX_FILE.to_owned(), index)]),
            None,
            &registry_discovery::package_limits(),
            "test",
        )
        .unwrap();
        let runtime = fs::read_to_string(fixtures.join("project/runtime.yaml"))
            .unwrap()
            .replace("127.0.0.1:8080", &product.to_string())
            .replace(
                "/srv/registry-discovery/package",
                root.join("package").to_str().unwrap(),
            );
        write(&root.join("discovery/runtime.yaml"), runtime, 0o600);
        write_executable(&root.join("service/binary"), SERVICE);
        let deployment = Self {
            _root: temporary,
            root,
            product,
            service,
            ports,
        };
        deployment.service_runtime("");
        deployment
    }

    /// Declare Scheduling beside Discovery. Its database secret is not there,
    /// so it is verified and then fails each start.
    fn with_scheduling(mut self) -> Self {
        let example = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/scheduling/examples/standalone-exact-time");
        let policy = fs::read(example.join("scheduling.yaml")).unwrap();
        write(
            &self.root.join("scheduling/scheduling.yaml"),
            &policy,
            0o600,
        );
        registry_platform_config::package::write_package(
            &self.root.join("scheduling-package"),
            &BTreeMap::from([("scheduling.yaml".to_owned(), policy)]),
            None,
            &registry_scheduling::config::package_limits(),
            "test",
        )
        .unwrap();
        let root = self.root.to_str().unwrap();
        let (api, metrics) = (ReservedPort::new(), ReservedPort::new());
        let runtime = fs::read_to_string(example.join("runtime.example.yaml"))
            .unwrap()
            .replace("127.0.0.1:8105", &api.address().to_string())
            .replace("127.0.0.1:9105", &metrics.address().to_string())
            .replace(
                "/srv/registry-scheduling/package",
                &format!("{root}/scheduling-package"),
            )
            .replace("/var/lib/registry-scheduling", root);
        write(&self.root.join("scheduling/runtime.yaml"), runtime, 0o600);
        self.ports.extend([api, metrics]);
        let service = self.root.join("service.yaml");
        let declared = fs::read_to_string(&service).unwrap();
        fs::write(service, declared + "  scheduling:\n    path: scheduling\n").unwrap();
        self
    }

    /// The host with `arguments` after the service file.
    fn command(&self, inspect: bool, arguments: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_registry-compact"));
        command
            .args(inspect.then_some("--inspect"))
            .arg("--development")
            .arg(self.root.join("service.yaml"))
            .args(arguments)
            .stdin(Stdio::null());
        command
    }

    fn service_runtime(&self, more: &str) {
        let text = format!(
            "listener:\n  bind: {}\n  shutdownGraceMilliseconds: 300\n{more}",
            self.service
        );
        write(&self.root.join("service/runtime.yaml"), text, 0o600);
    }

    /// The service in the place of Evidence, which has no limit on its stop.
    fn start(&self) -> Host {
        self.start_as("evidence")
    }

    fn start_as(&self, service: &str) -> Host {
        let log = fs::File::create(self.root.join("log")).unwrap();
        self.start_with_log(service, log.into())
    }

    fn start_with_log(&self, service: &str, log: Stdio) -> Host {
        let child = Command::new(env!("CARGO_BIN_EXE_registry-compact"))
            .arg("--development")
            .arg(self.root.join("service.yaml"))
            .args(["--process", service])
            .arg(self.root.join("service/binary"))
            .arg(self.root.join("service/runtime.yaml"))
            .env("A_SHARED_SECRET", "never-for-a-service")
            .env("SSL_CERT_FILE", "/bundle.pem")
            .env("EVIDENCE_LOG", "warn")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        Host {
            child,
            log: self.root.join("log"),
        }
    }

    /// The service's record of one start, which is taken away so that the
    /// next one is told apart.
    fn started(&self) -> serde_json::Value {
        let path = self.root.join("service/started");
        until("the service starts", || path.exists());
        let record = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        serde_json::from_slice(&record).unwrap()
    }
}

struct Host {
    child: Child,
    log: PathBuf,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Host {
    fn log(&self) -> String {
        fs::read_to_string(&self.log).unwrap()
    }

    fn serving(&mut self, product: &str, times: usize) {
        until(&format!("{product} serves"), || {
            let ended = self.child.try_wait().unwrap();
            assert!(ended.is_none(), "the host has ended: {}", self.log());
            let serving = |line: &str| {
                serde_json::from_str::<serde_json::Value>(line).is_ok_and(|line| {
                    line["fields"]["message"] == "serving" && line["fields"]["product"] == product
                })
            };
            self.log().lines().filter(|line| serving(line)).count() == times
        });
    }

    fn ask_to_stop(&self) {
        kill_process(Pid::from_child(&self.child), Signal::TERM).unwrap();
    }

    fn stop(&mut self) -> ExitStatus {
        self.ask_to_stop();
        self.ended()
    }

    fn ended(&mut self) -> ExitStatus {
        until("the host ends", || self.child.try_wait().unwrap().is_some());
        self.child.wait().unwrap()
    }
}

#[track_caller]
fn until(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(60), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn pid(started: &serde_json::Value) -> Pid {
    Pid::from_raw(started["pid"].as_i64().unwrap().try_into().unwrap()).unwrap()
}

/// The descriptors that this process passes on to whatever it starts, besides
/// the three streams. A runner may leave some open.
fn passed_on() -> u64 {
    let inherited = |descriptor: &str| {
        let info = fs::read_to_string(format!("/proc/self/fdinfo/{descriptor}")).ok()?;
        let flags = info.lines().find_map(|line| line.strip_prefix("flags:"))?;
        let flags = u32::from_str_radix(flags.trim(), 8).unwrap();
        Some(flags & rustix::fs::OFlags::CLOEXEC.bits() == 0)
    };
    fs::read_dir("/proc/self/fd")
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|descriptor| descriptor.parse::<u32>().unwrap() > 2)
        .filter(|descriptor| inherited(descriptor) == Some(true))
        .count() as u64
}

fn answers(listener: SocketAddr) -> bool {
    use std::io::Write;
    TcpStream::connect(listener).is_ok_and(|mut stream| {
        // A product that is stuck still has its connections accepted.
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = stream.write_all(b"GET /health HTTP/1.0\r\n\r\n");
        matches!(stream.read(&mut [0; 1]), Ok(1))
    })
}

#[test]
fn a_killed_service_starts_again_while_the_product_keeps_serving() {
    let deployment = Deployment::new();
    let mut host = deployment.start();
    let first = deployment.started();
    host.serving("discovery", 1);
    host.serving("evidence", 1);
    assert_eq!(
        first["environment"],
        serde_json::json!([
            "EVIDENCE_LOG=warn",
            "REGISTRY_STACK_POSTURE=development",
            "SSL_CERT_FILE=/bundle.pem"
        ])
    );
    // Its three streams, the one with which it reads the directory, and what
    // the test's own runner left open. None of the host's.
    assert!(first["fds"].as_u64().unwrap() <= 4 + passed_on(), "{first}");
    let runtime = deployment.root.join("service/runtime.yaml");
    assert_eq!(
        first["args"],
        serde_json::json!(["serve", "--runtime-config", runtime])
    );

    kill_process(pid(&first), Signal::KILL).unwrap();
    let second = deployment.started();
    host.serving("evidence", 2);
    assert_ne!(first["pid"], second["pid"]);
    // It was reaped, so no process has its id any more.
    assert!(!Path::new(&format!("/proc/{}", first["pid"])).exists());
    assert!(answers(deployment.product));
    host.serving("discovery", 1);

    assert_eq!(host.stop().code(), Some(0), "{}", host.log());
    let log = host.log();
    // The killed instance left a line without its end. The other one ended the
    // same line when it was asked to stop.
    for line in [
        "service is up",
        "and a line without an end",
        "and a line without an endstopping",
    ] {
        let relayed = serde_json::json!({"product": "evidence", "stream": "stdout", "line": line})
            .to_string();
        assert!(log.lines().any(|line| line == relayed), "{line}: {log}");
    }
    assert!(!answers(deployment.service));
}

#[test]
fn a_service_ends_with_a_host_that_was_killed() {
    let deployment = Deployment::new();
    let mut host = deployment.start();
    let started = deployment.started();
    host.serving("evidence", 1);
    host.child.kill().unwrap();
    assert_eq!(host.ended().signal(), Some(Signal::KILL.as_raw()));
    until("the service is gone", || !answers(deployment.service));
    until("the service's process ends", || {
        let status = fs::read_to_string(format!("/proc/{}/stat", started["pid"]));
        // Whoever adopts it may take a moment to reap it.
        status.is_err() || status.unwrap().contains(") Z ")
    });
}

#[test]
fn a_listener_that_is_taken_fails_the_start_and_names_who_wanted_it() {
    let deployment = Deployment::new();
    for (name, listener) in [
        ("discovery", deployment.product),
        ("evidence", deployment.service),
    ] {
        let _other = TcpListener::bind(listener).unwrap();
        let mut host = deployment.start();
        assert_eq!(host.ended().code(), Some(1));
        let log = host.log();
        let reason = format!("registry-compact stopped: {name}: could not bind {listener}");
        assert!(log.contains(&reason), "{log}");
        // It is known before anything starts.
        assert!(!log.contains("starting the products"), "{log}");
        assert!(!deployment.root.join("service/started").exists());
    }
}

#[test]
fn a_refused_package_fails_the_start_before_anything_starts() {
    let deployment = Deployment::new();
    let index = deployment.root.join("package/discovery-index.json");
    let mut altered = fs::read(&index).unwrap();
    altered.push(b'\n');
    fs::set_permissions(&index, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&index, altered).unwrap();
    let mut host = deployment.start();
    assert_eq!(host.ended().code(), Some(1));
    let log = host.log();
    assert!(
        log.contains("registry-compact stopped: discovery: "),
        "{log}"
    );
    assert!(!log.contains("starting the products"), "{log}");
    assert!(!deployment.root.join("service/started").exists());
}

#[test]
fn a_service_that_cannot_start_is_reported_at_once_and_serves_once_it_can() {
    let deployment = Deployment::new();
    let binary = deployment.root.join("service/binary");
    write_executable(&binary, "#!/nonexistent/interpreter\n");
    let mut host = deployment.start();
    host.serving("discovery", 1);
    until("the first failure is logged", || {
        host.log().lines().any(|line| {
            serde_json::from_str::<serde_json::Value>(line).is_ok_and(|line| {
                let fields = &line["fields"];
                line["level"] == "ERROR"
                    && fields["product"] == "evidence"
                    && fields["consecutive_failures"] == 1
                    && fields["reason"].as_str().unwrap().contains("ended with")
                    && fields["message"]
                        .as_str()
                        .unwrap()
                        .contains("failed to start and is not serving")
            })
        })
    });
    assert!(answers(deployment.product));
    write_executable(&binary, SERVICE);
    host.serving("evidence", 1);
    host.serving("discovery", 1);
    assert_eq!(host.stop().code(), Some(0), "{}", host.log());
}

#[test]
fn a_service_that_ends_right_after_its_first_start_is_started_again() {
    let deployment = Deployment::new();
    let mut host = deployment.start();
    let first = deployment.started();
    host.serving("evidence", 1);
    kill_process(pid(&first), Signal::KILL).unwrap();
    host.serving("evidence", 2);
    host.serving("discovery", 1);
    assert_eq!(host.stop().code(), Some(0), "{}", host.log());
    let log = host.log();
    assert!(log.contains("ended with signal: 9"), "{log}");
}

#[test]
fn a_stop_between_two_instances_starts_no_other() {
    let deployment = Deployment::new();
    let mut host = deployment.start();
    let first = deployment.started();
    host.serving("discovery", 1);
    host.serving("evidence", 1);
    // A binary that cannot be run fails every restart, so that the pause grows
    // to sixteen seconds.
    write_executable(
        &deployment.root.join("service/binary"),
        "#!/nonexistent/interpreter\n",
    );
    kill_process(pid(&first), Signal::KILL).unwrap();
    until("the fifth failure is noticed", || {
        host.log().contains("keeps failing and is not serving")
    });
    write_executable(&deployment.root.join("service/binary"), SERVICE);
    assert!(host.stop().success(), "{}", host.log());
    assert!(!deployment.root.join("service/started").exists());
}

#[test]
fn a_service_that_ignores_the_stop_is_killed_at_its_bound() {
    // Render without a metrics listener takes its grace of 0.3 seconds twice,
    // and the host adds its margin of five.
    let deployment = Deployment::new();
    deployment.service_runtime("# stubborn\n");
    let mut host = deployment.start_as("render");
    let started = deployment.started();
    host.serving("render", 1);
    host.serving("discovery", 1);
    assert_eq!(host.stop().code(), Some(1));
    let log = host.log();
    assert!(
        log.contains("render: did not stop within 5.6 seconds"),
        "{log}"
    );
    assert!(!Path::new(&format!("/proc/{}", started["pid"])).exists());
}

#[test]
fn evidence_finishes_past_its_grace_and_a_repeated_stop_does_not_cut_it_short() {
    let deployment = Deployment::new();
    deployment.service_runtime("# unhurried\n");
    let mut host = deployment.start();
    host.serving("evidence", 1);
    host.serving("discovery", 1);
    let asked = Instant::now();
    host.ask_to_stop();
    until("the first request is taken", || {
        host.log().contains("\"stopping\"")
    });
    host.ask_to_stop();
    assert_eq!(host.ended().code(), Some(0), "{}", host.log());
    assert!(asked.elapsed() >= Duration::from_secs(3));
    assert!(
        host.log().contains("without an endstopping"),
        "{}",
        host.log()
    );
}

#[test]
fn a_log_that_nobody_reads_does_not_hold_up_a_stop() {
    let deployment = Deployment::new();
    deployment.service_runtime("# talkative\n");
    let (unread, log) = std::io::pipe().unwrap();
    let mut host = deployment.start_with_log("evidence", log.into());
    let started = deployment.started();
    // It wrote sixteen times what the host's own pipe holds, so the host took
    // it all without a reader and can write no line of its own.
    until("the service has written", || {
        deployment.root.join("service/talked").exists()
    });
    until("the product serves", || answers(deployment.product));
    let asked = Instant::now();
    assert_eq!(host.stop().code(), Some(0));
    assert!(asked.elapsed() < Duration::from_secs(15));
    assert!(!Path::new(&format!("/proc/{}", started["pid"])).exists());
    assert!(!answers(deployment.product));
    drop(unread);
}

#[test]
fn version_and_help_need_no_service_and_no_log() {
    let ask = |argument: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_registry-compact"))
            .arg(argument)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{argument}");
        assert!(output.stderr.is_empty(), "{argument}");
        String::from_utf8(output.stdout).unwrap()
    };
    // The release compares this line with its own version.
    assert_eq!(
        ask("--version"),
        format!(
            "registry-compact {}\n",
            registry_platform_buildinfo::DISPLAY_VERSION
        )
    );
    let help = ask("--help");
    for argument in [
        "--inspect",
        "--posture",
        "--development",
        "--workspace-root",
        "--only",
        "--runtime",
        "--process",
        "--restore-hold",
        "--external-functions",
    ] {
        assert!(help.contains(argument), "{argument}");
    }
}

#[test]
fn wrong_arguments_end_with_status_two_and_a_refused_file_with_one() {
    let refused = |arguments: &[&str], posture: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_registry-compact"));
        command.args(arguments).env_remove("REGISTRY_STACK_POSTURE");
        if let Some(posture) = posture {
            command.env("REGISTRY_STACK_POSTURE", posture);
        }
        let output = command.output().unwrap();
        assert!(output.stdout.is_empty(), "{arguments:?}");
        let log = String::from_utf8(output.stderr).unwrap();
        assert!(log.contains("registry-compact stopped: "), "{log}");
        (output.status.code(), log.contains("(see --help)"))
    };
    for arguments in [
        &[][..],
        &["runtime.yaml"],
        &["service.yaml", "--unknown"],
        &["service.yaml", "--restore-hold"],
        &["service.yaml", "--restore-hold", "discovery"],
        &["service.yaml", "--runtime", "breg", "runtime.yaml"],
        &["--version", "service.yaml"],
        &["--posture", "unknown", "service.yaml"],
        &["--development", "--development", "service.yaml"],
    ] {
        assert_eq!(refused(arguments, None), (Some(2), true), "{arguments:?}");
    }
    let absent = &["/absent/service.yaml"][..];
    assert_eq!(refused(absent, Some("unknown")), (Some(2), true));
    assert_eq!(refused(absent, None), (Some(1), false));
}

#[test]
fn a_hold_is_refused_or_reported_and_never_dropped() {
    let deployment = Deployment::new().with_scheduling();
    deployment.service_runtime("credentialStatus: {}\n");
    let binary = deployment.root.join("service/binary");
    let runtime = deployment.root.join("service/runtime.yaml");
    let evidence = [
        "--process",
        "evidence",
        binary.to_str().unwrap(),
        runtime.to_str().unwrap(),
    ];
    let inspected = |arguments: &[&str]| {
        let output = deployment.command(true, arguments).output().unwrap();
        let log = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.success(), log.is_empty(), "{log}");
        if output.status.success() {
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["sendingBesideHold"], serde_json::json!([]));
            return Ok(report["restoreHold"].clone());
        }
        assert_eq!(output.status.code(), Some(1), "{log}");
        Err(log)
    };
    assert_eq!(inspected(&evidence), Ok(serde_json::json!([])));
    for name in ["all", "scheduling"] {
        assert_eq!(
            inspected(&["--restore-hold", name]),
            Ok(serde_json::json!(["scheduling"]))
        );
        let beside_evidence = [&["--restore-hold", name][..], &evidence].concat();
        let refusal = inspected(&beside_evidence).unwrap_err();
        assert!(
            refusal.contains("evidence: it publishes credential status")
                && refusal.contains("leave out --process evidence"),
            "{refusal}"
        );
    }
    for arguments in [
        &["--restore-hold", "messaging"][..],
        &["--only", "discovery", "--restore-hold", "all"],
    ] {
        let refusal = inspected(arguments).unwrap_err();
        assert!(refusal.contains("does not serve"), "{refusal}");
    }
}

#[test]
fn a_host_that_holds_a_product_says_so_when_it_starts() {
    let deployment = Deployment::new().with_scheduling();
    let log = deployment.root.join("log");
    let mut host = Host {
        child: deployment
            .command(false, &["--restore-hold", "all"])
            .stdout(Stdio::null())
            .stderr(fs::File::create(&log).unwrap())
            .spawn()
            .unwrap(),
        log,
    };
    host.serving("discovery", 1);
    until("the host says what it holds", || {
        host.log().lines().any(|line| {
            line.contains("HELD AFTER A RESTORE")
                && line.contains("scheduling")
                && !line.contains("discovery")
        })
    });
    assert_eq!(host.stop().code(), Some(0), "{}", host.log());
}

#[test]
fn a_stop_while_the_host_verifies_ends_it_before_anything_starts() {
    use rustix::fs::{open, Mode, OFlags};
    let deployment = Deployment::new();
    // A runtime file that nobody writes holds the verification up.
    let runtime = deployment.root.join("service/runtime.yaml");
    fs::remove_file(&runtime).unwrap();
    let made = Command::new("mkfifo").arg(&runtime).status().unwrap();
    assert!(made.success());
    let mut host = deployment.start();
    let mut writer = None;
    // This opens only once the host is reading the other end.
    until("the host verifies", || {
        writer = open(&runtime, OFlags::WRONLY | OFlags::NONBLOCK, Mode::empty()).ok();
        writer.is_some()
    });
    assert_eq!(host.stop().code(), Some(0), "{}", host.log());
    let log = host.log();
    assert!(
        log.contains("asked to stop before any product started"),
        "{log}"
    );
    assert!(!log.contains("starting the products"), "{log}");
    assert!(!deployment.root.join("service/started").exists());
}
