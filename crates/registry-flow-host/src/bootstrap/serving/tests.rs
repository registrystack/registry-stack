// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::{
    bootstrap::account::tests::{granted, host, Peer},
    caller::tokens,
    human::tests::run_case::approved_under_a_replaced_policy,
};
use registry_platform_testing::CapturedDiagnosticLogs;
use registry_review_protocol::REVIEW_WORK_SUBMISSION_PATH;
use std::sync::Arc;

/// An owner with a check and answers that a test can change. It lists what it
/// was asked.
struct Peculiar {
    check: Mutex<fn() -> Result<()>>,
    files: fn() -> Result<()>,
    answer: Mutex<fn() -> Observation>,
    asked: Mutex<Vec<String>>,
}

impl Peculiar {
    fn new(check: fn() -> Result<()>) -> Arc<Self> {
        Arc::new(Self {
            check: Mutex::new(check),
            files: || Ok(()),
            answer: Mutex::new(|| Observation::Pending),
            asked: Mutex::default(),
        })
    }

    fn checks(&self, check: fn() -> Result<()>) {
        *self.check.lock().unwrap() = check;
    }

    fn answers(&self, answer: fn() -> Observation) {
        *self.answer.lock().unwrap() = answer;
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.asked.lock().unwrap())
    }
}

#[async_trait::async_trait]
impl Owner for Peculiar {
    fn own_files(&self) -> Result<()> {
        (self.files)()
    }

    fn asked_early(&self) -> bool {
        true
    }

    async fn preflight(&self) -> Result<()> {
        self.asked.lock().unwrap().push("check".into());
        (self.check.lock().unwrap())()
    }

    async fn permits(&self, _: &Invocation) -> bool {
        true
    }

    async fn prepare(&self, _: &Invocation) -> Result<Option<Value>> {
        self.asked.lock().unwrap().push("prepare".into());
        Ok(None)
    }

    async fn observe(&self, _: &Invocation, mode: Mode, _: Option<&Acceptance>) -> Observation {
        self.asked.lock().unwrap().push(format!("{mode:?}"));
        (self.answer.lock().unwrap())()
    }
}

/// The host with `owner` at its one step, and how that step signs in.
struct Installed {
    host: Dispatch,
    request: Invocation,
    _files: tempfile::TempDir,
}

impl Installed {
    async fn new(owner: Arc<dyn Owner>, token: &str) -> Self {
        let (mut installed, step) = Self::bare(token).await;
        installed.install(&step, owner);
        installed
    }

    async fn bare(token: &str) -> (Self, registry_flow_core::Step) {
        let files = crate::bootstrap::carry::fixture();
        let root = files.path().canonicalize().unwrap();
        // Each one listens at an address of its own.
        let office = Peer::start(500, json!({})).await;
        let issuer = Peer::start(200, granted(token)).await;
        let (host, request) = host(&root, &office, &issuer);
        let bound = &host.by_revision.get().unwrap()[&request.binding_revision];
        let step = bound.plan.checked().processes["notify"].steps
            [request.protected["step"].as_str().unwrap()]
        .clone();
        let installed = Self {
            host,
            request,
            _files: files,
        };
        (installed, step)
    }

    fn install(&mut self, step: &registry_flow_core::Step, owner: Arc<dyn Owner>) {
        let owners = self.host.by_revision.get_mut().unwrap();
        let bound = owners.get_mut(&self.request.binding_revision).unwrap();
        bound.owner =
            crate::ProductOwner::new(bound.plan.package(), &self.request.binding_revision).unwrap();
        bound
            .owner
            .install_component("notify", step, owner)
            .unwrap();
    }

    /// The request was sent from here before this process started.
    async fn sent(&mut self) {
        let route = self.host.route(&self.request).await.unwrap();
        self.request.protected["route"] = route.unwrap();
    }

    async fn observe(&self, mode: Mode) -> Observation {
        self.host.observe(&self.request, mode, None).await
    }
}

#[tokio::test]
async fn nothing_new_goes_to_an_owner_before_its_check_was_right_once() {
    let owner = Peculiar::new(|| Err(Error::Incompatible));
    let it = Installed::new(owner.clone(), tokens::FLOW).await;
    let answer = it.host.fits(&it.request, Mode::Dispatch).await;
    assert_eq!(answer, Err(Error::Incompatible));
    // A caller that did not ask first sends nothing either.
    assert!(it.host.prepare(&it.request).await.is_err());
    assert!(matches!(
        it.observe(Mode::Dispatch).await,
        Observation::NotDispatched
    ));
    assert!(matches!(
        it.observe(Mode::ResumeUpload).await,
        Observation::Unknown
    ));
    assert!(owner.take().iter().all(|asked| asked == "check"));
    // An owner that is away, or a proxy in front of it, says nothing about it.
    owner.checks(|| Err(Error::Unavailable));
    for mode in [Mode::Dispatch, Mode::Lookup, Mode::Close] {
        let answer = it.host.fits(&it.request, mode).await;
        assert_eq!(answer, Err(Error::Unavailable));
    }

    // One right check opens the step for this process.
    owner.checks(|| Ok(()));
    it.host.fits(&it.request, Mode::Dispatch).await.unwrap();
    owner.take();
    owner.checks(|| Err(Error::Denied));
    it.host.fits(&it.request, Mode::Dispatch).await.unwrap();
    assert!(matches!(
        it.observe(Mode::Dispatch).await,
        Observation::Pending
    ));
    assert_eq!(owner.take(), ["Dispatch"]);
    // What the owner withdraws later is a refusal, as ever.
    owner.answers(|| Observation::Denied);
    assert!(matches!(
        it.observe(Mode::Lookup).await,
        Observation::Denied
    ));
}

/// Nothing was taken by a refused send, and a question can be asked again. The
/// first answer about the request itself then counts as ever.
#[tokio::test]
async fn every_call_waits_while_its_owner_refuses_the_sign_in() {
    for (mode, refusal) in [
        (Mode::Dispatch, Observation::Refused),
        (Mode::Dispatch, Observation::Denied),
        (Mode::Lookup, Observation::Denied),
        (Mode::Close, Observation::Denied),
    ] {
        let owner = Peculiar::new(|| Ok(()));
        let it = Installed::new(owner.clone(), tokens::FLOW).await;
        it.host.fits(&it.request, mode).await.unwrap();
        owner.take();
        owner.answers(match refusal {
            Observation::Refused => || crate::sign_in_refused(Observation::Refused),
            _ => || crate::sign_in_refused(Observation::Denied),
        });
        // Only the first try can bring a fresh token.
        for asked in [2, 1, 1] {
            let answer = it.observe(mode).await;
            let waits = match mode {
                Mode::Dispatch => matches!(answer, Observation::NotDispatched),
                _ => matches!(answer, Observation::Unknown),
            };
            assert!(waits, "{mode:?}");
            assert_eq!(owner.take().len(), asked);
        }
        owner.answers(|| Observation::Denied);
        assert!(matches!(it.observe(mode).await, Observation::Denied));
        owner.answers(|| Observation::Pending);
        assert!(matches!(it.observe(mode).await, Observation::Pending));
    }
}

/// `plan`, `apply` and `doctor` say of a refused sign-in what they say of a
/// missing permission: the owner does not allow the account.
#[tokio::test]
async fn a_check_with_a_refused_sign_in_names_the_account() {
    let owner = Peculiar::new(|| Err(Error::Unauthenticated));
    let it = Installed::new(owner.clone(), tokens::FLOW).await;
    let (error, problem) = it.host.refusal(true).await.unwrap_err();
    assert_eq!(error, Error::Denied);
    assert!(problem.unwrap().message.contains("does not allow"));
    let answer = it.host.fits(&it.request, Mode::Dispatch).await;
    assert_eq!(answer, Err(Error::Denied));
    assert_eq!(it.host.examine().await.exit(), 1);
}

#[tokio::test]
async fn a_question_before_the_check_goes_only_where_its_request_went() {
    let first = Installed::new(Peculiar::new(|| Err(Error::Denied)), tokens::FLOW).await;
    let route = first.host.route(&first.request).await.unwrap().unwrap();
    for private in [tokens::FLOW, "flow", "127.0.0.1", "issuer"] {
        assert!(!route.to_string().contains(private), "{route}");
    }
    let owner = Peculiar::new(|| Err(Error::Denied));
    // The package stays the same, but its installed binding pins the address.
    let mut moved = Installed::new(owner.clone(), tokens::FLOW).await;
    let original = first.host.bound(&first.request).unwrap().plan.package();
    let current = moved.host.bound(&moved.request).unwrap().plan.package();
    assert_eq!(current.package_digest, original.package_digest);
    assert_ne!(
        moved.request.binding_revision,
        first.request.binding_revision
    );
    assert_eq!(moved.host.route(&first.request).await.unwrap(), None);
    assert_eq!(moved.host.access(&first.request).await, Err(Error::Denied));
    assert!(owner.take().is_empty());
    let here = moved.host.route(&moved.request).await.unwrap().unwrap();
    assert_eq!(here["account"], route["account"]);
    assert_ne!(here["address"], route["address"]);
    // The same address with a new token of the account, and with another one.
    let account = async |token| {
        let it = Installed::new(Peculiar::new(|| Ok(())), token).await;
        it.host.route(&it.request).await.unwrap()
    };
    let renewed = account(tokens::RENEWED).await.unwrap();
    let other = account(tokens::OTHER).await.unwrap();
    assert_eq!(renewed["account"], here["account"]);
    assert_ne!(other["account"], here["account"]);
    // A token that names nobody proves no account.
    assert_eq!(account("opaque").await, None);

    let mut elsewhere = here.clone();
    elsewhere["account"] = other["account"].clone();
    for (kept, asked) in [
        (Some(here), true),
        (Some(route), false),
        (Some(elsewhere), false),
        (None, false),
    ] {
        moved.request.protected["route"] = kept.unwrap_or_default();
        for mode in [Mode::Lookup, Mode::Close] {
            owner.take();
            let fits = moved.host.fits(&moved.request, mode).await;
            let answer = moved.observe(mode).await;
            assert_eq!(fits.is_ok(), asked);
            assert_eq!(matches!(answer, Observation::Pending), asked);
            assert_eq!(owner.take().contains(&format!("{mode:?}")), asked);
        }
    }
}

#[tokio::test]
async fn an_owner_that_does_not_fit_proves_nothing_by_not_knowing_a_request() {
    let owner = Peculiar::new(|| Err(Error::Incompatible));
    let mut it = Installed::new(owner.clone(), tokens::FLOW).await;
    it.sent().await;
    let unproven: [fn() -> Observation; 7] = [
        || Observation::NoReceipt,
        || Observation::NotDispatched,
        || Observation::Refused,
        || Observation::OtherAccount,
        || Observation::Denied,
        || Observation::Invalid,
        || Observation::Unknown,
    ];
    for answer in unproven {
        owner.answers(answer);
        for mode in [Mode::Lookup, Mode::Close] {
            it.host.fits(&it.request, mode).await.unwrap();
            assert!(matches!(it.observe(mode).await, Observation::Unknown));
        }
    }
    // The same answer counts after the check.
    owner.answers(|| Observation::NoReceipt);
    owner.checks(|| Ok(()));
    it.host.fits(&it.request, Mode::Lookup).await.unwrap();
    assert!(matches!(
        it.observe(Mode::Lookup).await,
        Observation::NoReceipt
    ));
}

#[test]
fn a_decision_that_no_link_knows_waits_for_a_person() {
    let read = |taken| proven(Observation::Invalid, taken);
    assert!(matches!(read(true), Observation::Invalid));
    assert!(matches!(read(false), Observation::Unknown));
}

/// The officer decided while Flow was stopped, and the office then replaced
/// the policy. The present installation still pins the first one.
#[tokio::test]
async fn the_decision_of_a_replaced_policy_is_read_after_a_restart() {
    let (mut it, step) = Installed::bare(tokens::FLOW).await;
    let key = it.request.operation_key.clone();
    let (office, asked) = approved_under_a_replaced_policy(&mut it.request, &key).await;
    it.install(&step, office);
    it.sent().await;
    let (host, sent) = (&it.host, &it.request);
    assert_eq!(host.fits(sent, Mode::Dispatch).await, Err(Error::Denied));

    host.fits(sent, Mode::Lookup).await.unwrap();
    let Observation::Accepted(accepted) = host.observe(sent, Mode::Lookup, None).await else {
        panic!("the office has the question")
    };
    host.fits(sent, Mode::Lookup).await.unwrap();
    let answer = host.observe(sent, Mode::Lookup, Some(&accepted)).await;
    let Observation::Confirmed { output, .. } = answer else {
        panic!("the office approved it")
    };
    assert_eq!(output, json!({"status":"approved","message":"Paid back."}));
    assert!(matches!(
        host.observe(sent, Mode::Dispatch, None).await,
        Observation::NotDispatched
    ));
    let asked = asked.lock().unwrap();
    assert!(!asked.contains(&REVIEW_WORK_SUBMISSION_PATH.to_owned()));
}

#[tokio::test]
async fn a_close_before_the_check_counts_only_for_the_key_that_was_kept() {
    for (closes, closed) in [("request-42", true), ("request-43", false)] {
        let (mut it, step) = Installed::bare(tokens::FLOW).await;
        assert_eq!(it.request.operation_key, "request-42");
        let (office, _) = approved_under_a_replaced_policy(&mut it.request, closes).await;
        it.install(&step, office);
        it.sent().await;
        it.host.fits(&it.request, Mode::Close).await.unwrap();
        let answer = it.observe(Mode::Close).await;
        assert_eq!(matches!(answer, Observation::Closed { .. }), closed);
        assert_eq!(matches!(answer, Observation::Unknown), !closed);
    }
}

#[tokio::test]
async fn only_a_file_of_flow_refuses_a_start() {
    for check in [(|| Err(Error::Incompatible)) as fn() -> Result<()>, || {
        Err(Error::Unavailable)
    }] {
        let it = Installed::new(Peculiar::new(check), tokens::FLOW).await;
        assert!(it.host.refusal(false).await.is_ok());
        // `plan` and `apply` need every owner.
        let (error, problem) = it.host.refusal(true).await.unwrap_err();
        assert_eq!(Err(error), check());
        assert_eq!(
            problem.unwrap().path,
            "/providers/receiver/operations/notify"
        );
    }
    let mut owner = Peculiar::new(|| Ok(()));
    Arc::get_mut(&mut owner).unwrap().files = || Err(Error::Denied);
    let it = Installed::new(owner, tokens::FLOW).await;
    let (error, problem) = it.host.refusal(false).await.unwrap_err();
    assert_eq!(error, Error::Denied);
    let problem = problem.unwrap();
    assert_eq!(problem.path, "/providers/receiver/operations/notify");
    assert!(problem.message.contains("directory of receiver.notify"));
}

#[tokio::test]
async fn an_operation_is_listed_until_its_check_was_right_once() {
    let owner = Peculiar::new(|| Err(Error::Unavailable));
    let it = Installed::new(owner.clone(), tokens::FLOW).await;
    let listed = |cause| {
        vec![NotServing {
            operation: "receiver.notify".into(),
            cause,
        }]
    };
    assert_eq!(it.host.not_serving(), listed("not-checked"));
    it.host.fits(&it.request, Mode::Dispatch).await.unwrap_err();
    assert_eq!(it.host.not_serving(), listed("owner-unavailable"));
    owner.checks(|| Err(Error::Incompatible));
    it.host.fits(&it.request, Mode::Dispatch).await.unwrap_err();
    assert_eq!(it.host.not_serving(), listed("owner-incompatible"));
    owner.checks(|| Ok(()));
    it.host.fits(&it.request, Mode::Dispatch).await.unwrap();
    assert!(it.host.not_serving().is_empty());
}

#[tokio::test]
async fn doctor_tells_an_owner_that_is_away_from_one_that_does_not_fit() {
    type DoctorCase = (fn() -> Result<()>, u8, &'static str);
    let cases: [DoctorCase; 4] = [
        (|| Ok(()), 0, "serves"),
        (|| Err(Error::Unavailable), 3, "owner-unavailable"),
        (|| Err(Error::Incompatible), 1, "owner-incompatible"),
        (|| Err(Error::Denied), 1, "owner-incompatible"),
    ];
    for (check, exit, status) in cases {
        let owner = Peculiar::new(check);
        let it = Installed::new(owner.clone(), tokens::FLOW).await;
        let report = it.host.examine().await;
        assert_eq!(report.exit(), exit);
        let [connection] = report.body["connections"].as_array().unwrap().as_slice() else {
            panic!("one step has a check")
        };
        assert_eq!(connection["operation"], "receiver.notify");
        assert_eq!(connection["version"], "1");
        assert_eq!(connection["status"], status);
        assert_eq!(connection.get("diagnostic").is_some(), exit != 0);
        assert!(!report.body.to_string().contains("127.0.0.1"));
        assert!(owner.take().iter().all(|asked| asked == "check"));
    }
    // One that must be corrected decides, whatever else is away.
    let report = |worst| Report {
        body: Value::Null,
        worst,
    };
    assert_eq!(report(Some(Cause::Away).max(Some(Cause::Unfit))).exit(), 1);
    // The file of the operator cannot be read. Waiting does not repair it.
    let mut owner = Peculiar::new(|| Err(Error::Unavailable));
    Arc::get_mut(&mut owner).unwrap().files = || Err(Error::Unavailable);
    let it = Installed::new(owner, tokens::FLOW).await;
    assert_eq!(it.host.examine().await.exit(), 1);
}

#[tokio::test]
async fn one_line_says_each_change_of_a_connection() {
    let logs = CapturedDiagnosticLogs::default();
    let _guard = tracing::dispatcher::set_default(&logs.subscriber());
    let owner = Peculiar::new(|| Err(Error::Unavailable));
    let it = Installed::new(owner.clone(), tokens::FLOW).await;
    let (steps, mut said) = (it.host.places(), BTreeMap::new());
    assert_eq!(steps.len(), 1);
    let lines = |text: &str| logs.text().matches(text).count();
    for _ in 0..3 {
        assert!(it.host.open_once(&steps, &mut said).await);
    }
    assert_eq!(lines("A connection cannot be used"), 1, "{}", logs.text());
    owner.checks(|| Err(Error::Incompatible));
    for _ in 0..3 {
        assert!(it.host.open_once(&steps, &mut said).await);
    }
    assert_eq!(lines("A connection cannot be used"), 2, "{}", logs.text());
    assert_eq!(lines("owner-unavailable"), 1);
    assert_eq!(lines("owner-incompatible"), 1);
    owner.checks(|| Ok(()));
    for _ in 0..2 {
        assert!(!it.host.open_once(&steps, &mut said).await);
    }
    assert_eq!(lines("A connection answers and fits now"), 1);
    assert!(lines("receiver.notify") > 0);
    assert_eq!(lines("127.0.0.1"), 0);
}
