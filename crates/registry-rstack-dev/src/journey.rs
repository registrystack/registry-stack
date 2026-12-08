// SPDX-License-Identifier: Apache-2.0
//! Execute the bounded HTTP journey declared by a development plan.

use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, ETAG};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    sync::OnceLock,
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

use super::{
    issuer::Issuer,
    plan::{self, Capture, CapturedHeader, Check, Journey, Product, Step},
    preview::PreviewAuthorization,
    RunInput,
};

const RESPONSE_LIMIT: usize = 1024 * 1024;
const JOURNEY_TRANSFER_LIMIT: usize = 8 * 1024 * 1024;
const JOURNEY_ATTEMPT_LIMIT: usize = 512;

#[derive(Deserialize)]
struct SourcePairContract {
    shapes: Vec<SourcePairShape>,
}

#[derive(Deserialize)]
struct SourcePairShape {
    method: String,
    path: String,
}

fn source_pair_routes() -> &'static [SourcePairShape] {
    static ROUTES: OnceLock<Vec<SourcePairShape>> = OnceLock::new();
    ROUTES.get_or_init(|| {
        serde_json::from_str::<SourcePairContract>(include_str!(
            "../../../products/casework/contracts/source-pair-routes.json"
        ))
        .expect("checked Casework source-pair route contract")
        .shapes
    })
}

fn source_pair_route(method: &reqwest::Method, path: &str) -> bool {
    source_pair_routes().iter().any(|shape| {
        shape.method == method.as_str() && super::preview::route_matches(&shape.path, path)
    })
}

fn authored_current_source_review(input: &RunInput, step: &Step, url: &url::Url) -> bool {
    if step.product != Product::Casework {
        return false;
    }
    let Some(actor) = step.person.as_deref() else {
        return false;
    };
    let method: reqwest::Method = (&step.method).into();
    input
        .preview_review_source
        .as_ref()
        .is_some_and(|source| source.actors.contains(actor))
        && input
            .plan
            .preview
            .as_ref()
            .is_some_and(|preview| preview.allows_casework(actor, method.as_str(), url.path()))
        && source_pair_route(&method, url.path())
}

fn checked_session_review(input: &RunInput, step: &Step, url: &url::Url) -> bool {
    input.session_binary.is_some() && authored_current_source_review(input, step, url)
}

fn legacy_current_source_profile<'a>(
    input: &'a RunInput,
    step: &Step,
    url: &url::Url,
) -> Option<&'a str> {
    input
        .session_binary
        .is_none()
        .then_some(input.preview_review_source.as_ref())
        .flatten()
        .filter(|_| authored_current_source_review(input, step, url))
        .map(|source| source.profile.as_str())
}

fn preview_review_authorization<'a>(
    input: &RunInput,
    step: &Step,
    preview: Option<&'a PreviewAuthorization>,
) -> Option<&'a std::path::Path> {
    // A page asService preview keeps the legacy two-token source path until
    // Session can issue its service authority. Do not let its page credential
    // bypass the native Casework plus BReg startup token pair below.
    preview
        .filter(|_| input.session_binary.is_some() || input.preview_review_source.is_none())
        .filter(|_| step.product == Product::Casework)
        .and_then(|preview| preview.actors.get(step.person.as_ref()?))
        .and_then(|products| products.get(Product::Casework.name()))
        .map(std::path::PathBuf::as_path)
}

#[derive(Serialize)]
pub(super) struct JourneyReport {
    pub id: String,
    pub result: &'static str,
    pub steps: Vec<StepReport>,
}

#[derive(Serialize)]
pub(super) struct StepReport {
    id: String,
    status: u16,
    expected_status: u16,
    result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<Value>,
}

/// The largest problem document a failed step reports.
const PROBLEM_LIMIT: usize = 16 * 1024;

/// The product's problem document exactly as received, for a response that is
/// `application/problem+json`, fits `PROBLEM_LIMIT` and parses as a JSON
/// object. Any other response carries none; the step's `status` and `reason`
/// still report it.
fn problem_as_received(headers: &HeaderMap, bytes: &[u8]) -> Option<Value> {
    if bytes.len() > PROBLEM_LIMIT {
        return None;
    }
    let mut content_types = headers.get_all(reqwest::header::CONTENT_TYPE).iter();
    let is_problem = match (content_types.next(), content_types.next()) {
        (Some(value), None) => value.to_str().ok().is_some_and(|value| {
            value.split(';').next().is_some_and(|media| {
                media
                    .trim()
                    .eq_ignore_ascii_case("application/problem+json")
            })
        }),
        _ => false,
    };
    if !is_problem {
        return None;
    }
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .filter(Value::is_object)
}

const REASON_LIMIT: usize = 512;

fn bounded_reason(text: &str) -> String {
    text.chars().take(REASON_LIMIT).collect()
}

fn bounded_sign_out_reason(primary: &str, sign_out: &str) -> String {
    const CONTEXT: &str = ". Journey Session sign-out also failed: ";
    let available = REASON_LIMIT.saturating_sub(CONTEXT.chars().count());
    let primary_len = primary.chars().count();
    let sign_out_len = sign_out.chars().count();
    let mut primary_limit = available / 2;
    let mut sign_out_limit = available - primary_limit;
    if primary_len < primary_limit {
        sign_out_limit += primary_limit - primary_len;
        primary_limit = primary_len;
    } else if sign_out_len < sign_out_limit {
        primary_limit += sign_out_limit - sign_out_len;
        sign_out_limit = sign_out_len;
    }
    format!(
        "{}{}{}",
        primary.chars().take(primary_limit).collect::<String>(),
        CONTEXT,
        sign_out.chars().take(sign_out_limit).collect::<String>()
    )
}

/// What one step observed. `reason` is set when the step failed.
struct StepOutcome {
    status: u16,
    reason: Option<String>,
    updates: BTreeMap<String, Value>,
    problem: Option<Value>,
}

struct ResponseData {
    status: u16,
    headers: HeaderMap,
    body: Value,
    problem: Option<Value>,
}

pub(super) type SignInSubjects = BTreeMap<String, BTreeMap<String, String>>;

#[derive(Default)]
pub(super) struct PreviewContext<'a> {
    pub(super) authorization: Option<&'a PreviewAuthorization>,
    pub(super) session: Option<super::journey_session::Config>,
    pub(super) sign_in_subjects: Option<&'a SignInSubjects>,
}

pub(super) fn run(
    input: &RunInput,
    issuer: &Issuer,
    urls: &BTreeMap<Product, String>,
    journey: &Journey,
    preview: PreviewContext<'_>,
    active: impl Fn() -> Result<()>,
) -> Result<JourneyReport> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()?;
    let mut report = JourneyReport {
        id: journey.id.clone(),
        result: "passed",
        steps: Vec::new(),
    };
    let mut captures = BTreeMap::<String, Value>::new();
    let mut transferred = 0usize;
    let mut attempts = 0usize;
    let mut sessions = super::journey_session::JourneySessions::new(preview.session, http.clone());

    let journey_result = (|| -> Result<JourneyReport> {
        for step in &journey.steps {
            active()?;
            let outcome = execute_step(
                input,
                issuer,
                urls,
                step,
                preview.authorization,
                preview.sign_in_subjects,
                &mut sessions,
                &captures,
                &http,
                &runtime,
                &active,
                &mut transferred,
                &mut attempts,
            );
            let outcome = match outcome {
                Ok(outcome) => outcome,
                Err(error) => {
                    // A stop signal or the startup deadline interrupts the
                    // journey; it is not a failure of this step.
                    active()?;
                    StepOutcome {
                        status: 0,
                        reason: Some(bounded_reason(&format!("{error:#}"))),
                        updates: BTreeMap::new(),
                        problem: None,
                    }
                }
            };
            let passed = outcome.reason.is_none();
            if passed {
                captures.extend(outcome.updates);
            }
            report.steps.push(StepReport {
                id: step.id.clone(),
                status: outcome.status,
                expected_status: step.expect.status.first(),
                result: if passed { "passed" } else { "failed" },
                reason: outcome.reason,
                problem: outcome.problem,
            });
            if !passed {
                report.result = "failed";
                break;
            }
        }
        Ok(report)
    })();
    let sign_out = runtime.block_on(sessions.sign_out_all());
    finish(journey_result, sign_out)
}

fn finish(journey_result: Result<JourneyReport>, sign_out: Result<()>) -> Result<JourneyReport> {
    match (journey_result, sign_out) {
        (Ok(report), Ok(())) => Ok(report),
        (Ok(mut report), Err(sign_out)) if report.result == "failed" => {
            if let Some(step) = report
                .steps
                .iter_mut()
                .rev()
                .find(|step| step.result == "failed")
            {
                let original = step
                    .reason
                    .take()
                    .unwrap_or_else(|| "journey step failed".to_owned());
                step.reason = Some(bounded_sign_out_reason(&original, &format!("{sign_out:#}")));
            }
            Ok(report)
        }
        (Ok(_), Err(error)) | (Err(error), Ok(())) => Err(error),
        (Err(error), Err(sign_out)) => Err(error.context(format!(
            "journey Session sign-out also failed: {sign_out:#}"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_step(
    input: &RunInput,
    issuer: &Issuer,
    urls: &BTreeMap<Product, String>,
    step: &Step,
    preview: Option<&PreviewAuthorization>,
    sign_in_subjects: Option<&SignInSubjects>,
    sessions: &mut super::journey_session::JourneySessions,
    captures: &BTreeMap<String, Value>,
    http: &reqwest::Client,
    runtime: &tokio::runtime::Runtime,
    active: &impl Fn() -> Result<()>,
    transferred: &mut usize,
    attempts: &mut usize,
) -> Result<StepOutcome> {
    let lookup = |name: &str| {
        if name == "run.issuer" {
            Ok(Value::String(input.plan.issuer.clone()))
        } else {
            captures
                .get(name)
                .cloned()
                .context("missing journey capture")
        }
    };
    let path = expand_text(&step.path, lookup)?;
    let mut url = request_url(&urls[&step.product], &path)?;
    let person = step.person.as_ref().map(|alias| &input.plan.people[alias]);
    // Casework's review door matches the exact bearer issued to a preview actor.
    let review_authorization = preview_review_authorization(input, step, preview);
    if plan::uses_query_access_profile(step.product, &url) {
        if let Some(person) = person {
            let grant = &person.grants[&step.product];
            let profile = match plan::query_access_profile(&url) {
                Some(profile) if grant.holds(&profile) => profile,
                Some(_) => {
                    anyhow::bail!("The journey names an access profile outside the person's roles.")
                }
                None if grant.additional_profiles.is_empty() => grant.profile.clone(),
                None => {
                    anyhow::bail!("Set accessProfile in the journey path to one of the person's role profiles.")
                }
            };
            select_access_profile(&mut url, &profile)?;
        }
    }

    let headers = step
        .headers
        .iter()
        .map(|(name, value)| Ok((name.clone(), expand_text(value, lookup)?)))
        .collect::<Result<Vec<_>>>()?;
    let json_body = step
        .body
        .as_ref()
        .map(|body| expand_body(body, lookup, sign_in_subjects))
        .transpose()?;
    let raw_body = step
        .raw
        .as_ref()
        .map(|body| BASE64.decode(&body.base64))
        .transpose()?;
    let request_bytes = json_body
        .as_ref()
        .map(serde_json::to_vec)
        .transpose()?
        .map_or_else(|| raw_body.as_ref().map_or(0, Vec::len), |body| body.len());
    let poll_deadline = step
        .poll
        .as_ref()
        .map(|poll| Instant::now() + Duration::from_millis(poll.timeout_ms));
    let mut last_status = 0;
    let mut last_reason = None;
    let mut last_problem = None;

    loop {
        active()?;
        if poll_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Ok(poll_timed_out(last_status, last_reason, last_problem));
        }
        add_attempt(attempts)?;
        add_transfer(transferred, request_bytes)?;
        let mut request = http.request((&step.method).into(), url.clone());
        let uses_checked_session_review =
            sessions.enabled() && checked_session_review(input, step, &url);
        let sends_source_profile = headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("Registry-Source-Profile"));
        let inferred_source_profile = (!sends_source_profile)
            .then(|| legacy_current_source_profile(input, step, &url))
            .flatten();
        if uses_checked_session_review {
            let actor = step
                .person
                .as_deref()
                .context("a Session Casework journey step needs its declared person")?;
            let mut target = url.path().to_owned();
            if let Some(query) = url.query() {
                target.push('?');
                target.push_str(query);
            }
            let method: reqwest::Method = (&step.method).into();
            let authorization =
                runtime.block_on(sessions.authorization(actor, &method, &target))?;
            request = request.header(AUTHORIZATION, authorization);
        } else if let Some(file) = review_authorization {
            let bytes = Zeroizing::new(
                super::read_private(file)?.context("missing preview Casework credential")?,
            );
            let bearer = bytes
                .strip_prefix(b"Authorization: ")
                .and_then(|line| line.strip_suffix(b"\n"))
                .filter(|line| line.starts_with(b"Bearer "))
                .context("invalid preview Casework credential")?;
            let mut value = HeaderValue::from_bytes(bearer)?;
            value.set_sensitive(true);
            request = request.header(AUTHORIZATION, value);
        } else if let Some(person) = person {
            let token = issuer.startup_token(input, person, step.product)?;
            request = request.bearer_auth(&*token);
            if step.product == Product::Casework {
                let sends_source_auth = headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case("Registry-Source-Authorization"));
                if let Some(profile) = inferred_source_profile {
                    request = request.header("Registry-Source-Profile", profile);
                }
                if (sends_source_profile || inferred_source_profile.is_some())
                    && !sends_source_auth
                    && person.grants.contains_key(&Product::Breg)
                {
                    let source_token = issuer.startup_token(input, person, Product::Breg)?;
                    request = request.header(
                        "Registry-Source-Authorization",
                        format!("Bearer {}", &*source_token),
                    );
                }
            }
        }
        for (name, value) in &headers {
            if uses_checked_session_review
                && (name.eq_ignore_ascii_case("Registry-Source-Profile")
                    || name.eq_ignore_ascii_case("Registry-Source-Authorization"))
            {
                continue;
            }
            request = request.header(name, value);
        }
        if let Some(body) = &json_body {
            request = request.json(body);
        } else if let (Some(spec), Some(body)) = (&step.raw, &raw_body) {
            request = request
                .header(reqwest::header::CONTENT_TYPE, &spec.content_type)
                .body(body.clone());
        }
        let Some(response) =
            read_response_before_deadline(runtime, request, poll_deadline, transferred)?
        else {
            return Ok(poll_timed_out(last_status, last_reason, last_problem));
        };
        last_status = response.status;
        let reason = match first_mismatch(step, &response, lookup)? {
            Some(reason) => reason,
            None => match capture_updates(step, &response, lookup) {
                Ok(updates) => {
                    return Ok(StepOutcome {
                        status: response.status,
                        reason: None,
                        updates,
                        problem: None,
                    })
                }
                Err(error) => format!("capture failed: {error:#}"),
            },
        };
        let failed = |reason: &str| StepOutcome {
            status: response.status,
            reason: Some(bounded_reason(reason)),
            updates: BTreeMap::new(),
            problem: response.problem.clone(),
        };
        let Some((poll, deadline)) = step.poll.as_ref().zip(poll_deadline) else {
            return Ok(failed(&reason));
        };
        let now = Instant::now();
        if now >= deadline {
            return Ok(failed(&reason));
        }
        last_reason = Some(reason);
        last_problem = response.problem;
        thread::sleep(Duration::from_millis(poll.interval_ms).min(deadline - now));
    }
}

/// A poll whose deadline passed keeps the last completed status and says why
/// that response did not match.
fn poll_timed_out(status: u16, last_reason: Option<String>, problem: Option<Value>) -> StepOutcome {
    let reason = match last_reason {
        Some(reason) => format!("poll deadline passed; last response: {reason}"),
        None => "poll deadline passed before a response arrived".to_owned(),
    };
    StepOutcome {
        status,
        reason: Some(bounded_reason(&reason)),
        updates: BTreeMap::new(),
        problem,
    }
}

/// Sends the request under the profile the test person's grant selects. A
/// step that already names that profile keeps its single parameter; a step that
/// names another profile is refused.
fn select_access_profile(url: &mut url::Url, profile: &str) -> Result<()> {
    match plan::query_access_profile(url) {
        Some(named) => ensure!(
            named == profile,
            "the step names access profile `{named}` but the plan's grant selects `{profile}`"
        ),
        None => {
            url.query_pairs_mut().append_pair("accessProfile", profile);
        }
    }
    Ok(())
}

fn request_url(base: &str, path: &str) -> Result<url::Url> {
    ensure!(plan::valid_path(path), "invalid journey path");
    let base = url::Url::parse(base)?;
    ensure!(
        base.scheme() == "http"
            && base.username().is_empty()
            && base.password().is_none()
            && base.query().is_none()
            && base.fragment().is_none()
            && base.path() == "/"
            && matches!(base.host(), Some(url::Host::Ipv4(address)) if address.is_loopback()),
        "journey product URL is not a numeric loopback HTTP origin"
    );
    let url = base.join(path)?;
    ensure!(
        url.scheme() == base.scheme()
            && url.host() == base.host()
            && url.port_or_known_default() == base.port_or_known_default()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && (url.path().starts_with("/v1/")
                || (path == plan::ADAPTER_CONTRACT_PATH && url.path() == path)),
        "journey path leaves the product API"
    );
    Ok(url)
}

/// Describe the first expectation the response misses, as
/// `<pointer> expected <json> observed <json>`.
fn first_mismatch(
    step: &Step,
    response: &ResponseData,
    lookup: impl Fn(&str) -> Result<Value> + Copy,
) -> Result<Option<String>> {
    let observed_at = |pointer: &str| {
        response
            .body
            .pointer(pointer)
            .map_or_else(|| "nothing".to_owned(), Value::to_string)
    };
    if !step.expect.status.contains(response.status) {
        return Ok(Some(format!(
            "/status expected {} observed {}",
            serde_json::to_string(&step.expect.status)?,
            response.status
        )));
    }
    for (pointer, expected) in &step.expect.json {
        let expected = expand_json(expected, lookup)?;
        if response.body.pointer(pointer) != Some(&expected) {
            return Ok(Some(format!(
                "{pointer} expected {expected} observed {}",
                observed_at(pointer)
            )));
        }
    }
    if let Some(code) = &step.expect.code {
        let expected = expand_text(code, lookup)?;
        if response.body.pointer("/code").and_then(Value::as_str) != Some(expected.as_str()) {
            return Ok(Some(format!(
                "/code expected {} observed {}",
                Value::String(expected),
                observed_at("/code")
            )));
        }
    }
    for check in &step.expect.checks {
        if !matches_check(check, &response.body, lookup)? {
            return Ok(Some(format!(
                "{} expected {} observed {}",
                check.pointer,
                describe_check(check, lookup)?,
                observed_at(&check.pointer)
            )));
        }
    }
    Ok(None)
}

fn describe_check(check: &Check, lookup: impl Fn(&str) -> Result<Value> + Copy) -> Result<String> {
    Ok(if let Some(expected) = &check.equals {
        expand_json(expected, lookup)?.to_string()
    } else if let Some(length) = check.length {
        format!("length {length}")
    } else if let Some(expected) = &check.contains {
        format!("containing {}", expand_json(expected, lookup)?)
    } else {
        "a check".to_owned()
    })
}

fn matches_check(
    check: &Check,
    body: &Value,
    lookup: impl Fn(&str) -> Result<Value> + Copy,
) -> Result<bool> {
    let Some(actual) = body.pointer(&check.pointer) else {
        return Ok(false);
    };
    if let Some(expected) = &check.equals {
        return Ok(actual == &expand_json(expected, lookup)?);
    }
    if let Some(expected) = check.length {
        let length = match actual {
            Value::Array(value) => value.len(),
            Value::Object(value) => value.len(),
            Value::String(value) => value.chars().count(),
            _ => return Ok(false),
        };
        return Ok(length == expected);
    }
    if let Some(expected) = &check.contains {
        let expected = expand_json(expected, lookup)?;
        return Ok(match (actual, expected) {
            (Value::Array(values), expected) => values.contains(&expected),
            (Value::String(value), Value::String(expected)) => value.contains(&expected),
            (Value::Object(values), Value::String(expected)) => values.contains_key(&expected),
            _ => false,
        });
    }
    Ok(false)
}

fn capture_updates(
    step: &Step,
    response: &ResponseData,
    lookup: impl Fn(&str) -> Result<Value> + Copy,
) -> Result<BTreeMap<String, Value>> {
    step.capture
        .iter()
        .map(|(name, capture)| {
            Ok((
                name.clone(),
                scalar_capture(capture_value(capture, response, lookup)?)?,
            ))
        })
        .collect()
}

fn capture_value(
    capture: &Capture,
    response: &ResponseData,
    lookup: impl Fn(&str) -> Result<Value> + Copy,
) -> Result<Value> {
    match capture {
        Capture::Pointer { pointer } => response
            .body
            .pointer(pointer)
            .cloned()
            .context("journey capture pointer was not present"),
        Capture::Header { header } => match header {
            CapturedHeader::Etag => Ok(Value::String(
                response
                    .headers
                    .get(ETAG)
                    .context("journey response had no ETag")?
                    .to_str()
                    .context("journey response ETag was not text")?
                    .to_owned(),
            )),
        },
        Capture::Value { pointer, query } => {
            let value = response
                .body
                .pointer(pointer)
                .cloned()
                .context("journey capture pointer was not present")?;
            if let Some(query) = query {
                let text = value
                    .as_str()
                    .context("journey query capture did not select text")?;
                let url = url::Url::parse(text)
                    .or_else(|_| url::Url::parse("http://127.0.0.1/")?.join(text))?;
                let value = url
                    .query_pairs()
                    .find_map(|(name, value)| (name == query.as_str()).then(|| value.into_owned()))
                    .context("journey capture query parameter was not present")?;
                Ok(Value::String(value))
            } else {
                Ok(value)
            }
        }
        Capture::Find {
            find,
            r#where,
            pointer,
        } => {
            let expected = expand_json(&r#where.equals, lookup)?;
            let items = response
                .body
                .pointer(find)
                .and_then(Value::as_array)
                .context("journey find capture did not select an array")?;
            let mut matches = items
                .iter()
                .filter(|item| item.pointer(&r#where.pointer) == Some(&expected));
            let item = matches
                .next()
                .context("journey find capture found no item")?;
            ensure!(
                matches.next().is_none(),
                "journey find capture matched more than one item"
            );
            item.pointer(pointer)
                .cloned()
                .context("journey find capture pointer was not present")
        }
    }
}

fn scalar_capture(value: Value) -> Result<Value> {
    ensure!(
        matches!(value, Value::String(_) | Value::Number(_) | Value::Bool(_))
            && serde_json::to_vec(&value).is_ok_and(|bytes| bytes.len() <= 4096),
        "journey captures must be bounded scalar values"
    );
    Ok(value)
}

fn expand_body(
    value: &Value,
    lookup: impl Fn(&str) -> Result<Value> + Copy,
    sign_in_subjects: Option<&SignInSubjects>,
) -> Result<Value> {
    expand_json(value, |name| {
        let Some((kind, person)) = plan::sign_in_subject_reference(name) else {
            return lookup(name);
        };
        let subject = sign_in_subjects
            .and_then(|subjects| subjects.get(kind))
            .and_then(|people| people.get(person))
            .with_context(|| {
                format!("no checked external sign-in subject for kind {kind} and person {person}")
            })?;
        Ok(Value::String(subject.clone()))
    })
}

fn expand_json(value: &Value, lookup: impl Fn(&str) -> Result<Value> + Copy) -> Result<Value> {
    match value {
        Value::String(value) => {
            if let Some(name) = exact_reference(value) {
                lookup(name)
            } else {
                Ok(Value::String(expand_text(value, lookup)?))
            }
        }
        Value::Array(values) => values
            .iter()
            .map(|value| expand_json(value, lookup))
            .collect(),
        Value::Object(values) => values
            .iter()
            .map(|(key, value)| Ok((key.clone(), expand_json(value, lookup)?)))
            .collect(),
        value => Ok(value.clone()),
    }
}

fn expand_text(value: &str, lookup: impl Fn(&str) -> Result<Value> + Copy) -> Result<String> {
    plan::expand(value, |name| scalar_text(&lookup(name)?))
}

fn exact_reference(value: &str) -> Option<&str> {
    let name = value.strip_prefix("{{")?.strip_suffix("}}")?;
    (!name.is_empty() && !name.contains(['{', '}'])).then_some(name)
}

fn scalar_text(value: &Value) -> Result<String> {
    match value {
        Value::String(value) => Ok(value.clone()),
        Value::Number(value) => Ok(value.to_string()),
        Value::Bool(value) => Ok(value.to_string()),
        _ => anyhow::bail!("journey interpolation requires a scalar capture"),
    }
}

fn add_transfer(transferred: &mut usize, bytes: usize) -> Result<()> {
    *transferred = transferred
        .checked_add(bytes)
        .context("journey transfer bound overflowed")?;
    ensure!(
        *transferred <= JOURNEY_TRANSFER_LIMIT,
        "journey transferred too much data"
    );
    Ok(())
}

fn add_attempt(attempts: &mut usize) -> Result<()> {
    *attempts = attempts
        .checked_add(1)
        .context("journey attempt bound overflowed")?;
    ensure!(
        *attempts <= JOURNEY_ATTEMPT_LIMIT,
        "journey made too many requests"
    );
    Ok(())
}

fn read_response_before_deadline(
    runtime: &tokio::runtime::Runtime,
    request: reqwest::RequestBuilder,
    deadline: Option<Instant>,
    transferred: &mut usize,
) -> Result<Option<ResponseData>> {
    let response = read_response(request, transferred);
    let Some(deadline) = deadline else {
        return runtime.block_on(response).map(Some);
    };
    if Instant::now() >= deadline {
        return Ok(None);
    }
    let timeout = tokio::time::Instant::from_std(deadline);
    match runtime.block_on(async { tokio::time::timeout_at(timeout, response).await }) {
        Ok(response) if Instant::now() < deadline => response.map(Some),
        Ok(_) => Ok(None),
        Err(_) => Ok(None),
    }
}

async fn read_response(
    request: reqwest::RequestBuilder,
    transferred: &mut usize,
) -> Result<ResponseData> {
    let mut response = request.send().await?;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len() + chunk.len() <= RESPONSE_LIMIT,
            "journey response is too large"
        );
        bytes.extend_from_slice(&chunk);
        add_transfer(transferred, chunk.len())?;
    }
    let problem = problem_as_received(&headers, &bytes);
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Ok(ResponseData {
        status,
        headers,
        body,
        problem,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_the_exact_adapter_contract_can_leave_the_v1_prefix() {
        let origin = "http://127.0.0.1:9000";
        assert!(request_url(origin, plan::ADAPTER_CONTRACT_PATH).is_ok());
        assert!(request_url(
            origin,
            "/v1/../.well-known/registry-adapter/effective-contract"
        )
        .is_err());
    }

    use super::*;
    use crate::plan::ExpectedStatus;
    use serde_json::json;
    use std::{
        collections::BTreeSet,
        io::{Read, Write},
        net::{Ipv4Addr, TcpListener, TcpStream},
        path::PathBuf,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        },
    };

    static POLL_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn failed_step_report_survives_a_later_session_sign_out_failure() {
        let original = "p".repeat(REASON_LIMIT * 2);
        let cleanup = "s".repeat(REASON_LIMIT * 2);
        let report = JourneyReport {
            id: "startup".to_owned(),
            result: "failed",
            steps: vec![StepReport {
                id: "seed".to_owned(),
                status: 409,
                expected_status: 201,
                result: "failed",
                reason: Some(original.clone()),
                problem: None,
            }],
        };
        let report = finish(Ok(report), Err(anyhow::anyhow!(cleanup.clone()))).unwrap();
        let reason = report.steps[0].reason.as_deref().unwrap();
        assert!(reason.starts_with(&original[..32]), "{reason}");
        assert!(reason.contains("sign-out also failed"), "{reason}");
        assert!(reason.ends_with(&cleanup[..32]), "{reason}");
        assert!(reason.chars().count() <= REASON_LIMIT, "{reason}");
    }

    fn no_capture(_: &str) -> Result<Value> {
        anyhow::bail!("unexpected capture")
    }

    struct SyntheticServer {
        url: String,
        requests: Arc<AtomicUsize>,
        thread: thread::JoinHandle<()>,
    }

    impl SyntheticServer {
        fn finish(self) -> usize {
            self.thread.join().unwrap();
            self.requests.load(Ordering::SeqCst)
        }
    }

    /// How long a synthetic server accepts requests. A journey run spends a few
    /// hundred milliseconds before its first request, so the poll budgets below
    /// leave room for a busy machine.
    const SERVER_WINDOW: Duration = Duration::from_secs(2);

    fn synthetic_server(responses: Vec<(Duration, u16, &'static str)>) -> SyntheticServer {
        synthetic_server_with_headers(responses, "application/json", "")
    }

    fn synthetic_server_with_headers(
        responses: Vec<(Duration, u16, &'static str)>,
        media: &'static str,
        extra: &'static str,
    ) -> SyntheticServer {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let requests = Arc::new(AtomicUsize::new(0));
        let observed = requests.clone();
        let thread = thread::spawn(move || {
            let end = Instant::now() + SERVER_WINDOW;
            let mut response = 0;
            while Instant::now() < end {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        observed.fetch_add(1, Ordering::SeqCst);
                        stream.set_nonblocking(false).unwrap();
                        read_request(&mut stream);
                        let &(delay, status, body) = responses
                            .get(response)
                            .unwrap_or_else(|| responses.last().unwrap());
                        response += 1;
                        let reason = if status == 200 { "OK" } else { "Accepted" };
                        let headers = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: {media}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        if write_to_client(&mut stream, headers.as_bytes()) {
                            thread::sleep(delay);
                            write_to_client(&mut stream, body.as_bytes());
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("synthetic server accept failed: {error}"),
                }
            }
        });
        SyntheticServer {
            url,
            requests,
            thread,
        }
    }

    fn read_request(stream: &mut TcpStream) -> (String, bool) {
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 2048];
        while request.len() < 16 * 1024 && !request.windows(4).any(|part| part == b"\r\n\r\n") {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(length) => request.extend_from_slice(&chunk[..length]),
            }
        }
        assert!(request.windows(4).any(|part| part == b"\r\n\r\n"));
        // Keep the request line and whether a bearer was sent. Never return the bearer.
        let request_line = request.split(|byte| *byte == b'\n').next().unwrap();
        (
            String::from_utf8_lossy(request_line).trim_end().to_owned(),
            request
                .windows(b"authorization: Bearer ".len())
                .any(|part| part == b"authorization: Bearer "),
        )
    }

    fn write_to_client(stream: &mut TcpStream, bytes: &[u8]) -> bool {
        match stream.write_all(bytes) {
            Ok(()) => true,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::NotConnected
                ) =>
            {
                false
            }
            Err(error) => panic!("synthetic server write failed: {error}"),
        }
    }

    fn polling_input(maximum_wait: u64, interval: u64) -> RunInput {
        let plan = serde_json::from_value(json!({
            "issuer": "https://issuer.example.invalid",
            "products": [{"product": "breg", "project": ".", "audience": "registry"}],
            "people": {"reader": {
                "subject": "reader", "client": "reader-client",
                "grants": {"breg": {"profile": "reader", "scopes": ["registry:read"]}}
            }},
            "journeyFile": "dev-journeys.yaml"
        }))
        .unwrap();
        let journey: Journey = serde_json::from_value(json!({"id": "poll", "steps": [{
            "id": "wait", "product": "breg", "as": "reader", "method": "GET",
            "path": "/v1/result", "expect": {"status": 200, "json": {"/state": "ready"}},
            "poll": {
                "maximumWaitMilliseconds": maximum_wait,
                "pollIntervalMilliseconds": interval
            }
        }]}))
        .unwrap();
        RunInput {
            authored_digests: None,
            run_id: "0123456789abcdef0123456789abcdef".to_owned(),
            project: PathBuf::from("/tmp/project"),
            application_root: None,
            application_node: None,
            preview: None,
            preview_review_source: None,
            session_binary: None,
            public_origin: None,
            automatic_review: false,
            plan,
            scenarios: vec![journey],
            scenario_digest: String::new(),
            ttl_seconds: 300,
            schema_people: Vec::new(),
            breg_projects: Default::default(),
            breg_authority: Some(super::super::BregAuthority {
                principal: "sub".to_owned(),
                purpose: false,
                requires_postgis: false,
                encrypts_fields: false,
                named_clients: Default::default(),
            }),
            casework_principals: BTreeMap::new(),
            binaries: BTreeMap::new(),
            managed_database: false,
            project_key: None,
            clean: false,
            no_watch: false,
            strict: false,
            issuer_only: false,
        }
    }

    #[test]
    fn separate_journeys_do_not_share_captures() {
        let server = synthetic_server(vec![(Duration::ZERO, 200, r#"{"id":"record-1"}"#)]);
        let root = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(root.path()).unwrap();
        let input = polling_input(1000, 50);
        let urls = BTreeMap::from([(Product::Breg, server.url.clone())]);
        let first: Journey = serde_json::from_value(json!({
            "id": "first", "steps": [{
                "id": "capture", "product": "breg", "as": "reader", "method": "GET",
                "path": "/v1/records", "expect": {"status": 200},
                "capture": {"record": {"type": "pointer", "pointer": "/id"}}
            }]
        }))
        .unwrap();
        // Plan validation refuses this reference. Execute it directly to prove
        // that a later run cannot inherit the earlier run's captured value.
        let second: Journey = serde_json::from_value(json!({
            "id": "second", "steps": [{
                "id": "use", "product": "breg", "as": "reader", "method": "GET",
                "path": "/v1/records/{{record}}", "expect": {"status": 200}
            }]
        }))
        .unwrap();

        let first_report = run(
            &input,
            &issuer,
            &urls,
            &first,
            PreviewContext::default(),
            || Ok(()),
        )
        .unwrap();
        let second_report = run(
            &input,
            &issuer,
            &urls,
            &second,
            PreviewContext::default(),
            || Ok(()),
        )
        .unwrap();

        assert_eq!(first_report.result, "passed");
        assert_eq!(second_report.result, "failed");
        assert!(second_report.steps[0]
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("missing journey capture")));
        assert_eq!(server.finish(), 1);
    }

    #[test]
    fn poll_refuses_a_matching_response_that_finishes_after_its_deadline() {
        let _lock = POLL_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let server = synthetic_server(vec![
            (Duration::ZERO, 202, r#"{"state":"waiting"}"#),
            (Duration::from_millis(1500), 200, r#"{"state":"ready"}"#),
        ]);
        let root = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(root.path()).unwrap();
        let input = polling_input(1000, 50);
        let urls = BTreeMap::from([(Product::Breg, server.url.clone())]);

        let report = run(
            &input,
            &issuer,
            &urls,
            &input.scenarios[0],
            PreviewContext::default(),
            || Ok(()),
        )
        .unwrap();

        assert_eq!(report.result, "failed");
        assert_eq!(report.steps[0].status, 202);
        assert!(report.steps[0]
            .reason
            .as_deref()
            .is_some_and(|reason| reason.starts_with("poll deadline passed; last response: ")));
        assert_eq!(server.finish(), 2);
    }

    #[test]
    fn poll_starts_no_retry_after_its_deadline() {
        let _lock = POLL_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let server = synthetic_server(vec![(Duration::ZERO, 202, r#"{"state":"waiting"}"#)]);
        let root = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(root.path()).unwrap();
        let input = polling_input(1000, 1000);
        let urls = BTreeMap::from([(Product::Breg, server.url.clone())]);

        let report = run(
            &input,
            &issuer,
            &urls,
            &input.scenarios[0],
            PreviewContext::default(),
            || Ok(()),
        )
        .unwrap();

        assert_eq!(report.result, "failed");
        assert_eq!(report.steps[0].status, 202);
        assert!(report.steps[0]
            .reason
            .as_deref()
            .is_some_and(|reason| reason.starts_with("poll deadline passed; last response: ")));
        assert_eq!(server.finish(), 1);
    }

    #[test]
    fn poll_sends_nothing_with_zero_remaining_budget() {
        let _lock = POLL_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let server = synthetic_server(vec![(Duration::ZERO, 200, r#"{"state":"ready"}"#)]);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let request = reqwest::Client::new().get(format!("{}v1/result", server.url));
        let mut transferred = 0;

        let response = read_response_before_deadline(
            &runtime,
            request,
            Some(Instant::now()),
            &mut transferred,
        )
        .unwrap();

        assert!(response.is_none());
        assert_eq!(transferred, 0);
        assert_eq!(server.finish(), 0);
    }

    #[test]
    fn exact_capture_reference_preserves_scalar_type() {
        let captures = BTreeMap::from([("revision", json!(7))]);
        let expanded = expand_json(
            &json!({
                "revision": "{{revision}}", "label": "revision-{{revision}}"
            }),
            |name| Ok(captures[name].clone()),
        )
        .unwrap();
        assert_eq!(expanded, json!({"revision": 7, "label": "revision-7"}));
    }

    #[test]
    fn a_journey_body_selects_the_exact_sign_in_kind_and_person() {
        let subjects = BTreeMap::from([
            (
                "review".to_owned(),
                BTreeMap::from([
                    ("reader".to_owned(), "review-reader-subject".to_owned()),
                    ("officer".to_owned(), "review-officer-subject".to_owned()),
                ]),
            ),
            (
                "apply".to_owned(),
                BTreeMap::from([("reader".to_owned(), "apply-reader-subject".to_owned())]),
            ),
        ]);
        let expanded = expand_body(
            &json!({"staff": [{"subject": "{{run.signInSubject.review.reader}}"}], "revision": "{{revision}}"}),
            |name| {
                assert_eq!(name, "revision");
                Ok(json!(7))
            },
            Some(&subjects),
        )
        .unwrap();
        assert_eq!(
            expanded,
            json!({"staff": [{"subject": "review-reader-subject"}], "revision": 7})
        );
    }

    #[test]
    fn breg_gis_journey_preserves_its_request_query_and_bearer() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let captured = thread::spawn(move || {
            let mut requests = Vec::new();
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                requests.push(read_request(&mut stream));
                assert!(write_to_client(
                    &mut stream,
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"route\":\"gis\"}",
                ));
            }
            requests
        });
        let root = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(root.path()).unwrap();
        let input = polling_input(1000, 50);
        let steps: Vec<_> = [
            ("landing", "/v1/./gis?f=json"),
            (
                "areas",
                "/v1/%2e/gis/collections/area.reader/items?bbox=79,-11,80,-10&limit=20",
            ),
            ("captured", "/v1/{{route}}/collections/area.reader/items"),
            ("records", "/v1/records/areas"),
        ]
        .into_iter()
        .map(|(id, path)| {
            let mut step = json!({
                "id": id, "product": "breg", "as": "reader", "method": "GET",
                "path": path, "expect": {"status": 200}
            });
            if id == "landing" {
                step["capture"] = json!({"route": {"type": "pointer", "pointer": "/route"}});
            }
            step
        })
        .collect();
        let journey = serde_json::from_value(json!({"id": "map", "steps": steps})).unwrap();
        let urls = BTreeMap::from([(Product::Breg, format!("http://{address}/"))]);

        let report = run(
            &input,
            &issuer,
            &urls,
            &journey,
            PreviewContext::default(),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(report.result, "passed");
        let requests = captured.join().unwrap();
        assert_eq!(
            requests,
            [
                ("GET /v1/gis?f=json HTTP/1.1".into(), true),
                (
                    "GET /v1/gis/collections/area.reader/items?bbox=79,-11,80,-10&limit=20 HTTP/1.1"
                        .into(),
                    true,
                ),
                ("GET /v1/gis/collections/area.reader/items HTTP/1.1".into(), true),
                ("GET /v1/records/areas?accessProfile=reader HTTP/1.1".into(), true),
            ]
        );
    }

    #[test]
    fn a_journey_subject_requires_a_checked_external_sign_in() {
        let server = synthetic_server(Vec::new());
        let root = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(root.path()).unwrap();
        let mut input = polling_input(1000, 50);
        input.scenarios[0].steps[0].body = Some(json!({
            "subject": "{{run.signInSubject.review.reader}}"
        }));
        let report = run(
            &input,
            &issuer,
            &BTreeMap::from([(Product::Breg, server.url.clone())]),
            &input.scenarios[0],
            PreviewContext::default(),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(report.result, "failed");
        assert!(report.steps[0].reason.as_deref().is_some_and(|reason| {
            reason.contains("no checked external sign-in subject for kind review and person reader")
        }));
        assert_eq!(server.finish(), 0);
    }

    #[test]
    fn breg_journey_requires_a_profile_before_sending_a_captured_record_route() {
        let server = synthetic_server(vec![(Duration::ZERO, 200, r#"{"route":"records"}"#)]);
        let root = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(root.path()).unwrap();
        let mut input = polling_input(1000, 50);
        input
            .plan
            .people
            .get_mut("reader")
            .unwrap()
            .grants
            .get_mut(&Product::Breg)
            .unwrap()
            .additional_profiles
            .push("operator".to_owned());
        let journey = serde_json::from_value(json!({"id": "map", "steps": [{
            "id": "source", "product": "breg", "as": "reader", "method": "GET",
            "path": "/v1/gis", "expect": {"status": 200},
            "capture": {"route": {"type": "pointer", "pointer": "/route"}}
        }, {
            "id": "read", "product": "breg", "as": "reader", "method": "GET",
            "path": "/v1/{{route}}/areas", "expect": {"status": 200}
        }]}))
        .unwrap();
        let urls = BTreeMap::from([(Product::Breg, server.url.clone())]);

        let report = run(
            &input,
            &issuer,
            &urls,
            &journey,
            PreviewContext::default(),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(report.result, "failed");
        assert_eq!(report.steps[0].status, 200);
        assert_eq!(report.steps[1].status, 0);
        assert!(report.steps[1]
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("Set accessProfile in the journey path")));
        assert_eq!(server.finish(), 1);
    }

    #[test]
    fn a_step_naming_the_grant_profile_keeps_one_access_profile_parameter() {
        let mut url = request_url(
            "http://127.0.0.1:31415/",
            "/v1/records?accessProfile=reader&id=one",
        )
        .unwrap();
        select_access_profile(&mut url, "reader").unwrap();
        assert_eq!(
            url.query_pairs()
                .filter(|(name, _)| name == "accessProfile")
                .count(),
            1
        );
        let mut bare = request_url("http://127.0.0.1:31415/", "/v1/records").unwrap();
        select_access_profile(&mut bare, "reader").unwrap();
        assert_eq!(bare.query(), Some("accessProfile=reader"));
    }

    #[test]
    fn a_step_naming_another_profile_is_refused_at_run_time() {
        let mut url = request_url(
            "http://127.0.0.1:31415/",
            "/v1/records?accessProfile=applicant",
        )
        .unwrap();
        let error = select_access_profile(&mut url, "reader")
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("applicant") && error.contains("reader"),
            "{error}"
        );
    }

    #[test]
    fn request_url_stays_on_the_numeric_loopback_v1_origin() {
        let url = request_url("http://127.0.0.1:31415/", "/v1/records?id=one").unwrap();
        assert_eq!(url.as_str(), "http://127.0.0.1:31415/v1/records?id=one");
        assert!(request_url("http://localhost:31415/", "/v1/records").is_err());
        assert!(request_url("http://127.0.0.1:31415/", "/v1/../admin").is_err());
    }

    #[test]
    fn checks_compare_typed_values_lengths_and_membership() {
        let body = json!({"state": true, "items": [1, 2], "label": "ready-now"});
        for check in [
            Check {
                pointer: "/state".into(),
                equals: Some(json!(true)),
                length: None,
                contains: None,
            },
            Check {
                pointer: "/items".into(),
                equals: None,
                length: Some(2),
                contains: None,
            },
            Check {
                pointer: "/items".into(),
                equals: None,
                length: None,
                contains: Some(json!(2)),
            },
            Check {
                pointer: "/label".into(),
                equals: None,
                length: None,
                contains: Some(json!("now")),
            },
        ] {
            assert!(matches_check(&check, &body, no_capture).unwrap());
        }
    }

    #[test]
    fn expectation_accepts_any_declared_status_and_problem_code() {
        let step: Step = serde_json::from_value(json!({
            "id": "read", "product": "breg", "as": "person", "method": "GET",
            "path": "/v1/records", "expect": {"status": [404, 409], "code": "missing"}
        }))
        .unwrap();
        let response = ResponseData {
            status: 409,
            headers: HeaderMap::new(),
            problem: None,
            body: json!({"code": "missing"}),
        };
        assert!(first_mismatch(&step, &response, no_capture)
            .unwrap()
            .is_none());
        assert_eq!(step.expect.status.first(), 404);
    }

    #[test]
    fn exact_json_null_expectations_distinguish_missing_keys_and_text() {
        for expected in [json!({"/optional": null}), json!({"": {"optional": null}})] {
            let step: Step = serde_json::from_value(json!({
                "id": "read", "product": "breg", "as": "person", "method": "GET",
                "path": "/v1/records", "expect": {"status": 200, "json": expected}
            }))
            .unwrap();
            for (body, matches) in [
                (json!({"optional": null}), true),
                (json!({}), false),
                (json!({"optional": "null"}), false),
                (json!({"optional": {}}), false),
            ] {
                let response = ResponseData {
                    status: 200,
                    headers: HeaderMap::new(),
                    problem: None,
                    body,
                };
                assert_eq!(
                    first_mismatch(&step, &response, no_capture)
                        .unwrap()
                        .is_none(),
                    matches,
                    "response must retain exact null and object membership: {}",
                    response.body
                );
            }
        }
    }

    #[test]
    fn mismatch_names_the_pointer_expected_and_observed_values() {
        let step: Step = serde_json::from_value(json!({
            "id": "read", "product": "breg", "as": "person", "method": "GET",
            "path": "/v1/records", "expect": {"status": 200, "json": {"/state": "open"}}
        }))
        .unwrap();
        let mut response = ResponseData {
            status: 500,
            headers: HeaderMap::new(),
            problem: None,
            body: json!({"state": "closed"}),
        };
        assert_eq!(
            first_mismatch(&step, &response, no_capture)
                .unwrap()
                .unwrap(),
            "/status expected 200 observed 500"
        );
        response.status = 200;
        assert_eq!(
            first_mismatch(&step, &response, no_capture)
                .unwrap()
                .unwrap(),
            "/state expected \"open\" observed \"closed\""
        );
        response.body = json!({"state": "open"});
        assert!(first_mismatch(&step, &response, no_capture)
            .unwrap()
            .is_none());
    }

    #[test]
    fn failed_step_carries_the_product_problem_verbatim() {
        let body = r#"{"type":"https://example.invalid/problems/not-in-any-catalog","title":"Odd","status":400,"code":"made.up","traceId":"11111111111111111111111111111111","extension":{"nested":[1,2]}}"#;
        let server = synthetic_server_with_headers(
            vec![(Duration::ZERO, 400, body)],
            "application/problem+json",
            PUBLIC_TRACE_HEADER,
        );
        let root = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(root.path()).unwrap();
        let mut input = polling_input(1000, 50);
        input.scenarios[0].steps[0].poll = None;
        input.scenarios[0].steps[0].expect.status = serde_json::from_value(json!(404)).unwrap();
        let report = run(
            &input,
            &issuer,
            &BTreeMap::from([(Product::Breg, server.url.clone())]),
            &input.scenarios[0],
            PreviewContext::default(),
            || Ok(()),
        )
        .unwrap();
        let value = serde_json::to_value(report).unwrap();
        assert_eq!(
            value["steps"][0]["problem"],
            serde_json::from_str::<Value>(body).unwrap()
        );
        assert!(value["steps"][0].get("failure").is_none());
        server.finish();
    }

    fn problem_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            reqwest::header::CONTENT_TYPE,
            "application/problem+json".parse().unwrap(),
        );
        headers.insert(
            "traceparent",
            "00-11111111111111111111111111111111-2222222222222222-01"
                .parse()
                .unwrap(),
        );
        headers
    }

    #[test]
    fn only_a_problem_document_within_the_budget_is_carried() {
        let headers = problem_headers();
        let body = br#"{"code":"request.invalid","extra":[1]}"#;
        assert_eq!(
            problem_as_received(&headers, body),
            Some(json!({"code": "request.invalid", "extra": [1]}))
        );
        for bytes in [b"{".as_slice(), b"[]", b"null", b""] {
            assert!(problem_as_received(&headers, bytes).is_none());
        }
        let mut oversize = body.to_vec();
        oversize.resize(PROBLEM_LIMIT + 1, b' ');
        assert!(problem_as_received(&headers, &oversize).is_none());
        for value in ["application/json", "text/plain"] {
            let mut other = headers.clone();
            other.insert(reqwest::header::CONTENT_TYPE, value.parse().unwrap());
            assert!(problem_as_received(&other, body).is_none());
        }
        let mut duplicate = headers.clone();
        duplicate.append(
            reqwest::header::CONTENT_TYPE,
            "application/problem+json".parse().unwrap(),
        );
        assert!(problem_as_received(&duplicate, body).is_none());
    }

    const PUBLIC_INVALID: &str = r#"{"type":"https://id.registrystack.org/problems/registry-breg/request/invalid","title":"ignored","detail":"ignored","status":400,"code":"request.invalid","traceId":"11111111111111111111111111111111"}"#;
    const PUBLIC_UNAVAILABLE: &str = r#"{"type":"https://id.registrystack.org/problems/registry-breg/service/unavailable","title":"ignored","detail":"ignored","status":503,"code":"service.unavailable","traceId":"11111111111111111111111111111111"}"#;
    const PUBLIC_TRACE_HEADER: &str =
        "traceparent: 00-11111111111111111111111111111111-2222222222222222-01\r\n";

    #[test]
    fn an_expected_error_passes_and_a_failed_capture_updates_nothing() {
        for expected_status in [400, 404] {
            let server = synthetic_server_with_headers(
                vec![(Duration::ZERO, 400, PUBLIC_INVALID)],
                "application/problem+json",
                PUBLIC_TRACE_HEADER,
            );
            let root = tempfile::tempdir().unwrap();
            let issuer = Issuer::create(root.path()).unwrap();
            let input = polling_input(1000, 50);
            let mut step: Step=serde_json::from_value(json!({"id":"read","product":"breg","as":"reader","method":"GET","path":"/v1/result","expect":{"status":expected_status}})).unwrap();
            step.poll = None;
            step.expect.status = serde_json::from_value(json!(expected_status)).unwrap();
            step.expect.json.clear();
            step.capture.insert(
                "observed".into(),
                Capture::Pointer {
                    pointer: "/code".into(),
                },
            );
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let client = reqwest::Client::builder().no_proxy().build().unwrap();
            let mut sessions = crate::journey_session::JourneySessions::new(None, client.clone());
            let result = execute_step(
                &input,
                &issuer,
                &BTreeMap::from([(Product::Breg, server.url.clone())]),
                &step,
                None,
                None,
                &mut sessions,
                &BTreeMap::new(),
                &client,
                &runtime,
                &|| Ok(()),
                &mut 0,
                &mut 0,
            )
            .unwrap();
            assert_eq!(result.status, 400);
            if expected_status == 400 {
                assert!(result.reason.is_none());
                assert!(result.problem.is_none());
                assert_eq!(
                    result.updates.get("observed"),
                    Some(&json!("request.invalid"))
                );
            } else {
                assert!(result.reason.is_some());
                assert!(result.updates.is_empty());
                assert_eq!(result.problem.unwrap()["code"], "request.invalid");
            }
            assert_eq!(server.finish(), 1);
        }
    }

    #[test]
    fn a_timed_out_poll_keeps_the_last_completed_problem_not_a_late_response() {
        let _lock = POLL_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let server = synthetic_server_with_headers(
            vec![
                (Duration::ZERO, 400, PUBLIC_INVALID),
                (Duration::ZERO, 503, PUBLIC_UNAVAILABLE),
                (Duration::from_millis(1500), 400, PUBLIC_INVALID),
            ],
            "application/problem+json",
            PUBLIC_TRACE_HEADER,
        );
        let root = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(root.path()).unwrap();
        let input = polling_input(1000, 50);
        let report = run(
            &input,
            &issuer,
            &BTreeMap::from([(Product::Breg, server.url.clone())]),
            &input.scenarios[0],
            PreviewContext::default(),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(report.result, "failed");
        assert_eq!(report.steps[0].status, 503);
        let problem = report.steps[0].problem.as_ref().unwrap();
        assert_eq!(problem["code"], "service.unavailable");
        assert_eq!(server.finish(), 3);
    }

    #[test]
    fn a_problem_report_does_not_change_the_transport_response_limit() {
        static BODY: [u8; RESPONSE_LIMIT + 1] = [b'x'; RESPONSE_LIMIT + 1];
        let body = std::str::from_utf8(&BODY).unwrap();
        let server = synthetic_server(vec![(Duration::ZERO, 400, body)]);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let mut transferred = 0;
        let result = runtime.block_on(read_response(
            client.get(format!("{}v1/result", server.url)),
            &mut transferred,
        ));
        assert!(result.is_err());
        assert!(transferred <= RESPONSE_LIMIT);
        assert_eq!(server.finish(), 1);
    }

    #[test]
    fn reasons_are_bounded_and_omitted_when_the_step_passes() {
        assert_eq!(bounded_reason(&"é".repeat(2000)).chars().count(), 512);
        let report = StepReport {
            id: "a".into(),
            status: 200,
            expected_status: 200,
            result: "passed",
            reason: None,
            problem: None,
        };
        let value = serde_json::to_value(&report).unwrap();
        assert!(value.get("reason").is_none());
        assert!(value.get("failure").is_none());
    }

    #[test]
    fn find_capture_requires_one_matching_item() {
        let capture: Capture = serde_json::from_value(json!({
            "type": "find",
            "find": "/items", "where": {"pointer": "/id", "equals": "two"},
            "pointer": "/revision"
        }))
        .unwrap();
        let response = ResponseData {
            status: 200,
            headers: HeaderMap::new(),
            problem: None,
            body: json!({"items": [
                {"id": "one", "revision": 1}, {"id": "two", "revision": 2}
            ]}),
        };
        assert_eq!(
            capture_value(&capture, &response, no_capture).unwrap(),
            json!(2)
        );
    }

    #[test]
    fn expected_status_helpers_keep_the_first_for_reports() {
        let status: ExpectedStatus = serde_json::from_value(json!([202, 200])).unwrap();
        assert_eq!(status.first(), 202);
        assert!(status.contains(200));
        assert_eq!(serde_json::to_value(&status).unwrap(), json!([202, 200]));
    }

    #[test]
    fn checked_session_review_uses_the_25_route_contract_and_authored_actor_route() {
        assert_eq!(source_pair_routes().len(), 25);
        let mut input = polling_input(1000, 50);
        input.plan.products.push(plan::ProductPlan {
            id: None,
            product: Product::Casework,
            project: "casework".into(),
            audience: "urn:dev:casework".to_owned(),
        });
        input.plan.preview = Some(
            serde_json::from_value(json!({
                "page": "/",
                "actors": {"reader": {"casework": {"get": [
                    "/v1/review-tasks",
                    "/v1/review-tasks/{taskId}/context"
                ]}}}
            }))
            .unwrap(),
        );
        input.preview_review_source = Some(super::super::products::PreviewReviewSource {
            action: "review".to_owned(),
            profile: "reader".to_owned(),
            actors: BTreeSet::from(["reader".to_owned()]),
        });
        let step = |path| {
            serde_json::from_value::<Step>(json!({
                "id": "read",
                "product": "casework",
                "as": "reader",
                "method": "GET",
                "path": path,
                "expect": {"status": 200}
            }))
            .unwrap()
        };
        let first = "/v1/review-tasks";
        assert!(!checked_session_review(
            &input,
            &step(first),
            &url::Url::parse(&format!("http://127.0.0.1:4000{first}")).unwrap()
        ));
        input.session_binary = Some(PathBuf::from("registry-session"));
        for path in [
            "/v1/review-tasks",
            "/v1/review-tasks/b2426e46-1dfa-45f5-b63a-a19f1a866999/context",
        ] {
            assert!(checked_session_review(
                &input,
                &step(path),
                &url::Url::parse(&format!("http://127.0.0.1:4000{path}")).unwrap()
            ));
        }
        assert!(!checked_session_review(
            &input,
            &step("/v1/directory/bootstrap"),
            &url::Url::parse("http://127.0.0.1:4000/v1/directory/bootstrap").unwrap()
        ));
        let mut breg = step("/v1/review-tasks");
        breg.product = Product::Breg;
        assert!(!checked_session_review(
            &input,
            &breg,
            &url::Url::parse("http://127.0.0.1:4000/v1/review-tasks").unwrap()
        ));
        let bad_context_id = "/v1/review-tasks/task-1/context";
        assert!(!checked_session_review(
            &input,
            &step(bad_context_id),
            &url::Url::parse(&format!("http://127.0.0.1:4000{bad_context_id}")).unwrap()
        ));
    }

    #[test]
    fn legacy_current_source_uses_the_native_token_pair_not_the_page_credential() {
        let mut input = polling_input(1000, 50);
        input.preview_review_source = Some(super::super::products::PreviewReviewSource {
            action: "review".to_owned(),
            profile: "reader".to_owned(),
            actors: BTreeSet::from(["reader".to_owned()]),
        });
        let step: Step = serde_json::from_value(json!({
            "id": "read",
            "product": "casework",
            "as": "reader",
            "method": "GET",
            "path": "/v1/review-tasks",
            "expect": {"status": 200}
        }))
        .unwrap();
        let credential = PathBuf::from("preview-casework-credential");
        let preview = PreviewAuthorization {
            single: None,
            actors: BTreeMap::from([(
                "reader".to_owned(),
                BTreeMap::from([(Product::Casework.name().to_owned(), credential.clone())]),
            )]),
            services: BTreeMap::new(),
        };

        assert!(preview_review_authorization(&input, &step, Some(&preview)).is_none());
        input.preview_review_source = None;
        assert_eq!(
            preview_review_authorization(&input, &step, Some(&preview)),
            Some(credential.as_path())
        );
    }

    #[test]
    fn legacy_current_source_infers_the_native_source_pair() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .unwrap();
            raw
        });

        let root = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(root.path()).unwrap();
        let mut input = polling_input(1000, 50);
        input.plan.products.push(plan::ProductPlan {
            id: None,
            product: Product::Casework,
            project: "casework".into(),
            audience: "urn:dev:casework".to_owned(),
        });
        input.plan.people.get_mut("reader").unwrap().grants.insert(
            Product::Casework,
            plan::Grant {
                breg_role: None,
                additional_profiles: Vec::new(),
                profile: "staff".to_owned(),
                scopes: vec!["casework:staff".to_owned()],
                claims: serde_json::Map::new(),
            },
        );
        input.plan.preview = Some(
            serde_json::from_value(json!({
                "page": "/",
                "actors": {"reader": {"casework": {"get": ["/v1/review-tasks"]}}}
            }))
            .unwrap(),
        );
        input.preview_review_source = Some(super::super::products::PreviewReviewSource {
            action: "review".to_owned(),
            profile: "reviewer".to_owned(),
            actors: BTreeSet::from(["reader".to_owned()]),
        });
        input
            .casework_principals
            .insert("staff".to_owned(), "sub".to_owned());
        let journey: Journey = serde_json::from_value(json!({
            "id": "legacy-source-pair",
            "steps": [{
                "id": "list",
                "product": "casework",
                "as": "reader",
                "method": "GET",
                "path": "/v1/review-tasks",
                "expect": {"status": 200}
            }]
        }))
        .unwrap();
        let preview = PreviewAuthorization {
            single: None,
            actors: BTreeMap::from([(
                "reader".to_owned(),
                BTreeMap::from([(
                    Product::Casework.name().to_owned(),
                    PathBuf::from("unused-page-credential"),
                )]),
            )]),
            services: BTreeMap::new(),
        };
        let report = run(
            &input,
            &issuer,
            &BTreeMap::from([(Product::Casework, format!("http://{addr}/"))]),
            &journey,
            PreviewContext {
                authorization: Some(&preview),
                ..Default::default()
            },
            || Ok(()),
        )
        .unwrap();
        assert_eq!(report.result, "passed", "{:?}", report.steps[0].reason);

        let raw = captured.join().unwrap().to_ascii_lowercase();
        assert!(
            raw.contains("registry-source-profile: reviewer\r\n"),
            "{raw}"
        );
        assert!(
            raw.contains("registry-source-authorization: bearer "),
            "{raw}"
        );
    }

    #[test]
    fn total_request_work_is_bounded_across_steps() {
        let mut attempts = 0;
        for _ in 0..JOURNEY_ATTEMPT_LIMIT {
            add_attempt(&mut attempts).unwrap();
        }
        assert!(add_attempt(&mut attempts).is_err());
    }

    #[test]
    fn ordinary_casework_step_keeps_native_tokens_when_a_preview_session_is_running() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .unwrap();
            raw
        });

        let root = tempfile::tempdir().unwrap();
        let issuer = Issuer::create(root.path()).unwrap();
        let mut input = polling_input(1000, 50);
        input.plan.products.push(plan::ProductPlan {
            id: None,
            product: Product::Casework,
            project: "casework".into(),
            audience: "urn:dev:casework".to_owned(),
        });
        input.plan.people.get_mut("reader").unwrap().grants.insert(
            Product::Casework,
            plan::Grant {
                breg_role: None,
                additional_profiles: Vec::new(),
                profile: "staff".to_owned(),
                scopes: vec!["casework:staff".to_owned()],
                claims: serde_json::Map::new(),
            },
        );
        input
            .casework_principals
            .insert("staff".to_owned(), "sub".to_owned());
        let journey: Journey = serde_json::from_value(json!({
            "id": "two-token-step",
            "steps": [{
                "id": "list",
                "product": "casework",
                "as": "reader",
                "method": "GET",
                "path": "/v1/review-tasks",
                "headers": {"Registry-Source-Profile": "reviewer"},
                "expect": {"status": 200}
            }]
        }))
        .unwrap();
        let urls = BTreeMap::from([(Product::Casework, format!("http://{addr}/"))]);
        let preview = PreviewAuthorization {
            single: None,
            actors: BTreeMap::new(),
            services: BTreeMap::new(),
        };
        let session = super::super::journey_session::Config {
            gateway_upstream: None,
            public_origin: "http://127.0.0.1:1".to_owned(),
            check_origin: "http://127.0.0.1:2".to_owned(),
            issuer_origin: "http://127.0.0.1:3".to_owned(),
            external: false,
            sign_in_return: "/".to_owned(),
            casework_prefix: "/registry/casework/".to_owned(),
            casework_rewrite: Some("/".to_owned()),
            run_id: input.run_id.clone(),
        };
        let report = run(
            &input,
            &issuer,
            &urls,
            &journey,
            PreviewContext {
                authorization: Some(&preview),
                session: Some(session),
                ..Default::default()
            },
            || Ok(()),
        )
        .unwrap();
        assert_eq!(report.result, "passed", "{:?}", report.steps[0].reason);

        let raw = captured.join().unwrap();
        let request_line = raw.lines().next().unwrap_or("");
        assert!(
            request_line.starts_with("GET /v1/review-tasks?accessProfile=staff HTTP/"),
            "unexpected request line: {request_line}"
        );
        let mut headers = BTreeMap::new();
        for line in raw.lines().skip(1) {
            if let Some((name, value)) = line.split_once(':') {
                headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
            }
        }
        assert!(!headers.contains_key("registry-casework-profile"));
        assert!(!headers.contains_key("registry-review-profile"));
        let decode_aud = |header_name: &str| {
            let value = headers
                .get(header_name)
                .unwrap_or_else(|| panic!("missing header {header_name} in:\n{raw}"));
            let token = value.strip_prefix("Bearer ").unwrap();
            let payload_b64 = token.split('.').nth(1).unwrap();
            let payload: Value =
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload_b64).unwrap()).unwrap();
            payload["aud"].clone()
        };
        assert_eq!(decode_aud("authorization"), json!("urn:dev:casework"));
        assert_eq!(
            decode_aud("registry-source-authorization"),
            json!(input.plan.product(Product::Breg).audience)
        );
        assert_eq!(
            headers.get("registry-source-profile").map(String::as_str),
            Some("reviewer")
        );
        assert_ne!(
            headers["authorization"],
            headers["registry-source-authorization"]
        );
    }
}
