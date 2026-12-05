// SPDX-License-Identifier: Apache-2.0

//! The gateway's part of the session service, generated from the runtime file.
//!
//! The gateway asks the service, on each call to a signed-in route, which
//! bearer token to attach. Which routes run that check, their order, the cookie
//! strip, and the cross-site defence must match the service's own route table,
//! so the Envoy fragments are written from the same file and never by hand.
//! The output is deterministic: a stable order and no timestamps. Generating
//! reads no environment variable and no secret.

use std::{fmt, fs, io, path::Path};

use registry_platform_config::{LoadedRuntimeConfig, PostureReport};
use registry_platform_posture::DeclaredPosture;
use registry_platform_yaml::{Diagnostic, Reader, Report};
use serde_json::Value;

use crate::{
    check::{CHECK_PREFIX, PASS_CHECK_PREFIX, PRODUCTS_PREFIX, REVIEW_CHECK_PREFIX, SOURCE_PREFIX},
    config::{
        clean_prefix, gateway_route_name, read_runtime_file, AddressForm, GatewayAddress,
        ModuleConfig, Route, RuntimeConfig, RuntimeConfigError, UpstreamConfig, FLOW_COOKIE,
        FUNCTIONS_PREFIX, MACHINE_FUNCTIONS_PREFIX, RELEASE_PATH, RUNTIME_KIND, SESSION_COOKIE,
        SESSION_PREFIX,
    },
    sender::shapes::{Shape, SHAPES},
    wire::{
        FunctionProblem, ProblemKind, ANSWER_MARKER_HEADER, ANSWER_MARKER_VALUE, CALL_HEADERS,
        CALL_HEADER_PREFIX, CALL_ID_HEADER, CARRIER_STATUS, CHECK_REQUEST_HEADERS,
        PASS_CHECK_REQUEST_HEADERS, SESSION_STATUS_HEADER, SOURCE_AUTHORIZATION_HEADER,
        TRACEPARENT_HEADER,
    },
};

/// Why the fragments were not written or did not match.
#[derive(Debug)]
pub enum GatewayError {
    /// The runtime file was refused or could not be read.
    Config(RuntimeConfigError),
    /// The runtime file has no `gateway` block.
    NoGatewayBlock,
    /// The runtime file cannot be rendered as fragments: one finding each.
    Refused(Vec<String>),
    /// A generated file could not be read or written.
    Io { path: String, kind: io::ErrorKind },
    /// The named files differ from what the runtime file generates.
    Differs(Vec<&'static str>),
    /// An assembled configuration does not meet the gateway's rules: one
    /// finding each.
    Assembled(Vec<String>),
    /// The assembled document could not be parsed.
    AssembledSyntax(Report),
    /// A member needed for gateway verification was deferred.
    Deferred(Vec<Diagnostic>),
}

impl fmt::Display for GatewayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => write!(formatter, "{error}"),
            Self::NoGatewayBlock => formatter.write_str(
                "the runtime configuration has no gateway block, which the gateway fragments need",
            ),
            Self::Refused(findings) => write!(
                formatter,
                "the runtime configuration cannot be rendered as gateway fragments:\n{}",
                findings.join("\n")
            ),
            Self::Io { path, kind } => write!(formatter, "{path}: {kind}"),
            Self::Differs(names) => write!(
                formatter,
                "the generated files differ from the runtime configuration: {}",
                names.join(", ")
            ),
            Self::AssembledSyntax(report) => write!(
                formatter,
                "the assembled configuration is refused:\n{}",
                report.render_human()
            ),
            Self::Deferred(findings) => write!(
                formatter,
                "the runtime configuration cannot be rendered as gateway fragments:\n{}",
                findings.iter().map(|finding| format!(
                    "{} holds a ${{NAME}} expression, which the gateway fragments never resolve: write the value out",
                    finding.path
                )).collect::<Vec<_>>().join("\n")
            ),
            Self::Assembled(findings) => write!(
                formatter,
                "the assembled configuration is refused:\n{}",
                findings.join("\n")
            ),
        }
    }
}

impl std::error::Error for GatewayError {}

/// The public routes the service serves itself, each matched exactly.
pub const PUBLIC_PATHS: [&str; 5] = [
    "/session/sign-in",
    "/session/callback",
    "/session/sign-out",
    "/session/me",
    "/session/signed-out",
];

/// The check's answer headers the gateway passes on to the browser.
pub const CHECK_CLIENT_HEADERS: [&str; 4] =
    ["content-type", "cache-control", "location", "retry-after"];

/// The header the check's allow answer fills in with the bearer token.
pub const AUTHORIZATION_HEADER: &str = "authorization";

/// The header that carries the session cookie.
const COOKIE_HEADER: &str = "cookie";

/// The clusters that reach the service's two listeners.
pub(crate) const PUBLIC_CLUSTER: &str = "registry-session-public";
pub(crate) const CHECK_CLUSTER: &str = "registry-session-check";
/// The cluster that reaches the sender listener, generated only with a source
/// pair. It receives the session cookie, so only the generated sender routes
/// may name it.
pub(crate) const SENDER_CLUSTER: &str = "registry-session-sender";

/// The cluster that reaches the pass listener, generated only with a
/// function. It answers a live call pass with a person's token, so only the
/// generated internal listener may name it.
pub(crate) const PASS_CLUSTER: &str = "registry-session-pass";

/// The cluster that reaches the function host, generated only with a
/// function. The host takes the call headers as the check set them, so only
/// the generated function routes may name it.
pub(crate) const FUNCTIONS_CLUSTER: &str = "registry-session-functions";

/// The name of the generated internal listener, its route configuration and
/// its virtual host, and the prefix of its routes' names.
pub(crate) const INTERNAL_LISTENER: &str = "registry-session.internal";
pub(crate) const REVIEW_LISTENER: &str = "registry-session.review";
pub(crate) const REVIEW_CLUSTER: &str = "registry-session-review";
pub(crate) const MACHINE_CLUSTER: &str = "registry-session-machine";

/// The name of the generated route that sends a path under the functions'
/// prefix that no function holds to the check.
pub(crate) const UNKNOWN_FUNCTION_ROUTE: &str = "registry-session.unknown-function";

/// The prefix of the generated sender routes' names, before the shape's
/// operation.
const SENDER_ROUTE_PREFIX: &str = "registry-session.sender.";

/// The Envoy runtime key that bounds the compiled size of an RE2 pattern, and
/// the bound the sender routes need. The identifier pattern alone compiles to
/// about 70 instructions, so a sender route's pattern exceeds Envoy's default
/// limit of 100 for any but the shortest prefix, and Envoy then refuses the
/// whole configuration. A literal byte compiles to one instruction and the
/// prefix holds at most 256 bytes, so this bound admits the longest prefix
/// the loader accepts.
const REGEX_SIZE_KEY: &str = "re2.max_program_size.error_level";
const REGEX_PROGRAM_SIZE: u32 = 1024;

/// An identifier segment as an Envoy (RE2) pattern: a UUID in lower-case
/// hyphenated form, the only spelling `identifier_segment` admits.
const IDENTIFIER_PATTERN: &str = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

/// The names of the filters the service adds to the host's chain. Every
/// per-route switch is keyed by these names, never by a filter's type name: a
/// host chain may hold several filters of one type.
const CSRF_FILTER: &str = "registry-session.csrf";
const SOURCE_STRIP_FILTER: &str = "registry-session.strip-source-authorization";
const CHECK_FILTER: &str = "registry-session.check";
const STRIP_FILTER: &str = "registry-session.strip-cookies";
const PASS_FILTER: &str = "registry-session.pass";
const MACHINE_FILTER: &str = "registry-session.machine";

/// The prefix of the names of the routes the service generates, and of its
/// filters. A host's own route or filter never carries it.
const OWN_PREFIX: &str = "registry-session.";

/// The runtime key the local reply mappers' status filters name. Assembled
/// verification refuses a runtime layer that could set it, so each filter
/// compares with its own default status.
const LOCAL_REPLY_RUNTIME_KEY: &str = "registry-session.local-reply.status";

const FILTER_CONFIG_TYPE: &str = "type.googleapis.com/envoy.config.route.v3.FilterConfig";

/// One generated file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeneratedFile {
    pub name: &'static str,
    pub content: String,
}

/// What `gateway envoy` does with the generated files.
#[derive(Clone, Copy, Debug)]
pub enum Mode<'a> {
    /// Write the files into the directory.
    Write(&'a Path),
    /// Compare the files with the ones in the directory.
    Check(&'a Path),
}

/// The fragments for `config`.
///
/// Every guarded route, and the `/session/` catch-all, removes the answer
/// marker from its upstream answer, so a product cannot pass its own answer
/// off as the service's. A removal made higher, on the virtual host or the
/// route configuration, would strip the public routes too and cannot be opted
/// out of, so the host's own routes get theirs when the recipe assembles the
/// configuration, and [`verify_assembled`] checks it.
pub fn generate(config: &RuntimeConfig) -> Result<Vec<GeneratedFile>, GatewayError> {
    let gateway = config
        .gateway
        .as_ref()
        .ok_or(GatewayError::NoGatewayBlock)?;
    if config.gateway_authority().is_none() {
        return Err(GatewayError::NoGatewayBlock);
    }
    let guarded = guarded_routes(config)?;
    let sender = sender(config, &guarded)?;
    let internal = internal(config)?;
    let review = Review::from_config(config)?;
    let mut files = vec![
        GeneratedFile {
            name: "http-filters.yaml",
            content: http_filters(
                gateway.check_timeout_milliseconds.get(),
                internal.is_some(),
                review.is_some(),
                config.has_machine_door(),
            ),
        },
        GeneratedFile {
            name: "routes.yaml",
            content: routes(config, &guarded, sender.as_ref()),
        },
        GeneratedFile {
            name: "clusters.yaml",
            content: clusters(config, sender.as_ref(), internal.as_ref(), review.as_ref()),
        },
        GeneratedFile {
            name: "local-reply.yaml",
            content: local_reply(
                sender.as_ref(),
                internal.is_some(),
                config.has_machine_door(),
            ),
        },
    ];
    if sender.is_some() {
        files.push(GeneratedFile {
            name: "runtime-layer.yaml",
            content: runtime_layer(),
        });
    }
    if let Some(internal) = &internal {
        files.push(GeneratedFile {
            name: "access-log.yaml",
            content: public_access_log(config.has_machine_door()),
        });
        files.push(GeneratedFile {
            name: "internal-listener.yaml",
            content: internal_listener(internal, gateway.check_timeout_milliseconds.get()),
        });
    }
    if let Some(review) = &review {
        files.push(GeneratedFile {
            name: "review-listener.yaml",
            content: review_listener(review, gateway.check_timeout_milliseconds.get()),
        });
    }
    Ok(files)
}

/// The static runtime layer the sender routes need: without it Envoy refuses
/// to load their path patterns, so a host that leaves it out fails to start
/// rather than routing differently.
fn runtime_layer() -> String {
    let mut out = header(
        "static runtime layer, to add to the host's bootstrap layered_runtime after its \
         other layers: the sender routes' path patterns compile larger than Envoy's default \
         limit on a regular expression",
    );
    out.push_str(&format!(
        "name: {}\nstatic_layer:\n  {}: {REGEX_PROGRAM_SIZE}\n",
        quoted(OWN_PREFIX.trim_end_matches('.')),
        quoted(REGEX_SIZE_KEY),
    ));
    out
}

/// Load the runtime file for the gateway commands. The output must not depend
/// on the environment they run in, so no `${NAME}` expression is filled in and
/// a member the fragments are written from may not hold one. No secret is
/// read: the file's secret references are checked by syntax only.
fn load_for_gateway(
    runtime_config: &Path,
    posture: DeclaredPosture,
) -> Result<LoadedRuntimeConfig<RuntimeConfig>, GatewayError> {
    load_gateway_config(runtime_config, posture, false, false)
}

/// Load the runtime file for a gateway command, as [`load_for_gateway`].
/// With `listeners`, the Session listeners' addresses must be written out
/// too: a check that compares cluster endpoints with them would otherwise
/// read the offline stand-ins. With `checked_routes`, so must the listeners,
/// the issuer and the sign-in bindings.
fn load_gateway_config(
    runtime_config: &Path,
    posture: DeclaredPosture,
    checked_routes: bool,
    listeners: bool,
) -> Result<LoadedRuntimeConfig<RuntimeConfig>, GatewayError> {
    let (mut file, check) = read_runtime_file(runtime_config, false, posture);
    let Some(loaded) = file.loaded.take() else {
        return Err(GatewayError::Config(RuntimeConfigError {
            diagnostics: check.diagnostics,
            unavailable: check.unavailable,
        }));
    };
    let mut unresolved = Vec::new();
    let mut require = |pointer: &str, deferred| {
        if deferred {
            unresolved.push(file.error_at(
                RUNTIME_KIND,
                "config.substitution-not-allowed",
                pointer,
                "this gateway member holds a deferred expression",
                "Write the value out literally.",
            ));
        }
    };
    require("/publicOrigin", file.defers("/publicOrigin"));
    require("/gateway", file.defers_within("/gateway"));
    // The internal listener's routes and the function routes are written
    // from the functions block.
    require("/functions", file.defers_within("/functions"));
    if checked_routes || listeners {
        for pointer in [
            "/listener",
            "/checkListener",
            "/senderListener",
            "/passCheckListener",
        ] {
            require(pointer, file.defers_within(pointer));
        }
    }
    if checked_routes {
        for pointer in ["/issuer", "/signIns"] {
            require(pointer, file.defers_within(pointer));
        }
    }
    for (list, count) in [
        ("modules", loaded.config.modules.len()),
        ("pages", loaded.config.pages.len()),
    ] {
        let pointer = format!("/{list}");
        if file.defers(&pointer) {
            require(&pointer, true);
            continue;
        }
        for index in 0..count {
            if checked_routes {
                let field = if list == "modules" {
                    "signIns"
                } else {
                    "signIn"
                };
                let binding = format!("/{list}/{index}/{field}");
                require(&binding, file.defers_within(&binding));
            }
            for field in ["id", "prefix", "upstream", "product"] {
                let pointer = format!("/{list}/{index}/{field}");
                require(
                    &pointer,
                    if field == "upstream" {
                        file.defers_within(&pointer)
                    } else {
                        file.defers(&pointer)
                    },
                );
            }
            // The sender routes' timeout and the sender cluster's bounds are
            // written from these two.
            if list == "modules" {
                for field in ["deadlineSeconds", "maximumConcurrentSends"] {
                    let pointer = format!("/modules/{index}/sourcePair/{field}");
                    require(&pointer, file.defers(&pointer));
                }
            }
        }
    }
    if unresolved.is_empty() {
        Ok(loaded)
    } else {
        Err(GatewayError::Deferred(unresolved))
    }
}

/// Load the runtime file and write or compare its fragments.
pub fn run_envoy(
    runtime_config: &Path,
    mode: Mode<'_>,
    posture: DeclaredPosture,
) -> Result<PostureReport, GatewayError> {
    let loaded = load_for_gateway(runtime_config, posture)?;
    let files = generate(&loaded.config)?;
    match mode {
        Mode::Write(directory) => {
            fs::create_dir_all(directory).map_err(|error| io_error(directory, &error))?;
            for file in &files {
                let path = directory.join(file.name);
                fs::write(&path, &file.content).map_err(|error| io_error(&path, &error))?;
            }
        }
        Mode::Check(directory) => {
            let mut differing = Vec::new();
            for file in &files {
                let path = directory.join(file.name);
                match fs::read_to_string(&path) {
                    Ok(existing) if existing == file.content => {}
                    Ok(_) => differing.push(file.name),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        differing.push(file.name);
                    }
                    Err(error) => return Err(io_error(&path, &error)),
                }
            }
            if !differing.is_empty() {
                return Err(GatewayError::Differs(differing));
            }
        }
    }
    Ok(loaded.posture)
}

fn io_error(path: &Path, error: &io::Error) -> GatewayError {
    GatewayError::Io {
        path: path.display().to_string(),
        kind: error.kind(),
    }
}

/// A scalar as a double-quoted YAML string.
fn quoted(text: &str) -> String {
    serde_json::to_string(text).expect("a string serializes")
}

/// A duration as Envoy's protobuf JSON form: seconds with an optional
/// fraction.
fn duration_milliseconds(milliseconds: u64) -> String {
    let (seconds, fraction) = (milliseconds / 1000, milliseconds % 1000);
    if fraction == 0 {
        return format!("{seconds}s");
    }
    let fraction = format!("{fraction:03}");
    format!("{seconds}.{}s", fraction.trim_end_matches('0'))
}

fn header(kind: &str) -> String {
    format!(
        "# Generated by `registry-session gateway envoy` from the runtime configuration.\n\
         # Do not edit: regenerate it. This is the {kind}.\n"
    )
}

/// Cookie names reserved by the service, including legacy loopback names.
fn own_cookies() -> [&'static str; 4] {
    [
        SESSION_COOKIE,
        "registry-session",
        FLOW_COOKIE,
        "registry-signin",
    ]
}

/// The strip's Lua after the table of the service's cookies.
///
/// On the request it removes the service's cookies from `cookie`, so no
/// upstream sees them. On the answer it removes each `set-cookie` that names
/// one, so no upstream can set, replace or clear them: only the service's own
/// routes, which switch the strip off, may. The cookie name is matched in one
/// linear pass. A lazy pattern anchored at
/// the end of the string backtracks quadratically over a long run of spaces,
/// and one request can carry tens of thousands. Pairs are split on `,` as well
/// as `;`: Envoy joins repeated `cookie` fields with `,`, and a cookie value
/// cannot hold one.
const LUA_BODY: &str = r#"
-- Removes the service's own cookies from the request and keeps the rest.
local function strip_cookies(handle)
  local headers = handle:headers()
  local cookie = headers:get("cookie")
  if cookie == nil then
    return
  end
  local kept = {}
  for pair in string.gmatch(cookie, "[^;,]+") do
    local first = string.find(pair, "%S")
    if first ~= nil then
      local name = string.match(pair, "^%s*([^=]*)")
      if not own_cookies[string.lower(name)] then
        local last = #pair
        while string.find(string.sub(pair, last, last), "%s") do
          last = last - 1
        end
        table.insert(kept, string.sub(pair, first, last))
      end
    end
  end
  if #kept == 0 then
    headers:remove("cookie")
  else
    headers:replace("cookie", table.concat(kept, "; "))
  end
end

-- The name a set-cookie value sets: the text before its first "=", without
-- the white space around it.
local function cookie_name(value)
  local name = string.match(value, "^%s*([^=]*)")
  local last = #name
  while last > 0 and string.find(string.sub(name, last, last), "%s") do
    last = last - 1
  end
  return string.sub(name, 1, last)
end

-- Removes every set-cookie that names one of the service's cookies from the
-- answer and keeps the rest, in order.
local function strip_set_cookies(handle)
  local headers = handle:headers()
  local kept = {}
  local dropped = false
  for name, value in pairs(headers) do
    if string.lower(name) == "set-cookie" then
      if own_cookies[string.lower(cookie_name(value))] then
        dropped = true
      else
        table.insert(kept, value)
      end
    end
  end
  if dropped then
    headers:remove("set-cookie")
    for _, value in ipairs(kept) do
      headers:add("set-cookie", value)
    end
  end
end
"#;

/// The strip's entry points without functions.
const LUA_ENTRY: &str = r#"
function envoy_on_request(handle)
  strip_cookies(handle)
end

function envoy_on_response(handle)
  strip_set_cookies(handle)
end
"#;

/// The strip's entry points with functions. The strip runs after the check,
/// so the only call id the request holds is the one the check set: it is kept
/// in the stream's metadata for the head filter to put on the answer.
const LUA_CALL_ENTRY: &str = r#"
function envoy_on_request(handle)
  local id = handle:headers():get(call_id_header)
  if id ~= nil then
    handle:streamInfo():dynamicMetadata():set(call_namespace, "id", id)
  end
  strip_cookies(handle)
end

function envoy_on_response(handle)
  strip_set_cookies(handle)
end
"#;

/// The stream metadata namespace that holds a function call's id between the
/// strip, after the check, and the head filter, which writes the answer last.
pub(super) const CALL_NAMESPACE: &str = "registry-session.call";

/// The stream metadata namespace that holds what the access log writes and
/// only the head filter knows: the route value, the call id and the check's
/// status. It is apart from [`CALL_NAMESPACE`], whose presence tells the head
/// filter the check allowed a function call.
pub(super) const LOG_NAMESPACE: &str = "registry-session.log";

/// The stream metadata namespace where Envoy's check filter keeps the
/// headers of the check's allow that `dynamic_metadata_from_headers` names:
/// on the internal listener, the pass door's `traceparent`.
pub(super) const CHECK_METADATA_NAMESPACE: &str = "envoy.filters.http.ext_authz";

/// The Lua pattern that takes the public door's prefix off a function path:
/// `/api/functions`, so the route value keeps the function's id, which the
/// access log names nowhere else. It matches no other path, whose route
/// value is then the whole path's.
pub(super) const PUBLIC_DOOR_PATTERN: &str = "^/api/functions(/.*)$";
const MACHINE_DOOR_PATTERN: &str = "^/api/machine/functions(/.*)$";

/// The Lua pattern that takes the internal door's prefix off a product path:
/// `/products/<product>`, so the route value is the product's own path. The
/// access log names the product's module apart.
pub(super) const INTERNAL_DOOR_PATTERN: &str = "^/products/[^/]+(.*)$";

fn lua_source(functions: bool) -> String {
    let cookies = own_cookies()
        .iter()
        .map(|name| format!("  [{}] = true,\n", quoted(&name.to_ascii_lowercase())))
        .collect::<String>();
    if functions {
        format!(
            "local own_cookies = {{\n{cookies}}}\nlocal call_id_header = {}\n\
             local call_namespace = {}\n{LUA_BODY}{LUA_CALL_ENTRY}",
            quoted(CALL_ID_HEADER),
            quoted(CALL_NAMESPACE)
        )
    } else {
        format!("local own_cookies = {{\n{cookies}}}\n{LUA_BODY}{LUA_ENTRY}")
    }
}

/// The head filter's Lua with functions: it removes the source authorization
/// and every call header, both ways, so only the check sets a call header.
/// An answer then leaves with one call id at most: the one the check gave the
/// call, which the strip after the check kept in the stream's metadata, or
/// the one on the service's own refusal. The service's answers are the only
/// ones that still carry the marker here: every generated route removes it
/// from an upstream's answer.
const CALL_STRIP_LUA: &str = r#"-- Removes the source authorization and every call header.
local function strip(headers)
  local found = {}
  for name, _ in pairs(headers) do
    local lower = string.lower(name)
    if string.sub(lower, 1, #call_prefix) == call_prefix then
      table.insert(found, name)
    end
  end
  for _, name in ipairs(found) do
    headers:remove(name)
  end
  headers:remove(source_header)
end
-- A call id as the service writes it: 32 lower-case hex.
local function well_formed(id)
  return id ~= nil and #id == 32 and string.find(id, "^[0-9a-f]+$") ~= nil
end
-- Whether a path segment is a route word, as the service's route_value
-- reads one: empty, or lower-case letters and hyphens and at most 40 bytes,
-- or "v" and digits.
local function route_word(segment)
  if #segment <= 40 and string.find(segment, "^[a-z%-]*$") ~= nil then
    return true
  end
  return string.find(segment, "^v[0-9]+$") ~= nil
end
-- The route value of a path without its query: every segment that is not a
-- route word becomes {id}.
local function route_value(path)
  local parts = {}
  for segment in string.gmatch(path .. "/", "([^/]*)/") do
    if route_word(segment) then
      table.insert(parts, segment)
    else
      table.insert(parts, "{id}")
    end
  end
  return table.concat(parts, "/")
end
-- The call id in the trace context the pass door set, if any.
local function checked_trace_id(check)
  if check == nil or check["traceparent"] == nil then
    return nil
  end
  return string.match(check["traceparent"], "^00%-([0-9a-f]+)%-[0-9a-f]+%-[0-9a-f][0-9a-f]$")
end
function envoy_on_request(handle)
  local headers = handle:headers()
  local path = headers:get(":path")
  if path ~= nil then
    path = string.match(path, "^[^?]*")
    local rest = after_door(path)
    if rest == "" then
      rest = "/"
    end
    handle:streamInfo():dynamicMetadata():set(log_namespace, "route", route_value(rest))
  end
  strip(headers)
end
function envoy_on_response(handle)
  local headers = handle:headers()
  local metadata = handle:streamInfo():dynamicMetadata()
  -- The check's carried status, which the first mapper has given back.
  headers:remove(session_status_header)
  local marked = headers:get(answer_marker) ~= nil
  local id = nil
  local call = metadata:get(call_namespace)
  if call ~= nil then
    id = call["id"]
  elseif marked then
    id = headers:get(call_id_header)
  end
  strip(headers)
  if well_formed(id) then
    headers:add(call_id_header, id)
  else
    id = checked_trace_id(metadata:get(check_namespace))
  end
  if well_formed(id) then
    metadata:set(log_namespace, "callId", id)
  end
  if marked then
    local status = tonumber(headers:get(":status") or "")
    if status ~= nil then
      metadata:set(log_namespace, "checkStatus", status)
    end
  end
end
"#;

/// The head filter's Lua with functions, for the listener whose door's
/// prefix `door_pattern` takes off a path.
fn call_strip_source(door_pattern: &str, machine: bool) -> String {
    let machine_match = if machine {
        format!(" or string.match(path, {})", quoted(MACHINE_DOOR_PATTERN))
    } else {
        String::new()
    };
    format!(
        "local call_prefix = {}\nlocal source_header = {}\nlocal call_id_header = {}\n\
         local answer_marker = {}\nlocal session_status_header = {}\nlocal call_namespace = {}\n\
         local log_namespace = {}\nlocal check_namespace = {}\nlocal door_pattern = {}\n\
         local function after_door(path)\n  return string.match(path, door_pattern){machine_match} or path\nend\n\
         {CALL_STRIP_LUA}",
        quoted(CALL_HEADER_PREFIX),
        quoted(SOURCE_AUTHORIZATION_HEADER),
        quoted(CALL_ID_HEADER),
        quoted(ANSWER_MARKER_HEADER),
        quoted(SESSION_STATUS_HEADER),
        quoted(CALL_NAMESPACE),
        quoted(LOG_NAMESPACE),
        quoted(CHECK_METADATA_NAMESPACE),
        quoted(door_pattern)
    )
}

/// The head filter: it removes the source authorization both ways, with
/// functions every call header too, on the listener whose door's prefix
/// `door_pattern` takes off a path, and the check's carried status from every
/// answer.
fn head_filter(out: &mut String, door_pattern: Option<&str>, machine: bool) {
    out.push_str(&format!(
        "- name: {}\n\
         \x20 typed_config:\n\
         \x20   \"@type\": type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua\n\
         \x20   clear_route_cache: false\n\
         \x20   default_source_code:\n\
         \x20     inline_string: |\n",
        quoted(SOURCE_STRIP_FILTER)
    ));
    if let Some(door_pattern) = door_pattern {
        lua_lines(out, &call_strip_source(door_pattern, machine));
    } else {
        out.push_str(&format!(
            "\x20       function envoy_on_request(handle)\n\
             \x20         handle:headers():remove({source_header})\n\
             \x20       end\n\
             \x20       function envoy_on_response(handle)\n\
             \x20         handle:headers():remove({source_header})\n\
             \x20         handle:headers():remove({session_status_header})\n\
             \x20       end\n",
            source_header = quoted(SOURCE_AUTHORIZATION_HEADER),
            session_status_header = quoted(SESSION_STATUS_HEADER),
        ));
    }
}

fn lua_lines(out: &mut String, source: &str) {
    for line in source.lines() {
        if line.is_empty() {
            out.push('\n');
        } else {
            out.push_str(&format!("        {line}\n"));
        }
    }
}

fn http_filters(
    check_timeout_milliseconds: u64,
    functions: bool,
    review: bool,
    machine: bool,
) -> String {
    let mut out = header(
        "HTTP filters, to splice at the head of the host's chain, in this order, ahead of the \
         host's own filters and its router",
    );
    head_filter(
        &mut out,
        (functions || review).then_some(PUBLIC_DOOR_PATTERN),
        machine,
    );
    out.push_str(&format!(
        "- name: {csrf}\n\
         \x20 disabled: true\n\
         \x20 typed_config:\n\
         \x20   \"@type\": type.googleapis.com/envoy.extensions.filters.http.csrf.v3.CsrfPolicy\n\
         \x20   filter_enabled:\n\
         \x20     default_value:\n\
         \x20       numerator: 100\n\
         \x20       denominator: HUNDRED\n\
         - name: {check}\n\
         \x20 disabled: true\n\
         \x20 typed_config:\n\
         \x20   \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz\n\
         \x20   failure_mode_allow: false\n\
         \x20   status_on_error:\n\
         \x20     code: ServiceUnavailable\n\
         \x20   http_service:\n\
         \x20     server_uri:\n\
         \x20       uri: {uri}\n\
         \x20       cluster: {cluster}\n\
         \x20       timeout: {timeout}\n\
         \x20     path_prefix: {prefix}\n\
         \x20     authorization_response:\n\
         \x20       allowed_upstream_headers:\n\
         \x20         patterns:\n\
         \x20           - exact: {authorization}\n",
        csrf = quoted(CSRF_FILTER),
        check = quoted(CHECK_FILTER),
        uri = quoted(&format!("http://{CHECK_CLUSTER}")),
        cluster = quoted(CHECK_CLUSTER),
        timeout = quoted(&duration_milliseconds(check_timeout_milliseconds)),
        prefix = quoted(CHECK_PREFIX),
        authorization = quoted(AUTHORIZATION_HEADER),
    ));
    if functions {
        // A function call's allow carries these in place of a bearer; Envoy
        // overwrites any the request held.
        for name in CALL_HEADERS {
            out.push_str(&format!("            - exact: {}\n", quoted(name)));
        }
    }
    out.push_str("        allowed_client_headers:\n          patterns:\n");
    // A refused function call carries its id to the browser. A carried 5xx
    // carries its real status, for the first local reply mapper.
    let call_id = functions.then_some(CALL_ID_HEADER);
    for name in CHECK_CLIENT_HEADERS
        .iter()
        .copied()
        .chain([ANSWER_MARKER_HEADER, SESSION_STATUS_HEADER])
        .chain(call_id)
    {
        out.push_str(&format!("            - exact: {}\n", quoted(name)));
    }
    out.push_str("    allowed_headers:\n      patterns:\n");
    for name in CHECK_REQUEST_HEADERS {
        out.push_str(&format!("        - exact: {}\n", quoted(name)));
    }
    // Envoy forwards `authorization` to an HTTP authorization service
    // whatever `allowed_headers` lists; the check reads no bearer.
    out.push_str(&format!(
        "    disallowed_headers:\n      patterns:\n        - exact: {}\n",
        quoted(AUTHORIZATION_HEADER)
    ));
    if machine {
        machine_filter(&mut out, check_timeout_milliseconds);
    }
    out.push_str(&format!(
        "- name: {}\n\
         \x20 typed_config:\n\
         \x20   \"@type\": type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua\n\
         \x20   clear_route_cache: false\n\
         \x20   default_source_code:\n\
         \x20     inline_string: |\n",
        quoted(STRIP_FILTER)
    ));
    lua_lines(&mut out, &lua_source(functions));
    out
}

fn machine_filter(out: &mut String, timeout: u64) {
    use crate::wire::{CALL_RUN_HEADERS, IDEMPOTENCY_KEY_HEADER, RUN_HEADERS};
    out.push_str(&format!(
        "- name: {name}\n  disabled: true\n  typed_config:\n    \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz\n    failure_mode_allow: false\n    status_on_error:\n      code: ServiceUnavailable\n    http_service:\n      server_uri:\n        uri: {uri}\n        cluster: {cluster}\n        timeout: {timeout}\n      path_prefix: {prefix}\n      authorization_response:\n        allowed_upstream_headers:\n          patterns:\n",
        name = quoted(MACHINE_FILTER),
        uri = quoted(&format!("http://{MACHINE_CLUSTER}")),
        cluster = quoted(MACHINE_CLUSTER),
        timeout = quoted(&duration_milliseconds(timeout)),
        prefix = quoted(crate::check::machine_door::MACHINE_CHECK_PREFIX),
    ));
    for name in CALL_HEADERS.into_iter().chain(CALL_RUN_HEADERS) {
        out.push_str(&format!("            - exact: {}\n", quoted(name)));
    }
    out.push_str("        allowed_client_headers:\n          patterns:\n");
    for name in [
        "content-type",
        "cache-control",
        "retry-after",
        "www-authenticate",
        ANSWER_MARKER_HEADER,
        SESSION_STATUS_HEADER,
        CALL_ID_HEADER,
    ] {
        out.push_str(&format!("            - exact: {}\n", quoted(name)));
    }
    out.push_str("    allowed_headers:\n      patterns:\n");
    for name in [AUTHORIZATION_HEADER, IDEMPOTENCY_KEY_HEADER]
        .into_iter()
        .chain(RUN_HEADERS)
    {
        out.push_str(&format!("        - exact: {}\n", quoted(name)));
    }
    out.push_str("    disallowed_headers:\n      patterns:\n        - exact: \"cookie\"\n");
}

/// What a guarded route leads to.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Guarded {
    /// A module: the check attaches the person's token.
    Module,
    /// A page: the check attaches nothing.
    Page,
    /// A service function: the check attaches a call pass and no token.
    Function,
    /// Function reached by a bearer on the separate machine check.
    Machine,
    /// A path under the functions' prefix that no function holds: the check
    /// answers it, 404 `session.not-found`, so the route's own action, a
    /// direct 404, is never reached.
    UnknownFunction,
    UnknownMachine,
}

impl Guarded {
    fn is_machine(self) -> bool {
        matches!(self, Self::Machine | Self::UnknownMachine)
    }
}

/// A route to a host cluster: a module, a page or a function.
struct GuardedRoute<'a> {
    name: String,
    prefix: String,
    kind: Guarded,
    cluster: &'a str,
    prefix_rewrite: Option<&'a str>,
    timeout_seconds: u32,
    keep_host_filters: Vec<&'a str>,
    /// Whether the route is the module that carries the source pair: the
    /// sender routes go just before it.
    source_pair: bool,
    /// On the internal listener, the module a product route reaches, which
    /// the access log names.
    log_module: Option<&'a str>,
}

impl<'a> GuardedRoute<'a> {
    fn upstream(
        name: String,
        prefix: String,
        kind: Guarded,
        upstream: &'a UpstreamConfig,
        source_pair: bool,
    ) -> Self {
        Self {
            name,
            prefix,
            kind,
            cluster: upstream.cluster.as_str(),
            prefix_rewrite: upstream
                .prefix_rewrite
                .as_ref()
                .map(|rewrite| rewrite.as_str()),
            timeout_seconds: upstream.timeout_seconds.get(),
            keep_host_filters: upstream
                .keep_host_filters
                .iter()
                .map(|filter| filter.as_str())
                .collect(),
            source_pair,
            log_module: None,
        }
    }
}

/// The guarded routes in the order the service resolves them: the longest
/// prefix first across modules, pages and functions, equal lengths by prefix.
/// A prefix outside the path grammar the service accepts, or a name two routes
/// would share, is refused.
fn guarded_routes(config: &RuntimeConfig) -> Result<Vec<GuardedRoute<'_>>, GatewayError> {
    let modules = config.modules.iter().filter_map(|module| {
        Some(GuardedRoute::upstream(
            gateway_route_name(Route::Module(module)),
            module.prefix.clone(),
            Guarded::Module,
            module.upstream.as_ref()?,
            module.source_pair.is_some(),
        ))
    });
    let pages = config.pages.iter().filter_map(|page| {
        Some(GuardedRoute::upstream(
            gateway_route_name(Route::Page(page)),
            page.prefix.clone(),
            Guarded::Page,
            page.upstream.as_ref()?,
            false,
        ))
    });
    // Every function reaches the one function host at its public path, with
    // every host filter off.
    let functions = config.functions().iter().map(|function| GuardedRoute {
        name: gateway_route_name(Route::Function(function)),
        prefix: function.prefix(),
        kind: Guarded::Function,
        cluster: FUNCTIONS_CLUSTER,
        prefix_rewrite: None,
        timeout_seconds: function.timeout_seconds.get(),
        keep_host_filters: Vec::new(),
        source_pair: false,
        log_module: None,
    });
    // With a function, nothing else may hold the functions' prefix, so the
    // rest of it goes to the check, after every longer function route. A
    // shorter page or host route, such as one at `/`, never takes it.
    let unknown = (!config.functions().is_empty()).then(|| GuardedRoute {
        name: UNKNOWN_FUNCTION_ROUTE.to_owned(),
        prefix: FUNCTIONS_PREFIX.to_owned(),
        kind: Guarded::UnknownFunction,
        cluster: "",
        prefix_rewrite: None,
        timeout_seconds: 0,
        keep_host_filters: Vec::new(),
        source_pair: false,
        log_module: None,
    });
    let machine = config
        .functions()
        .iter()
        .filter(|function| function.has_machine_caller())
        .map(|function| GuardedRoute {
            name: format!("machine-function-{}", function.id.as_str()),
            prefix: format!("{MACHINE_FUNCTIONS_PREFIX}{}", function.id.as_str()),
            kind: Guarded::Machine,
            cluster: FUNCTIONS_CLUSTER,
            prefix_rewrite: Some(function.prefix.as_str()),
            timeout_seconds: function.timeout_seconds.get(),
            keep_host_filters: Vec::new(),
            source_pair: false,
            log_module: None,
        });
    let unknown_machine = config.has_machine_door().then(|| GuardedRoute {
        name: "registry-session.unknown-machine-function".to_owned(),
        prefix: MACHINE_FUNCTIONS_PREFIX.to_owned(),
        kind: Guarded::UnknownMachine,
        cluster: "",
        prefix_rewrite: None,
        timeout_seconds: 0,
        keep_host_filters: Vec::new(),
        source_pair: false,
        log_module: None,
    });
    let mut routes: Vec<GuardedRoute<'_>> = modules
        .chain(pages)
        .chain(functions)
        .chain(unknown)
        .chain(machine)
        .chain(unknown_machine)
        .collect();
    routes.sort_by(|left, right| {
        right
            .prefix
            .len()
            .cmp(&left.prefix.len())
            .then_with(|| left.prefix.cmp(&right.prefix))
    });
    let mut findings = Vec::new();
    for (index, route) in routes.iter().enumerate() {
        if !clean_prefix(&route.prefix) {
            findings.push(format!(
                "the prefix {} is not a path the service accepts",
                quoted(&route.prefix)
            ));
        }
        if let Some(earlier) = routes[..index]
            .iter()
            .find(|earlier| earlier.name == route.name)
        {
            findings.push(format!(
                "the prefixes {} and {} would give two routes the name {}",
                quoted(&earlier.prefix),
                quoted(&route.prefix),
                quoted(&route.name)
            ));
        }
    }
    if findings.is_empty() {
        Ok(routes)
    } else {
        Err(GatewayError::Refused(findings))
    }
}

/// The gateway's part of the source pair: one route per shape, each sent to
/// the sender listener. The routes only choose where a call goes. The sender
/// matches the shape again and decides, so a route that matches too little
/// sends a call to the ordinary Casework route, which carries no source pair.
pub(crate) struct Sender {
    /// The id of the module that carries the source pair.
    pub(crate) module: String,
    /// One route per shape, in the shape table's order.
    pub(crate) routes: Vec<SenderRoute>,
    /// The route timeout and idle timeout: the sender's deadline plus one
    /// second, so the sender's own answer at its deadline arrives first.
    pub(crate) timeout_seconds: u64,
    /// The sender's global cap on calls in flight, which the cluster's
    /// circuit breaker repeats.
    maximum_concurrent_sends: u32,
    /// The port of the sender listener on the service's host.
    port: u32,
}

/// One generated sender route.
pub(crate) struct SenderRoute {
    pub(crate) name: String,
    pub(crate) shape: &'static Shape,
    /// The path as an RE2 pattern over the whole path, without the query:
    /// the module prefix and the fixed segments literally, an identifier as
    /// [`IDENTIFIER_PATTERN`].
    pattern: String,
    /// The path as Casework's template below the module prefix, for the
    /// route inventory.
    pub(crate) template: String,
}

/// `text` as an RE2 pattern that matches it literally. Route prefixes may hold
/// regex characters (`.`, `+`, `(` and others), which would otherwise widen
/// the route to paths of other routes.
fn regex_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        if "\\.+*?()|[]{}^$".contains(character) {
            out.push('\\');
        }
        out.push(character);
    }
    out
}

/// The sender routes for `config`'s source-pair module, or `None` without
/// one. The shape path is joined to the module prefix at a segment boundary,
/// as the service strips the prefix: `/casework/` and `/casework` both give
/// `/casework/v1/...`.
fn sender(
    config: &RuntimeConfig,
    guarded: &[GuardedRoute<'_>],
) -> Result<Option<Sender>, GatewayError> {
    let Some((module, pair)) = config.source_pair() else {
        return Ok(None);
    };
    let gateway = config
        .gateway
        .as_ref()
        .ok_or(GatewayError::NoGatewayBlock)?;
    let mut findings = Vec::new();
    if !guarded.iter().any(|route| route.source_pair) {
        findings.push(format!(
            "the source-pair module {} has no upstream, so no route places the sender routes",
            quoted(module.id.as_str())
        ));
    }
    let Some(port) = gateway.service.sender_port else {
        findings
            .push("a module has sourcePair, but gateway.service names no senderPort".to_owned());
        return Err(GatewayError::Refused(findings));
    };
    if !findings.is_empty() {
        return Err(GatewayError::Refused(findings));
    }
    let base = module.prefix.trim_end_matches('/');
    let routes = SHAPES
        .iter()
        .map(|shape| {
            let mut pattern = regex_literal(base);
            let mut template = base.to_owned();
            for segment in shape.path[1..].split('/') {
                pattern.push('/');
                template.push('/');
                template.push_str(segment);
                if segment.starts_with('{') {
                    pattern.push_str(IDENTIFIER_PATTERN);
                } else {
                    pattern.push_str(&regex_literal(segment));
                }
            }
            SenderRoute {
                name: format!("{SENDER_ROUTE_PREFIX}{}", shape.operation),
                shape,
                pattern,
                template,
            }
        })
        .collect();
    Ok(Some(Sender {
        module: module.id.as_str().to_owned(),
        routes,
        timeout_seconds: pair.deadline_seconds.get() + 1,
        maximum_concurrent_sends: pair.maximum_concurrent_sends.get(),
        port: port.get(),
    }))
}

/// The sender routes `config` generates, if it has a source pair.
pub(crate) fn sender_of(config: &RuntimeConfig) -> Result<Option<Sender>, GatewayError> {
    sender(config, &guarded_routes(config)?)
}

/// A route's path match. No route matches the authority itself: the routes
/// live in a virtual host whose only domain is the authority, and Envoy picks
/// that virtual host in any case of the host name, which an `:authority`
/// header match would not.
fn match_lines(out: &mut String, matcher: &str) {
    out.push_str(&format!("  match:\n    {matcher}\n"));
}

fn response_header_lines(out: &mut String, key: &str, value: &str) {
    out.push_str(&format!(
        "  response_headers_to_add:\n\
         \x20   - header:\n\
         \x20       key: {}\n\
         \x20       value: {}\n\
         \x20     append_action: OVERWRITE_IF_EXISTS_OR_ADD\n",
        quoted(key),
        quoted(value)
    ));
}

fn marker_removal_lines(out: &mut String) {
    out.push_str(&format!(
        "  response_headers_to_remove:\n    - {}\n    - {}\n",
        quoted(ANSWER_MARKER_HEADER),
        quoted(SOURCE_AUTHORIZATION_HEADER),
    ));
}

fn switch_off(out: &mut String, filter: &str) {
    out.push_str(&format!(
        "    {}:\n      \"@type\": {FILTER_CONFIG_TYPE}\n      disabled: true\n",
        quoted(filter)
    ));
}

fn csrf_on(out: &mut String) {
    out.push_str(&format!(
        "    {}:\n\
         \x20     \"@type\": type.googleapis.com/envoy.extensions.filters.http.csrf.v3.CsrfPolicy\n\
         \x20     filter_enabled:\n\
         \x20       default_value:\n\
         \x20         numerator: 100\n\
         \x20         denominator: HUNDRED\n",
        quoted(CSRF_FILTER)
    ));
}

fn check_on(out: &mut String, filter: &str) {
    out.push_str(&format!(
        "    {}:\n\
         \x20     \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute\n\
         \x20     check_settings: {{}}\n",
        quoted(filter)
    ));
}

fn strip_off(out: &mut String) {
    out.push_str(&format!(
        "    {}:\n\
         \x20     \"@type\": type.googleapis.com/envoy.extensions.filters.http.lua.v3.LuaPerRoute\n\
         \x20     disabled: true\n",
        quoted(STRIP_FILTER)
    ));
}

/// The rules of a route the service answers itself, the public routes and
/// the sender routes: no store, no source authorization either way, the
/// cross-site defence on, the cookies kept for the service, every host filter
/// off. The check stays off, as the chain leaves it, and the answer marker
/// stays, so a page can tell the service's own answer.
fn service_route_rules(out: &mut String, host_filters: &[&str]) {
    response_header_lines(out, "cache-control", "no-store");
    out.push_str(&format!(
        "  request_headers_to_remove:\n    - {}\n  response_headers_to_remove:\n    - {}\n",
        quoted(SOURCE_AUTHORIZATION_HEADER),
        quoted(SOURCE_AUTHORIZATION_HEADER),
    ));
    out.push_str("  typed_per_filter_config:\n");
    csrf_on(out);
    strip_off(out);
    for filter in host_filters {
        switch_off(out, filter);
    }
}

/// One route per shape to the sender listener: the path matched exactly, as
/// [`SenderRoute::pattern`], and the method exactly. Retries are off on the
/// route itself, so a virtual host's retry policy never applies: a write is
/// sent once. The route's idle timeout replaces the manager's stream idle
/// timeout, so neither the whole call nor an idle stream ends before the
/// sender's own answer at its deadline.
fn sender_routes(out: &mut String, sender: &Sender, host_filters: &[&str]) {
    for route in &sender.routes {
        out.push_str(&format!(
            "- name: {}\n\
             \x20 match:\n\
             \x20   safe_regex:\n\
             \x20     regex: {}\n\
             \x20   headers:\n\
             \x20     - name: \":method\"\n\
             \x20       string_match:\n\
             \x20         exact: {}\n\
             \x20 route:\n\
             \x20   cluster: {}\n\
             \x20   timeout: {timeout}s\n\
             \x20   idle_timeout: {timeout}s\n\
             \x20   retry_policy:\n\
             \x20     num_retries: 0\n",
            quoted(&route.name),
            quoted(&route.pattern),
            quoted(route.shape.method),
            quoted(SENDER_CLUSTER),
            timeout = sender.timeout_seconds,
        ));
        service_route_rules(out, host_filters);
    }
}

fn routes(config: &RuntimeConfig, guarded: &[GuardedRoute<'_>], sender: Option<&Sender>) -> String {
    let host_filters: Vec<&str> = config
        .gateway
        .iter()
        .flat_map(|gateway| gateway.host_filters.iter())
        .map(|filter| filter.as_str())
        .collect();
    let mut out = header(
        "routes, to put first, in this order, in a virtual host whose only domain is the public \
         authority, ahead of any host route there",
    );
    for path in PUBLIC_PATHS {
        let name = path.trim_start_matches(SESSION_PREFIX);
        out.push_str(&format!(
            "- name: {}\n",
            quoted(&format!("{OWN_PREFIX}{name}"))
        ));
        match_lines(&mut out, &format!("path: {}", quoted(path)));
        out.push_str(&format!(
            "  route:\n    cluster: {}\n",
            quoted(PUBLIC_CLUSTER)
        ));
        service_route_rules(&mut out, &host_filters);
    }
    out.push_str(&format!(
        "- name: {}\n",
        quoted(&format!("{OWN_PREFIX}reserved"))
    ));
    match_lines(&mut out, &format!("prefix: {}", quoted(SESSION_PREFIX)));
    out.push_str("  direct_response:\n    status: 404\n");
    marker_removal_lines(&mut out);
    // A host filter must never refuse or alter an answer under the service's
    // own prefix, the 404 included.
    if !host_filters.is_empty() {
        out.push_str("  typed_per_filter_config:\n");
        for filter in &host_filters {
            switch_off(&mut out, filter);
        }
    }
    for route in guarded {
        if let Some(sender) = sender.filter(|_| route.source_pair) {
            sender_routes(&mut out, sender, &host_filters);
        }
        out.push_str(&format!("- name: {}\n", quoted(&route.name)));
        // A prefix without a closing `/` holds its own path and the paths
        // below it at a segment boundary, as `prefix_holds` does.
        let kind = if route.prefix.ends_with('/') {
            "prefix"
        } else {
            "path_separated_prefix"
        };
        match_lines(&mut out, &format!("{kind}: {}", quoted(&route.prefix)));
        match route.kind {
            Guarded::UnknownFunction | Guarded::UnknownMachine => {
                out.push_str("  direct_response:\n    status: 404\n")
            }
            kind => {
                out.push_str(&format!(
                    "  route:\n    cluster: {}\n",
                    quoted(route.cluster)
                ));
                if let Some(rewrite) = route.prefix_rewrite {
                    out.push_str(&format!("    prefix_rewrite: {}\n", quoted(rewrite)));
                }
                if matches!(kind, Guarded::Function | Guarded::Machine) {
                    // Two seconds past the host's own deadline, so the host's
                    // timeout answer is the one the page reads. A function
                    // call may act, so it is never sent twice.
                    out.push_str(&format!(
                        "    timeout: {}s\n    retry_policy:\n      num_retries: 0\n",
                        route.timeout_seconds + 2
                    ));
                } else {
                    out.push_str(&format!("    timeout: {}s\n", route.timeout_seconds));
                }
            }
        }
        out.push_str(&format!(
            "  request_headers_to_remove:\n    - {}\n",
            quoted(COOKIE_HEADER)
        ));
        if route.kind != Guarded::Module {
            // The check adds no bearer for a page or a function, so a
            // browser-sent one would reach the upstream unless the route
            // removes it.
            out.push_str(&format!("    - {}\n", quoted(AUTHORIZATION_HEADER)));
        }
        out.push_str(&format!("    - {}\n", quoted(SOURCE_AUTHORIZATION_HEADER)));
        if route.kind.is_machine() {
            for name in crate::wire::RUN_HEADERS {
                out.push_str(&format!("    - {}\n", quoted(name)));
            }
        }
        match route.kind {
            Guarded::Page => response_header_lines(&mut out, "cache-control", "no-cache"),
            // A function's host answers with what it computed for the person:
            // a browser never reads it as another type.
            Guarded::Function | Guarded::Machine => {
                response_header_lines(&mut out, "x-content-type-options", "nosniff");
                out.push_str(&format!(
                    "\x20   - header:\n\
                     \x20       key: {}\n\
                     \x20       value: {}\n\
                     \x20     append_action: ADD_IF_ABSENT\n",
                    quoted("cache-control"),
                    quoted("private, no-store")
                ));
            }
            Guarded::Module | Guarded::UnknownFunction | Guarded::UnknownMachine => {}
        }
        // A function's own cookies pass; the strip filter removes only the
        // service's.
        marker_removal_lines(&mut out);
        out.push_str("  typed_per_filter_config:\n");
        if route.kind.is_machine() {
            check_on(&mut out, MACHINE_FILTER);
        } else {
            csrf_on(&mut out);
            check_on(&mut out, CHECK_FILTER);
        }
        for filter in &host_filters {
            if !route.keep_host_filters.contains(filter) {
                switch_off(&mut out, filter);
            }
        }
    }
    out
}

/// A cluster that reaches `address`: a Unix socket by its path, or a host and
/// port resolved as the service's own clusters are.
fn address_cluster(out: &mut String, name: &str, address: &GatewayAddress) {
    let path = match address.form() {
        AddressForm::Socket(host, port) => {
            cluster(out, name, host, u32::from(port));
            return;
        }
        AddressForm::Unix(path) => path,
    };
    out.push_str(&format!(
        "- name: {name}\n\
         \x20 type: STATIC\n\
         \x20 connect_timeout: 1s\n\
         \x20 load_assignment:\n\
         \x20   cluster_name: {name}\n\
         \x20   endpoints:\n\
         \x20     - lb_endpoints:\n\
         \x20         - endpoint:\n\
         \x20             address:\n\
         \x20               pipe:\n\
         \x20                 path: {path}\n",
        name = quoted(name),
        path = quoted(path),
    ));
}

fn cluster(out: &mut String, name: &str, host: &str, port: u32) {
    out.push_str(&format!(
        "- name: {name}\n\
         \x20 type: STRICT_DNS\n\
         \x20 connect_timeout: 1s\n\
         \x20 load_assignment:\n\
         \x20   cluster_name: {name}\n\
         \x20   endpoints:\n\
         \x20     - lb_endpoints:\n\
         \x20         - endpoint:\n\
         \x20             address:\n\
         \x20               socket_address:\n\
         \x20                 address: {host}\n\
         \x20                 port_value: {port}\n",
        name = quoted(name),
        host = quoted(host),
    ));
}

fn clusters(
    config: &RuntimeConfig,
    sender: Option<&Sender>,
    internal: Option<&Internal<'_>>,
    review: Option<&Review<'_>>,
) -> String {
    let mut out = header("clusters, to splice into the host's cluster list");
    if let Some(gateway) = &config.gateway {
        let service = &gateway.service;
        cluster(
            &mut out,
            PUBLIC_CLUSTER,
            service.host.as_str(),
            service.public_port.get(),
        );
        cluster(
            &mut out,
            CHECK_CLUSTER,
            service.host.as_str(),
            service.check_port.get(),
        );
        if let Some(sender) = sender {
            cluster(&mut out, SENDER_CLUSTER, service.host.as_str(), sender.port);
            // The gateway holds no more calls to the sender than the sender
            // takes, so sender load cannot queue in front of it.
            let cap = sender.maximum_concurrent_sends;
            out.push_str(&format!(
                "  circuit_breakers:\n\
                 \x20   thresholds:\n\
                 \x20     - priority: DEFAULT\n\
                 \x20       max_connections: {cap}\n\
                 \x20       max_pending_requests: {cap}\n\
                 \x20       max_requests: {cap}\n\
                 \x20       max_retries: 0\n"
            ));
        }
        if let Some(internal) = internal {
            cluster(
                &mut out,
                PASS_CLUSTER,
                service.host.as_str(),
                internal.pass_check_port,
            );
            // No more swaps in flight at the pass door than passes may be
            // live.
            let cap = config.passes().total.get();
            out.push_str(&format!(
                "  circuit_breakers:\n\
                 \x20   thresholds:\n\
                 \x20     - priority: DEFAULT\n\
                 \x20       max_connections: {cap}\n\
                 \x20       max_pending_requests: {cap}\n\
                 \x20       max_requests: {cap}\n\
                 \x20       max_retries: 0\n"
            ));
            address_cluster(&mut out, FUNCTIONS_CLUSTER, internal.function_host);
        }
        if let Some(review) = review {
            cluster(
                &mut out,
                REVIEW_CLUSTER,
                &review.check_ip.to_string(),
                review.check_port,
            );
        }
        if let Some((listen, port)) = config
            .machine_check_listener
            .zip(service.machine_check_port)
        {
            cluster(
                &mut out,
                MACHINE_CLUSTER,
                &listen.ip().to_string(),
                port.get(),
            );
        }
    }
    out
}

struct Review<'a> {
    bind: &'a GatewayAddress,
    check_ip: std::net::IpAddr,
    check_port: u32,
    source: &'a ModuleConfig,
    upstream: &'a UpstreamConfig,
}

impl<'a> Review<'a> {
    fn from_config(config: &'a RuntimeConfig) -> Result<Option<Self>, GatewayError> {
        let Some((_, reads)) = config.source_reads() else {
            return Ok(None);
        };
        let invalid = || {
            GatewayError::Refused(vec![
            "sourceReads needs its review check listener, private gateway address and fixed BReg module".to_owned()
        ])
        };
        let source = config.review_source(reads).ok_or_else(invalid)?;
        let upstream = source.upstream.as_ref().ok_or_else(invalid)?;
        let bind = config.review_door().ok_or_else(invalid)?;
        let check = config.review_check_listener.ok_or_else(invalid)?;
        let gateway = config
            .gateway
            .as_ref()
            .ok_or(GatewayError::NoGatewayBlock)?;
        let check_port = gateway.service.review_check_port.ok_or_else(invalid)?.get();
        Ok(Some(Self {
            bind,
            check_ip: check.ip(),
            check_port,
            source,
            upstream,
        }))
    }
}

/// The gateway's part of the service functions: the internal listener a
/// function's host calls products through, with its pass.
pub(crate) struct Internal<'a> {
    /// The address the internal listener binds.
    bind: &'a GatewayAddress,
    /// The address the gateway reaches the function host at.
    function_host: &'a GatewayAddress,
    /// The port of the pass listener on the service's host.
    pass_check_port: u32,
    /// One route per product some function reaches, longest prefix first.
    routes: Vec<GuardedRoute<'a>>,
}

/// The door the access log names on the public listener's function routes.
const PUBLIC_DOOR: &str = "cookie";

/// The door the access log names on the internal listener.
const INTERNAL_DOOR: &str = "pass";

/// The access log on the public listener: one line for each request under
/// the functions' prefix. With a function, no module or page holds it, so
/// these are the function routes and the route for a function that does not
/// exist.
fn public_access_log(machine: bool) -> String {
    let mut out = header(
        "access log, to add to the access_log of the host's HTTP connection manager that \
         holds the generated routes",
    );
    out.push_str(&access_log(PUBLIC_DOOR, Some(FUNCTIONS_PREFIX), false));
    if machine {
        out.push_str(&access_log(
            "machine",
            Some(MACHINE_FUNCTIONS_PREFIX),
            false,
        ));
    }
    out
}

/// One access logger, as a YAML list item: a JSON object per request, on
/// the gateway's standard output, for requests under `path_prefix` or every
/// request, naming `door`, and with `module`, the module a product route
/// reaches. Each field comes from Envoy's own record of the stream or from
/// what the head filter keeps in [`LOG_NAMESPACE`]: the route value, never
/// the path or its query, the call id and the check's status when the check
/// answered. No field reads a request or answer header but the method, so
/// none can copy a credential. A field with no value is left out.
fn access_log(door: &str, path_prefix: Option<&str>, module: bool) -> String {
    let mut out = format!("- name: {}\n", quoted(&format!("{OWN_PREFIX}access-log")));
    if let Some(prefix) = path_prefix {
        out.push_str(&format!(
            "  filter:\n\
             \x20   header_filter:\n\
             \x20     header:\n\
             \x20       name: \":path\"\n\
             \x20       string_match:\n\
             \x20         prefix: {}\n",
            quoted(prefix)
        ));
    }
    out.push_str(
        "  typed_config:\n\
         \x20   \"@type\": type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog\n\
         \x20   log_format:\n\
         \x20     omit_empty_values: true\n\
         \x20     json_format:\n",
    );
    let metadata = |key: &str| format!("%DYNAMIC_METADATA({LOG_NAMESPACE}:{key})%");
    let mut fields = vec![
        ("time", "%START_TIME(%Y-%m-%dT%H:%M:%S.%3fZ)%".to_owned()),
        ("door", door.to_owned()),
        ("callId", metadata("callId")),
        ("method", "%REQ(:METHOD)%".to_owned()),
        ("route", metadata("route")),
    ];
    if module {
        fields.push((
            "module",
            format!("%METADATA(ROUTE:{LOG_NAMESPACE}:module)%"),
        ));
    }
    fields.extend([
        ("status", "%RESPONSE_CODE%".to_owned()),
        ("checkStatus", metadata("checkStatus")),
        // Envoy's own flags, which tell its local reply from an upstream's
        // answer.
        ("responseFlags", "%RESPONSE_FLAGS%".to_owned()),
        ("durationMs", "%DURATION%".to_owned()),
        // From the first byte sent to the upstream to the last received.
        (
            "upstreamMs",
            "%COMMON_DURATION(US_TX_BEG:US_RX_END:ms)%".to_owned(),
        ),
        ("bytesIn", "%BYTES_RECEIVED%".to_owned()),
        ("bytesOut", "%BYTES_SENT%".to_owned()),
    ]);
    for (key, value) in fields {
        out.push_str(&format!("        {key}: {}\n", quoted(&value)));
    }
    out
}

/// The internal listener `config` generates, or `None` without a function. A
/// function that reaches a product through a module without an upstream is
/// refused: the listener would have no route to it.
fn internal(config: &RuntimeConfig) -> Result<Option<Internal<'_>>, GatewayError> {
    if config.functions().is_empty() {
        return Ok(None);
    }
    let gateway = config
        .gateway
        .as_ref()
        .ok_or(GatewayError::NoGatewayBlock)?;
    let mut findings = Vec::new();
    let pass_check_port = gateway.service.pass_check_port.map(|port| port.get());
    if pass_check_port.is_none() {
        findings.push(
            "the file declares functions, but gateway.service names no passCheckPort".to_owned(),
        );
    }
    if config.internal_door().is_none() {
        findings.push(
            "the file declares functions, but the gateway block names no \
             internalDoors.functions"
                .to_owned(),
        );
    }
    if config.function_host().is_none() {
        findings.push(
            "the file declares functions, but the gateway block names no functionHost".to_owned(),
        );
    }
    let mut routes = Vec::new();
    for pair in config.caller_products() {
        let product = pair.product.as_str();
        let Some(module) = config
            .modules
            .iter()
            .find(|module| module.id == pair.module)
        else {
            findings.push(format!(
                "a function reaches the product {} through the module {}, which modules does \
                 not declare",
                quoted(product),
                quoted(pair.module.as_str())
            ));
            continue;
        };
        let Some(upstream) = &module.upstream else {
            findings.push(format!(
                "a function reaches the product {} through the module {}, which has no \
                 upstream, so the internal listener has no route to it",
                quoted(product),
                quoted(module.id.as_str())
            ));
            continue;
        };
        routes.push(product_route(product, module, upstream));
    }
    let (Some(pass_check_port), Some(bind), Some(function_host), true) = (
        pass_check_port,
        config.internal_door(),
        config.function_host(),
        findings.is_empty(),
    ) else {
        return Err(GatewayError::Refused(findings));
    };
    routes.sort_by(|left, right| {
        right
            .prefix
            .len()
            .cmp(&left.prefix.len())
            .then_with(|| left.prefix.cmp(&right.prefix))
    });
    Ok(Some(Internal {
        bind,
        function_host,
        pass_check_port,
        routes,
    }))
}

/// The internal listener's route to `product`, reached through `module`. It
/// holds `/products/<product>` and, when the module's prefix ends with `/`,
/// only the paths below it, as the module's public route matches its prefix.
/// It replaces that prefix with the module's `prefixRewrite`, or with the
/// module's own prefix when it has none, so the product sees the path its
/// public route gives it, and forwards to the module's cluster with its
/// timeout.
fn product_route<'a>(
    product: &str,
    module: &'a ModuleConfig,
    upstream: &'a UpstreamConfig,
) -> GuardedRoute<'a> {
    let slash = if module.prefix.ends_with('/') {
        "/"
    } else {
        ""
    };
    let mut route = GuardedRoute::upstream(
        format!("{INTERNAL_LISTENER}.product-{product}"),
        format!("{PRODUCTS_PREFIX}{product}{slash}"),
        Guarded::Module,
        upstream,
        false,
    );
    route.prefix_rewrite = Some(route.prefix_rewrite.unwrap_or(module.prefix.as_str()));
    route.log_module = Some(module.id.as_str());
    route
}

/// The internal listener: a whole Envoy listener for the host to add beside
/// its public one. It serves only the function hosts' product calls, each
/// checked at the pass door, which swaps the call's pass for the person's
/// token: one route per product a function reaches, at `/products/<product>`,
/// to the product's module as its public route reaches it, the release path,
/// and a 404 for every other path. It reads the path as sent, as the public
/// routes do, and has no module, page, function or session route.
fn internal_listener(internal: &Internal<'_>, check_timeout_milliseconds: u64) -> String {
    let mut out = header(
        "internal listener, to add as a whole to the host's listeners: only the function hosts \
         may reach its address",
    );
    door_manager(
        &mut out,
        INTERNAL_LISTENER,
        internal.bind,
        INTERNAL_DOOR,
        "registry_session_internal",
    );
    let mut routes = String::new();
    // The pass door answers a release itself; the route is only reached if
    // it ever allowed one.
    routes.push_str(&format!(
        "- name: {}\n  match:\n    path: {}\n  direct_response:\n    status: 404\n",
        quoted(&format!("{INTERNAL_LISTENER}.release")),
        quoted(RELEASE_PATH)
    ));
    for route in &internal.routes {
        routes.push_str(&format!("- name: {}\n", quoted(&route.name)));
        let kind = if route.prefix.ends_with('/') {
            "prefix"
        } else {
            "path_separated_prefix"
        };
        match_lines(&mut routes, &format!("{kind}: {}", quoted(&route.prefix)));
        routes.push_str(&format!(
            "  route:\n    cluster: {}\n",
            quoted(route.cluster)
        ));
        if let Some(rewrite) = route.prefix_rewrite {
            routes.push_str(&format!("    prefix_rewrite: {}\n", quoted(rewrite)));
        }
        routes.push_str(&format!(
            "    timeout: {}s\n  request_headers_to_remove:\n    - {}\n    - {}\n",
            route.timeout_seconds,
            quoted(COOKIE_HEADER),
            quoted(SOURCE_AUTHORIZATION_HEADER)
        ));
        marker_removal_lines(&mut routes);
        if let Some(module) = route.log_module {
            routes.push_str(&format!(
                "  metadata:\n    filter_metadata:\n      {}:\n        module: {}\n",
                quoted(LOG_NAMESPACE),
                quoted(module)
            ));
        }
    }
    routes.push_str(&format!(
        "- name: {}\n  match:\n    prefix: \"/\"\n  direct_response:\n    status: 404\n",
        quoted(&format!("{INTERNAL_LISTENER}.reserved"))
    ));
    for line in routes.lines() {
        out.push_str(&format!("                {line}\n"));
    }
    out.push_str("          http_filters:\n");
    let mut filters = String::new();
    head_filter(&mut filters, Some(INTERNAL_DOOR_PATTERN), false);
    filters.push_str(&format!(
        "- name: {pass}\n\
         \x20 typed_config:\n\
         \x20   \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz\n\
         \x20   failure_mode_allow: false\n\
         \x20   status_on_error:\n\
         \x20     code: ServiceUnavailable\n\
         \x20   http_service:\n\
         \x20     server_uri:\n\
         \x20       uri: {uri}\n\
         \x20       cluster: {cluster}\n\
         \x20       timeout: {timeout}\n\
         \x20     path_prefix: {prefix}\n\
         \x20     authorization_response:\n\
         \x20       allowed_upstream_headers:\n\
         \x20         patterns:\n\
         \x20           - exact: {authorization}\n\
         \x20           - exact: {traceparent}\n\
         \x20       allowed_client_headers:\n\
         \x20         patterns:\n",
        traceparent = quoted(TRACEPARENT_HEADER),
        pass = quoted(PASS_FILTER),
        uri = quoted(&format!("http://{PASS_CLUSTER}")),
        cluster = quoted(PASS_CLUSTER),
        timeout = quoted(&duration_milliseconds(check_timeout_milliseconds)),
        prefix = quoted(PASS_CHECK_PREFIX),
        authorization = quoted(AUTHORIZATION_HEADER),
    ));
    // A refusal reaches the host with its marker, and a carried 503 with
    // `Retry-After` and its real status, for the first mapper.
    for name in [
        "content-type",
        "cache-control",
        ANSWER_MARKER_HEADER,
        "retry-after",
        SESSION_STATUS_HEADER,
    ] {
        filters.push_str(&format!("            - exact: {}\n", quoted(name)));
    }
    // The allow's trace context, whose trace id is the call id, for the head
    // filter to keep for the access log.
    filters.push_str(&format!(
        "        dynamic_metadata_from_headers:\n          patterns:\n            - exact: {}\n",
        quoted(TRACEPARENT_HEADER)
    ));
    // The door reads the pass and what the binding sends, and refuses a
    // cookie or a source selector.
    filters.push_str("    allowed_headers:\n      patterns:\n");
    for name in PASS_CHECK_REQUEST_HEADERS {
        filters.push_str(&format!("        - exact: {}\n", quoted(name)));
    }
    filters.push_str(
        "- name: \"envoy.filters.http.router\"\n\
         \x20 typed_config:\n\
         \x20   \"@type\": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router\n",
    );
    for line in filters.lines() {
        if line.is_empty() {
            out.push('\n');
        } else {
            out.push_str(&format!("            {line}\n"));
        }
    }
    out
}

fn review_listener(review: &Review<'_>, check_timeout_milliseconds: u64) -> String {
    let mut out = header("private review listener, reachable only from Casework");
    door_manager(
        &mut out,
        REVIEW_LISTENER,
        review.bind,
        "review",
        "registry_session_review",
    );
    // Casework sends BReg-native paths under /source/.
    let mut routes = format!(
        "- name: {name}\n  match:\n    prefix: {prefix}\n  route:\n    cluster: {cluster}\n    prefix_rewrite: \"/\"\n    timeout: {timeout}s\n  request_headers_to_remove:\n",
        name = quoted(&format!("{REVIEW_LISTENER}.source")),
        prefix = quoted(SOURCE_PREFIX),
        cluster = quoted(review.upstream.cluster.as_str()),
        timeout = review.upstream.timeout_seconds.get(),
    );
    for name in [
        COOKIE_HEADER,
        SOURCE_AUTHORIZATION_HEADER,
        crate::wire::SOURCE_PROFILE_HEADER,
        crate::wire::FUNCTION_AUTHORITY_HEADER,
        crate::wire::DECLARATION_DIGEST_HEADER,
        crate::wire::BUNDLE_DIGEST_HEADER,
        crate::wire::FUNCTION_STATUS_HEADER,
        "registry-run-id",
        "registry-run-step",
        "registry-run-attempt",
        "registry-run-timeout",
    ] {
        routes.push_str(&format!("    - {}\n", quoted(name)));
    }
    marker_removal_lines(&mut routes);
    routes.push_str(&format!(
        "  metadata:\n    filter_metadata:\n      {}:\n        module: {}\n- name: {}\n  match:\n    prefix: \"/\"\n  direct_response:\n    status: 404\n",
        quoted(LOG_NAMESPACE), quoted(review.source.id.as_str()), quoted(&format!("{REVIEW_LISTENER}.reserved")),
    ));
    for line in routes.lines() {
        out.push_str(&format!("                {line}\n"));
    }
    out.push_str("          http_filters:\n");
    let mut filters = String::new();
    head_filter(&mut filters, Some("^/source(/.*)$"), false);
    filters.push_str(&format!(
        "- name: {name}\n\
         \x20 typed_config:\n\
         \x20   \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz\n\
         \x20   failure_mode_allow: false\n\
         \x20   status_on_error:\n\
         \x20     code: ServiceUnavailable\n\
         \x20   http_service:\n\
         \x20     server_uri:\n\
         \x20       uri: {uri}\n\
         \x20       cluster: {cluster}\n\
         \x20       timeout: {timeout}\n\
         \x20     path_prefix: {prefix}\n\
         \x20     authorization_response:\n\
         \x20       allowed_upstream_headers:\n\
         \x20         patterns:\n\
         \x20           - exact: {authorization}\n\
         \x20       allowed_client_headers:\n\
         \x20         patterns:\n",
        name = quoted(REVIEW_LISTENER),
        uri = quoted(&format!("http://{REVIEW_CLUSTER}")),
        cluster = quoted(REVIEW_CLUSTER),
        timeout = quoted(&duration_milliseconds(check_timeout_milliseconds)),
        prefix = quoted(REVIEW_CHECK_PREFIX),
        authorization = quoted(AUTHORIZATION_HEADER),
    ));
    for name in [
        "content-type",
        "cache-control",
        ANSWER_MARKER_HEADER,
        SESSION_STATUS_HEADER,
    ] {
        filters.push_str(&format!("            - exact: {}\n", quoted(name)));
    }
    filters.push_str(&format!(
        "    allowed_headers:\n      patterns:\n        - exact: {}\n",
        quoted(AUTHORIZATION_HEADER)
    ));
    filters.push_str(
        "- name: \"envoy.filters.http.router\"\n\
         \x20 typed_config:\n\
         \x20   \"@type\": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router\n",
    );
    for line in filters.lines() {
        if line.is_empty() {
            out.push('\n');
        } else {
            out.push_str(&format!("            {line}\n"));
        }
    }
    out
}

fn door_manager(
    out: &mut String,
    name: &str,
    bind: &GatewayAddress,
    door: &str,
    stat_prefix: &str,
) {
    out.push_str(&format!("name: {}\naddress:\n", quoted(name)));
    match bind.form() {
        AddressForm::Unix(path) => {
            out.push_str(&format!("  pipe:\n    path: {}\n", quoted(path)));
        }
        AddressForm::Socket(host, port) => out.push_str(&format!(
            "  socket_address:\n    address: {}\n    port_value: {port}\n",
            quoted(host)
        )),
    }
    out.push_str(&format!(
        "filter_chains:\n\
         \x20 - filters:\n\
         \x20     - name: \"envoy.filters.network.http_connection_manager\"\n\
         \x20       typed_config:\n\
         \x20         \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n\
         \x20         stat_prefix: {stat_prefix}\n\
         \x20         normalize_path: false\n\
         \x20         merge_slashes: false\n\
         \x20         path_with_escaped_slashes_action: REJECT_REQUEST\n",
        stat_prefix = quoted(stat_prefix),
    ));
    // Restore the check's carried 503. An unreachable check produces the
    // service's marked `session.unavailable` for callers.
    let mut reply = "local_reply_config:\n  mappers:\n".to_owned();
    check_mappers(&mut reply);
    for line in reply.lines() {
        out.push_str(&format!("          {line}\n"));
    }
    out.push_str("          access_log:\n");
    for line in access_log(door, None, true).lines() {
        out.push_str(&format!("            {line}\n"));
    }
    out.push_str(&format!(
        "\x20         route_config:\n\
         \x20           name: {name}\n\
         \x20           virtual_hosts:\n\
         \x20             - name: {name}\n\
         \x20               domains:\n\
         \x20                 - \"*\"\n\
         \x20               routes:\n",
        name = quoted(name),
    ));
}

/// The response flags Envoy sets on a 503 when it cannot reach an upstream:
/// connection failure, no healthy host, overflow, remote reset, connection
/// termination, retries exhausted, no cluster, DNS failure, and local reset.
const UNREACHABLE_FLAGS: [&str; 9] = ["UF", "UH", "UO", "UR", "UC", "URX", "NC", "DF", "LR"];

/// The flags of [`UNREACHABLE_FLAGS`] that mean a sender call never reached
/// the sender, so nothing was sent on, apart from `UO`, which has its own
/// busy answer.
const SENDER_UNSENT_FLAGS: [&str; 4] = ["UF", "UH", "NC", "DF"];

/// The flags of [`UNREACHABLE_FLAGS`] that can follow a sender call the
/// sender has already sent on: a reset, a lost connection, retries spent, or
/// a local reset. The write may have landed, so the gateway answers as the
/// sender does when Casework fails after the call is sent.
const SENDER_SENT_FLAGS: [&str; 4] = ["UR", "UC", "URX", "LR"];

/// The flags Envoy sets when a stream ends for time: idle, over its longest
/// duration downstream, or over it upstream. Envoy answers these with 504
/// once the request has fully arrived and 408 before, so they take both a
/// 504 and a 408 mapper. On a sender call each can follow a call the sender
/// has sent on.
const SENDER_STREAM_TIME_FLAGS: [&str; 3] = ["SI", "DT", "UMSDR"];

/// The flags Envoy sets on a 504 for a sender call: the route timeout, and
/// [`SENDER_STREAM_TIME_FLAGS`] once the request has fully arrived.
const SENDER_TIMEOUT_FLAGS: [&str; 4] = ["UT", "SI", "DT", "UMSDR"];

/// The policy the sender puts on every answer it gives, repeated on the
/// gateway's answers for a sender call that the generated mappers write, so
/// those match the sender's own.
const SENDER_CONTENT_SECURITY_POLICY: &str = "default-src 'none'; frame-ancestors 'none'";

/// The flags Envoy sets on its 503 for a function call that never reached the
/// function's host, so the host did nothing: the connection failed or was
/// refused, there was no healthy host, the cluster's circuit breaker was full,
/// the cluster was missing, or the host's name did not resolve.
const FUNCTION_UNSENT_FLAGS: [&str; 5] = ["UF", "UH", "UO", "NC", "DF"];

/// The flags Envoy sets on its 503 for a function call whose connection was
/// reset or ended once it was open, or that a local reset ended: the request
/// may have reached the host, which may have acted. Retries are off on a
/// function route, so `URX` only follows one of these.
const FUNCTION_SENT_FLAGS: [&str; 4] = ["UR", "UC", "URX", "LR"];

/// The flags Envoy sets on its 504 for a function call that ran out of time
/// once the request had arrived: the route timeout, an idle stream, or a
/// longest duration downstream or upstream. The host may have acted.
const FUNCTION_TIMEOUT_FLAGS: [&str; 4] = ["UT", "SI", "DT", "UMSDR"];

/// The local reply mappers. With a source pair, a sender call that finds the
/// sender cluster full (`UO`, its circuit breaker, which repeats the sender's
/// global cap) gets the answer the sender gives at that cap: a marked
/// `session.busy` with `Retry-After: 1` and the sender's sealing headers, so a
/// page retries it the same way whichever of the two refused it. That mapper
/// comes first among the sender's. A sender call that never reached the
/// sender is `session.unavailable`; one that failed once the sender may have
/// sent it on, or on a protocol error, is a 502 `session.upstream-unavailable`,
/// and one Envoy ended for time a 504 `session.upstream-timeout`, which a page
/// reads as a write that may have landed. Each of these answers carries the
/// sender's sealing headers. A gateway answer on a sender route that no mapper
/// here matches, such as the CSRF refusal or a request Envoy refuses as
/// malformed, carries neither. The sender routes' timeouts outlast the
/// sender's deadline, so the timeout answers come only from a gateway or
/// sender fault.
fn local_reply(sender: Option<&Sender>, functions: bool, machine: bool) -> String {
    let mut order = "local reply configuration, to splice into the host's HTTP connection manager \
                     as its first mappers, in this order: the check's own 503 given back, then the \
                     answer when the check itself fails, then the answer when the service's own \
                     routes under /session/ cannot reach it"
        .to_owned();
    if functions {
        order.push_str(
            ", then the answers when a function's host cannot be reached: before the call is \
             sent, then after it may have been, ended for time, or by a protocol error",
        );
    }
    let order = order.as_str();
    let mut out = match sender {
        None => header(order),
        Some(_) => header(&format!(
            "{order}, then the answer when a source-pair route finds the sender full, then the \
             answer when a source-pair route cannot reach the sender, then the answers when a \
             source-pair call fails after the sender may have sent it on: unreachable, then \
             timed out after the request arrived, then ended for time before it had, then a \
             protocol error"
        )),
    };
    out.push_str("local_reply_config:\n  mappers:\n");
    check_mappers(&mut out);
    if machine {
        mapper_filter(
            &mut out,
            CARRIER_STATUS,
            &["UAEX"],
            Some(&answer_filter(&format!(
                "response.headers['{SESSION_STATUS_HEADER}'] == '504'"
            ))),
        );
        out.push_str("      status_code: 504\n");
    }
    problem_mapper(
        &mut out,
        ProblemKind::Unavailable,
        503,
        &UNREACHABLE_FLAGS,
        Some(&path_prefix_filter(SESSION_PREFIX)),
        &[],
    );
    if functions {
        function_mappers(&mut out, FUNCTIONS_PREFIX);
    }
    if machine {
        function_mappers(&mut out, MACHINE_FUNCTIONS_PREFIX);
    }
    if let Some(sender) = sender {
        let filter = sender_filter(sender);
        problem_mapper(
            &mut out,
            ProblemKind::Busy,
            503,
            &["UO"],
            Some(&filter),
            &[
                ("retry-after", "1"),
                ("x-content-type-options", "nosniff"),
                ("content-security-policy", SENDER_CONTENT_SECURITY_POLICY),
            ],
        );
        // Each answer these mappers write carries the sender's own sealing
        // headers, so a host policy added only where absent does not apply
        // to it. Gateway answers no mapper matches, such as the CSRF
        // refusal, are not sealed.
        let sealed = [
            ("x-content-type-options", "nosniff"),
            ("content-security-policy", SENDER_CONTENT_SECURITY_POLICY),
        ];
        for (kind, status, flags) in [
            (ProblemKind::Unavailable, 503, &SENDER_UNSENT_FLAGS[..]),
            (
                ProblemKind::UpstreamUnavailable,
                503,
                &SENDER_SENT_FLAGS[..],
            ),
            (ProblemKind::UpstreamTimeout, 504, &SENDER_TIMEOUT_FLAGS[..]),
            (
                ProblemKind::UpstreamTimeout,
                408,
                &SENDER_STREAM_TIME_FLAGS[..],
            ),
            (ProblemKind::UpstreamUnavailable, 502, &["UPE"][..]),
        ] {
            problem_mapper(&mut out, kind, status, flags, Some(&filter), &sealed);
        }
    }
    out
}

/// The answers on a function route when the function's host is down, in the
/// shape of the binding's own `function.*` problems. Each matches only
/// Envoy's own flags for an upstream failure, never `UAEX`, so the check's
/// refusals, which Envoy flags `UAEX`, pass as the check gave them. With a
/// function, no module or page holds `/api/functions/`, so a path under it is
/// a function call or the check's 404 for a function that does not exist.
/// The call id the check set reaches the body from the strip's metadata, and
/// the answer header from the head filter, as on every answer to a call.
fn function_mappers(out: &mut String, prefix: &str) {
    let filter = path_prefix_filter(prefix);
    for (problem, status, flags) in [
        (FunctionProblem::NotStarted, 503, &FUNCTION_UNSENT_FLAGS[..]),
        (
            FunctionProblem::UpstreamFailed,
            503,
            &FUNCTION_SENT_FLAGS[..],
        ),
        (
            FunctionProblem::UpstreamFailed,
            504,
            &FUNCTION_TIMEOUT_FLAGS[..],
        ),
        // A host that answers something that is not HTTP.
        (FunctionProblem::UpstreamFailed, 502, &["UPE"][..]),
    ] {
        mapper_filter(out, status, flags, Some(&filter));
        let mut headers = vec![
            ("cache-control", "private, no-store"),
            ("x-content-type-options", "nosniff"),
        ];
        if problem == FunctionProblem::NotStarted {
            headers.push(("retry-after", "1"));
        }
        out.push_str("      headers_to_add:\n");
        for (key, value) in headers {
            out.push_str(&format!(
                "\x20       - header:\n\
                 \x20           key: {key}\n\
                 \x20           value: {}\n\
                 \x20         append_action: OVERWRITE_IF_EXISTS_OR_ADD\n",
                quoted(value)
            ));
        }
        let answer = problem.http_status();
        if answer != status {
            out.push_str(&format!("      status_code: {answer}\n"));
        }
        out.push_str(&format!(
            "\x20     body_format_override:\n\
             \x20       json_format:\n\
             \x20         type: {problem_type}\n\
             \x20         title: {title}\n\
             \x20         status: {answer}\n\
             \x20         code: {code}\n\
             \x20         detail: {detail}\n\
             \x20         traceId: {trace}\n\
             \x20         outcomeUnknown: {unknown}\n\
             \x20       content_type: application/problem+json\n",
            problem_type = quoted(&problem.type_uri()),
            title = quoted(problem.title()),
            code = quoted(&problem.code()),
            detail = quoted(problem.detail()),
            trace = quoted(&format!("%DYNAMIC_METADATA({CALL_NAMESPACE}:id)%")),
            unknown = problem.outcome_unknown(),
        ));
    }
}

/// The CEL extension filter for a local reply mapper: it reads the answer's
/// headers, which a `header_filter` never does, since that reads the
/// request's.
fn answer_filter(expression: &str) -> String {
    format!(
        "\x20           - extension_filter:\n\
         \x20               name: \"envoy.access_loggers.extension_filters.cel\"\n\
         \x20               typed_config:\n\
         \x20                 \"@type\": type.googleapis.com/envoy.extensions.access_loggers.filters.cel.v3.ExpressionFilter\n\
         \x20                 expression: {}\n",
        quoted(expression)
    )
}

/// The first two mappers on a listener behind a Session check. The check
/// and the pass door give their own 503 as [`CARRIER_STATUS`] with
/// [`SESSION_STATUS_HEADER`], since Envoy's HTTP check client drops a 5xx
/// answer whole; the first mapper gives it back its 503 and writes no body,
/// so the check's problem, `Retry-After`, call id and marker pass as the
/// check gave them. The second answers a check that failed, unreachable or
/// with a 5xx of its own that Envoy dropped, as the marked
/// `session.unavailable`, and never an answer the check marked.
fn check_mappers(out: &mut String) {
    mapper_filter(
        out,
        CARRIER_STATUS,
        &["UAEX"],
        Some(&answer_filter(&format!(
            "response.headers['{SESSION_STATUS_HEADER}'] == '503'"
        ))),
    );
    out.push_str("      status_code: 503\n");
    problem_mapper(
        out,
        ProblemKind::Unavailable,
        503,
        &["UAEX"],
        Some(&answer_filter(&format!(
            "!('{ANSWER_MARKER_HEADER}' in response.headers)"
        ))),
        &[],
    );
}

/// A mapper filter for a request path under `prefix`.
fn path_prefix_filter(prefix: &str) -> String {
    format!(
        "\x20           - header_filter:\n\
         \x20               header:\n\
         \x20                 name: \":path\"\n\
         \x20                 string_match:\n\
         \x20                   prefix: {}\n",
        quoted(prefix)
    )
}

/// A mapper filter for a request that a sender route takes: its method and
/// its path, with or without a query. `:path` carries the query, which the
/// route's own match does not read. A call the ordinary Casework route takes
/// matches none, so its failure is never relabelled as the service's.
fn sender_filter(sender: &Sender) -> String {
    let mut out = "\x20           - or_filter:\n\x20               filters:\n".to_owned();
    for route in &sender.routes {
        out.push_str(&format!(
            "\x20                 - and_filter:\n\
             \x20                     filters:\n\
             \x20                       - header_filter:\n\
             \x20                           header:\n\
             \x20                             name: \":method\"\n\
             \x20                             string_match:\n\
             \x20                               exact: {method}\n\
             \x20                       - header_filter:\n\
             \x20                           header:\n\
             \x20                             name: \":path\"\n\
             \x20                             string_match:\n\
             \x20                               safe_regex:\n\
             \x20                                 regex: {path}\n",
            method = quoted(route.shape.method),
            path = quoted(&format!("{}(?:\\?.*)?", route.pattern)),
        ));
    }
    out
}

/// A mapper's filter: Envoy's own `status`, with one of `flags`, and, when
/// given, what `condition` matches.
fn mapper_filter(out: &mut String, status: u16, flags: &[&str], condition: Option<&str>) {
    out.push_str(&format!(
        "\x20   - filter:\n\
         \x20       and_filter:\n\
         \x20         filters:\n\
         \x20           - status_code_filter:\n\
         \x20               comparison:\n\
         \x20                 op: EQ\n\
         \x20                 value:\n\
         \x20                   default_value: {status}\n\
         \x20                   runtime_key: {runtime_key}\n\
         \x20           - response_flag_filter:\n\
         \x20               flags:\n",
        runtime_key = LOCAL_REPLY_RUNTIME_KEY,
    ));
    for flag in flags {
        out.push_str(&format!("                  - {flag}\n"));
    }
    if let Some(condition) = condition {
        out.push_str(condition);
    }
}

/// A mapper that answers Envoy's own `status` with one of `flags`, and, when
/// given, what `condition` matches, with the marked problem `kind`, its
/// status, and the `extra` headers.
fn problem_mapper(
    out: &mut String,
    kind: ProblemKind,
    status: u16,
    flags: &[&str],
    condition: Option<&str>,
    extra: &[(&str, &str)],
) {
    mapper_filter(out, status, flags, condition);
    out.push_str(&format!(
        "\x20     headers_to_add:\n\
         \x20       - header:\n\
         \x20           key: {marker}\n\
         \x20           value: {marker_value}\n\
         \x20         append_action: OVERWRITE_IF_EXISTS_OR_ADD\n\
         \x20       - header:\n\
         \x20           key: cache-control\n\
         \x20           value: no-store\n\
         \x20         append_action: OVERWRITE_IF_EXISTS_OR_ADD\n",
        marker = quoted(ANSWER_MARKER_HEADER),
        marker_value = quoted(ANSWER_MARKER_VALUE),
    ));
    for (key, value) in extra {
        out.push_str(&format!(
            "\x20       - header:\n\
             \x20           key: {key}\n\
             \x20           value: {}\n\
             \x20         append_action: OVERWRITE_IF_EXISTS_OR_ADD\n",
            quoted(value)
        ));
    }
    let answer = kind.http_status();
    if answer != status {
        out.push_str(&format!("      status_code: {answer}\n"));
    }
    out.push_str(&format!(
        "\x20     body_format_override:\n\
         \x20       json_format:\n\
         \x20         type: {problem_type}\n\
         \x20         title: {title}\n\
         \x20         status: {answer}\n\
         \x20         code: {code}\n\
         \x20       content_type: application/problem+json\n",
        problem_type = quoted(&kind.type_uri()),
        title = quoted(kind.title()),
        code = quoted(&kind.code()),
    ));
}

fn parse_fragment(file: &GeneratedFile) -> Result<Value, GatewayError> {
    Reader::new(file.name)
        .scan(file.content.as_bytes())
        .map_err(|report| GatewayError::Refused(vec![report.render_human()]))?
        .map(|node| node.to_json_value())
        .ok_or_else(|| GatewayError::Refused(vec![format!("{} is empty", file.name)]))
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
}

mod verify;
pub use verify::{
    verify_assembled, write_standalone, write_verified_route_inventory, StandaloneTls,
};
#[cfg(feature = "schema")]
pub(crate) use verify::{ROUTE_INVENTORY_API_VERSION, ROUTE_INVENTORY_KIND};

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::json;

    use super::*;
    use crate::config::tests::TEST_PRODUCTION;

    pub(super) const FIXTURE: &str = include_str!("../tests/gateway/runtime.yaml");

    fn golden_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/gateway/golden")
    }

    pub(super) fn fixture() -> RuntimeConfig {
        crate::config::tests::load(FIXTURE).expect("gateway fixture")
    }

    pub(super) fn files(config: &RuntimeConfig) -> Vec<GeneratedFile> {
        generate(config).expect("fragments are rendered for inspection")
    }

    fn file<'a>(files: &'a [GeneratedFile], name: &str) -> &'a str {
        &files
            .iter()
            .find(|file| file.name == name)
            .unwrap_or_else(|| panic!("{name} is generated"))
            .content
    }

    /// The route blocks of `routes.yaml`, each starting at its `- name:` line.
    fn route_blocks(routes: &str) -> Vec<&str> {
        let mut starts: Vec<usize> = routes
            .match_indices("\n- name:")
            .map(|(index, _)| index + 1)
            .collect();
        starts.push(routes.len());
        starts
            .windows(2)
            .map(|pair| &routes[pair[0]..pair[1]])
            .collect()
    }

    fn route_names(routes: &str) -> Vec<String> {
        route_blocks(routes)
            .iter()
            .map(|block| {
                block
                    .lines()
                    .next()
                    .and_then(|line| line.strip_prefix("- name: "))
                    .expect("a route name")
                    .trim_matches('"')
                    .to_owned()
            })
            .collect()
    }

    #[test]
    fn ordinary_gateway_only_forwards_one_bearer_and_strips_source_credentials() {
        let ordinary = crate::config::tests::load(FIXTURE).unwrap();
        let generated = generate(&ordinary).unwrap();
        let filters = sequence(fragment_of(&generated, "http-filters.yaml"));
        let check = &filters[2]["typed_config"];
        assert_eq!(
            check["http_service"]["authorization_response"]["allowed_upstream_headers"]["patterns"],
            json!([{"exact": "authorization"}])
        );
        let routes = sequence(fragment_of(&generated, "routes.yaml"));
        let casework = routes
            .iter()
            .find(|route| route["name"] == "module-casework")
            .unwrap();
        assert_eq!(
            casework["request_headers_to_remove"],
            json!(["cookie", "registry-source-authorization"])
        );
    }

    #[test]
    fn the_fixture_produces_the_committed_files_byte_for_byte() {
        if std::env::var_os("REGISTRY_SESSION_UPDATE_GOLDEN").is_some() {
            fs::create_dir_all(golden_dir()).expect("golden directory");
            for file in files(&fixture()) {
                fs::write(golden_dir().join(file.name), file.content)
                    .expect("gateway fixture output");
            }
        }
        let generated = files(&fixture());
        for file in &generated {
            let committed = fs::read_to_string(golden_dir().join(file.name))
                .unwrap_or_else(|_| panic!("{} is committed", file.name));
            assert_eq!(file.content, committed, "{} differs", file.name);
        }
    }

    #[test]
    fn moving_a_module_to_its_own_audience_changes_no_route() {
        let before = fixture();
        let moved = crate::config::tests::load(&FIXTURE.replacen(
            "    prefix: /api/documents/\n    audience: person",
            "    prefix: /api/documents/\n    audience: https://documents.example/api",
            1,
        ))
        .expect("gateway fixture");
        assert_ne!(
            before.audience_set("citizen"),
            moved.audience_set("citizen"),
            "the audience set is what changes"
        );
        assert_eq!(files(&before), files(&moved));
    }

    #[test]
    fn routes_run_in_the_service_order() {
        let generated = files(&fixture());
        let names = route_names(file(&generated, "routes.yaml"));
        assert_eq!(
            names,
            [
                "registry-session.sign-in",
                "registry-session.callback",
                "registry-session.sign-out",
                "registry-session.me",
                "registry-session.signed-out",
                "registry-session.reserved",
                "module-renew",
                "module-documents",
                "module-functions",
                "module-casework",
                "module-registry",
                "module-data",
                "page-apply",
                "page-staff",
            ]
        );
    }

    #[test]
    fn a_longer_prefix_wins_across_modules_and_pages() {
        let nested = FIXTURE.replacen(
            "  - prefix: /staff/\n    signIn: staff",
            "  - prefix: /api/registry/staff/\n    signIn: staff",
            1,
        );
        let config = crate::config::tests::load(&nested).expect("the nested fixture loads");
        let generated = files(&config);
        let names = route_names(file(&generated, "routes.yaml"));
        let page = names
            .iter()
            .position(|name| name == "page-api-registry-staff")
            .expect("the nested page route");
        let module = names
            .iter()
            .position(|name| name == "module-registry")
            .expect("the module route");
        assert!(page < module, "{names:?}");
    }

    #[test]
    fn check_passes_on_fresh_output_and_fails_naming_the_changed_file() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let root = directory
            .path()
            .canonicalize()
            .expect("canonical directory");
        let runtime = root.join("runtime.yaml");
        fs::write(&runtime, FIXTURE).expect("fixture copy");
        let out = root.join("out");
        run_envoy(&runtime, Mode::Write(&out), TEST_PRODUCTION).expect("files are written");
        run_envoy(&runtime, Mode::Check(&out), TEST_PRODUCTION)
            .expect("fresh output passes the check");

        let path = out.join("routes.yaml");
        let mut bytes = fs::read(&path).expect("routes file");
        bytes.push(b'#');
        fs::write(&path, bytes).expect("changed routes file");
        let error = run_envoy(&runtime, Mode::Check(&out), TEST_PRODUCTION)
            .expect_err("a changed byte fails");
        let GatewayError::Differs(names) = &error else {
            panic!("expected a difference, got {error:?}");
        };
        assert_eq!(names, &["routes.yaml"]);
        assert!(error.to_string().contains("routes.yaml"));

        fs::remove_file(out.join("clusters.yaml")).expect("remove one file");
        let error = run_envoy(&runtime, Mode::Check(&out), TEST_PRODUCTION)
            .expect_err("a missing file fails");
        let GatewayError::Differs(names) = &error else {
            panic!("expected a difference, got {error:?}");
        };
        assert_eq!(names, &["routes.yaml", "clusters.yaml"]);
    }

    #[test]
    fn a_file_without_a_gateway_block_is_refused() {
        let start = FIXTURE.find("gateway:\n").expect("gateway block");
        let end = FIXTURE.find("modules:\n").expect("modules");
        let mut without = format!("{}{}", &FIXTURE[..start], &FIXTURE[end..]);
        let mut lines: Vec<&str> = Vec::new();
        let mut skipping = false;
        for line in without.lines() {
            if line.starts_with("    upstream:") {
                skipping = true;
                continue;
            }
            if skipping && line.starts_with("      ") {
                continue;
            }
            skipping = false;
            lines.push(line);
        }
        without = lines.join("\n");
        let config = crate::config::tests::load(&without).expect("a file without a gateway loads");
        assert!(matches!(
            generate(&config),
            Err(GatewayError::NoGatewayBlock)
        ));
    }

    #[test]
    fn every_route_that_runs_the_check_removes_the_cookie_and_none_matches_the_authority() {
        let generated = files(&fixture());
        let routes = file(&generated, "routes.yaml");
        let mut guarded = 0;
        for block in route_blocks(routes) {
            assert!(
                !block.contains(":authority") && !block.contains("app.example"),
                "the virtual host, not a header match, holds the authority: {block}"
            );
            if block.contains("\"registry-session.check\":") {
                guarded += 1;
                assert!(
                    block.contains("request_headers_to_remove:\n    - \"cookie\"\n"),
                    "{block}"
                );
                assert!(block.contains("\"registry-session.csrf\":"), "{block}");
            }
        }
        assert_eq!(guarded, 8, "six modules and two pages");
    }

    #[test]
    fn public_routes_keep_their_cookies_and_skip_the_check() {
        let generated = files(&fixture());
        let blocks = route_blocks(file(&generated, "routes.yaml"));
        for block in &blocks[..5] {
            assert!(
                block.contains("cluster: \"registry-session-public\""),
                "{block}"
            );
            assert!(
                block.contains("\"registry-session.strip-cookies\":"),
                "{block}"
            );
            assert!(block.contains("\"registry-session.csrf\":"), "{block}");
            assert!(!block.contains("\"registry-session.check\":"), "{block}");
            assert!(block.contains("value: \"no-store\""), "{block}");
            for filter in [
                "\"envoy.filters.http.cors\":",
                "\"envoy.filters.http.basic_auth\":",
                "\"envoy.filters.http.rbac\":",
            ] {
                assert!(block.contains(filter), "{filter} is switched off: {block}");
            }
        }
        let parsed = sequence(fragment_of(&generated, "routes.yaml"));
        for route in &parsed[..5] {
            let strip = &route["typed_per_filter_config"]["registry-session.strip-cookies"];
            assert_eq!(strip["disabled"], json!(true), "{route}");
            assert_eq!(
                strip["@type"],
                json!("type.googleapis.com/envoy.extensions.filters.http.lua.v3.LuaPerRoute")
            );
        }
        let reserved = blocks[5];
        assert!(reserved.contains("prefix: \"/session/\""), "{reserved}");
        assert!(reserved.contains("status: 404"), "{reserved}");
        assert!(!reserved.contains("cluster:"), "{reserved}");
        for filter in [
            "\"envoy.filters.http.cors\":",
            "\"envoy.filters.http.basic_auth\":",
            "\"envoy.filters.http.rbac\":",
        ] {
            assert!(
                reserved.contains(filter),
                "{filter} is switched off on the catch-all: {reserved}"
            );
        }
    }

    #[test]
    fn host_filters_go_off_except_where_an_upstream_keeps_one() {
        let generated = files(&fixture());
        let blocks = route_blocks(file(&generated, "routes.yaml"));
        let data = blocks
            .iter()
            .find(|block| block.starts_with("- name: \"module-data\"\n"))
            .expect("the data route");
        assert!(data.contains("\"envoy.filters.http.cors\":"));
        assert!(data.contains("\"envoy.filters.http.basic_auth\":"));
        assert!(!data.contains("\"envoy.filters.http.rbac\":"), "{data}");
        let registry = blocks
            .iter()
            .find(|block| block.starts_with("- name: \"module-registry\"\n"))
            .expect("the registry route");
        assert!(registry.contains("\"envoy.filters.http.rbac\":"));
        assert!(registry.contains("prefix_rewrite: \"/\""));
        assert!(registry.contains("timeout: 30s"));
        let pages = blocks
            .iter()
            .find(|block| block.starts_with("- name: \"page-apply\"\n"))
            .expect("the page route");
        assert!(pages.contains("value: \"no-cache\""), "{pages}");
        assert!(!pages.contains("prefix_rewrite"), "{pages}");
    }

    #[test]
    fn the_filters_are_named_and_the_check_forwards_only_what_it_needs() {
        let generated = files(&fixture());
        let filters = file(&generated, "http-filters.yaml");
        let order: Vec<&str> = filters
            .lines()
            .filter_map(|line| line.strip_prefix("- name: "))
            .collect();
        assert_eq!(
            order,
            [
                "\"registry-session.strip-source-authorization\"",
                "\"registry-session.csrf\"",
                "\"registry-session.check\"",
                "\"registry-session.strip-cookies\""
            ]
        );
        assert!(filters.contains("path_prefix: \"/check\""));
        assert!(filters.contains("failure_mode_allow: false"));
        assert!(filters.contains("timeout: \"3s\""));
        for header in ["cookie", "origin", "sec-fetch-site", "registry-client"] {
            assert!(
                filters.contains(&format!("- exact: \"{header}\"\n")),
                "{header}"
            );
        }
        for cookie in [
            "__Host-registry-session",
            "registry-session",
            "__Host-registry-signin",
            "registry-signin",
        ] {
            assert!(
                filters.contains(&format!("[\"{}\"] = true", cookie.to_ascii_lowercase())),
                "{cookie}"
            );
        }
    }

    #[test]
    fn the_check_lets_the_marker_through_to_the_browser_and_never_to_the_upstream() {
        let generated = files(&fixture());
        let filters = file(&generated, "http-filters.yaml");
        let (upstream, client) = filters
            .split_once("allowed_client_headers:")
            .expect("both header lists");
        let upstream = upstream
            .split_once("allowed_upstream_headers:")
            .expect("the upstream list")
            .1;
        let client = client.split_once("- name:").expect("the next filter").0;
        assert!(client.contains("- exact: \"registry-session-answer\""));
        for header in ["content-type", "cache-control", "location"] {
            assert!(
                client.contains(&format!("- exact: \"{header}\"")),
                "{header}"
            );
        }
        assert!(!upstream.contains("registry-session-answer"));
        assert!(upstream.contains("- exact: \"authorization\""));
    }

    #[test]
    fn the_local_reply_adds_the_marker_to_the_failed_check_answer() {
        let generated = files(&fixture());
        let reply = file(&generated, "local-reply.yaml");
        assert!(reply.contains("local_reply_config:"));
        assert!(reply.contains("UAEX"));
        assert!(reply.contains("and_filter:"), "status and flag together");
        assert!(reply.contains("status_code_filter:"));
        assert!(reply.contains("response_flag_filter:"));
        assert!(reply.contains("default_value: 503"));
        assert!(reply.contains("key: \"registry-session-answer\""));
        assert!(reply.contains("value: \"1\""));
        assert!(reply.contains("content_type: application/problem+json"));
        assert!(reply.contains("code: \"session.unavailable\""));
        assert!(reply.contains("status: 503"));
        assert_eq!(reply.matches("- filter:").count(), 3, "three mappers");
    }

    #[test]
    fn the_local_reply_marks_an_unreachable_session_route_and_no_other() {
        let generated = files(&fixture());
        let reply = parse_fragment(
            generated
                .iter()
                .find(|file| file.name == "local-reply.yaml")
                .expect("local-reply.yaml"),
        )
        .expect("the fragment parses");
        let mappers = reply
            .pointer("/local_reply_config/mappers")
            .and_then(Value::as_array)
            .expect("mappers");
        assert_eq!(mappers.len(), 3);
        let session = &mappers[2];
        let filters = session
            .pointer("/filter/and_filter/filters")
            .and_then(Value::as_array)
            .expect("an and_filter");
        assert_eq!(filters.len(), 3, "status, flags and path: {filters:?}");
        assert_eq!(
            filters[0].pointer("/status_code_filter/comparison/value/default_value"),
            Some(&json!(503))
        );
        let flags: Vec<&str> = filters[1]
            .pointer("/response_flag_filter/flags")
            .and_then(Value::as_array)
            .expect("flags")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for flag in ["UF", "UH", "UO", "UR", "UC", "URX", "NC", "DF", "LR"] {
            assert!(flags.contains(&flag), "{flag} in {flags:?}");
        }
        assert!(
            !flags.contains(&"UAEX"),
            "the check's answers are mapper 0's and 1's"
        );
        assert_eq!(
            filters[2].pointer("/header_filter/header"),
            Some(&json!({"name": ":path", "string_match": {"prefix": "/session/"}}))
        );
        assert_eq!(session["headers_to_add"], mappers[1]["headers_to_add"]);
        assert_eq!(
            session["body_format_override"],
            mappers[1]["body_format_override"]
        );
    }

    #[test]
    fn a_prefix_without_a_slash_is_matched_at_a_segment_boundary() {
        let generated = files(&fixture());
        let routes = file(&generated, "routes.yaml");
        let renew = route_blocks(routes)
            .into_iter()
            .find(|block| block.starts_with("- name: \"module-renew\""))
            .expect("the renew route");
        assert!(
            renew.contains("  match:\n    path_separated_prefix: \"/api/extension/renew\"\n"),
            "{renew}"
        );
        assert!(renew.contains("    prefix_rewrite: \"/functions/v1/renew\"\n"));
        let functions = route_blocks(routes)
            .into_iter()
            .find(|block| block.starts_with("- name: \"module-functions\""))
            .expect("the functions route");
        assert!(functions.contains("  match:\n    prefix: \"/api/extension/\"\n"));
    }

    #[test]
    fn every_route_but_the_public_ones_removes_the_marker() {
        let generated = files(&fixture());
        let filters = file(&generated, "http-filters.yaml");
        assert!(filters.contains("envoy_on_response"));
        assert!(!filters.contains("headers():remove(\"registry-session-answer\")"));
        assert!(generated
            .iter()
            .all(|file| file.name != "route-config.yaml"));
        let blocks = route_blocks(file(&generated, "routes.yaml"));
        assert_eq!(blocks.len(), 14);
        for (index, block) in blocks.iter().enumerate() {
            let removes =
                block.contains("response_headers_to_remove:\n    - \"registry-session-answer\"\n");
            assert_eq!(removes, index >= 5, "{block}");
        }
    }

    #[test]
    fn clusters_reach_both_listeners() {
        let generated = files(&fixture());
        let clusters = file(&generated, "clusters.yaml");
        assert!(clusters.contains("- name: \"registry-session-public\""));
        assert!(clusters.contains("- name: \"registry-session-check\""));
        assert_eq!(clusters.matches("type: STRICT_DNS").count(), 2);
        assert_eq!(clusters.matches("connect_timeout: 1s").count(), 2);
        assert!(clusters.contains("port_value: 8120"));
        assert!(clusters.contains("port_value: 8121"));
        assert_eq!(
            clusters.matches("address: \"registry-session\"\n").count(),
            2
        );
    }

    #[test]
    fn every_file_says_it_is_generated() {
        for file in files(&fixture()) {
            assert!(
                file.content
                    .starts_with("# Generated by `registry-session gateway envoy`"),
                "{}",
                file.name
            );
            assert!(
                !file.content.contains(" \n"),
                "{} has trailing spaces",
                file.name
            );
            assert!(file.content.ends_with('\n'), "{}", file.name);
        }
    }

    /// The codes of the findings the check reports for `text`.
    fn codes(text: &str) -> Vec<String> {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory
            .path()
            .canonicalize()
            .expect("canonical directory")
            .join("runtime.yaml");
        fs::write(&path, text).expect("runtime file");
        crate::config::check_runtime(&path, true, TEST_PRODUCTION)
            .diagnostics
            .into_iter()
            .map(|diagnostic| diagnostic.code)
            .collect()
    }

    #[test]
    fn the_fixture_has_no_findings() {
        assert_eq!(codes(FIXTURE), Vec::<String>::new());
    }

    #[test]
    fn the_gateway_block_is_refused_where_it_is_wrong() {
        let fixture = FIXTURE;
        let wrong = |from: &str, to: &str| fixture.replacen(from, to, 1);
        for (text, code) in [
            (
                wrong("checkPort: 8121", "checkPort: 8120"),
                "platform.session-runtime.gateway-ports-equal",
            ),
            (
                wrong(
                    "        - envoy.filters.http.rbac\n",
                    "        - envoy.filters.http.lua\n",
                ),
                "platform.session-runtime.unknown-host-filter",
            ),
            (wrong("      cluster: registry\n", ""), "config.missing-key"),
            (
                wrong(
                    "    upstream:\n      cluster: pages\n      timeoutSeconds: 15\n",
                    "",
                ),
                "platform.session-runtime.upstream-missing",
            ),
        ] {
            let found = codes(&text);
            assert!(found.iter().any(|found| found == code), "{code}: {found:?}");
        }
        for (from, to) in [
            (
                "hostFilters:",
                "checkTimeoutMilliseconds: 499\n  hostFilters:",
            ),
            (
                "hostFilters:",
                "checkTimeoutMilliseconds: 10001\n  hostFilters:",
            ),
            ("timeoutSeconds: 60", "timeoutSeconds: 0"),
            ("publicPort: 8120", "publicPort: 70000"),
        ] {
            let found = codes(&wrong(from, to));
            assert!(
                found.iter().any(|found| found == "config.out-of-range"),
                "{to}: {found:?}"
            );
        }
        // The issuer's timeout stays below the shortest check timeout.
        let timeout = fixture
            .replacen(
                "hostFilters:",
                "checkTimeoutMilliseconds: 500\n  hostFilters:",
                1,
            )
            .replacen(
                "  jwks: https://id.example/oauth2/jwks\n",
                "  jwks: https://id.example/oauth2/jwks\n  attemptTimeoutMilliseconds: 400\n",
                1,
            );
        assert_eq!(codes(&timeout), Vec::<String>::new());
    }

    #[test]
    fn an_upstream_without_a_gateway_block_is_refused() {
        let start = FIXTURE.find("gateway:\n").expect("gateway block");
        let end = FIXTURE.find("modules:\n").expect("modules");
        let without = format!("{}{}", &FIXTURE[..start], &FIXTURE[end..]);
        let found = codes(&without);
        assert!(
            found
                .iter()
                .any(|code| code == "platform.session-runtime.upstream-without-gateway"),
            "{found:?}"
        );
    }

    #[test]
    fn the_authority_defaults_to_the_public_origin_and_can_be_set() {
        assert_eq!(
            fixture().gateway_authority().as_deref(),
            Some("app.example")
        );
        let with_port = crate::config::tests::load(&FIXTURE.replacen(
            "publicOrigin: https://app.example",
            "publicOrigin: https://app.example:8443",
            1,
        ))
        .expect("loads");
        assert_eq!(
            with_port.gateway_authority().as_deref(),
            Some("app.example:8443")
        );
        let written = crate::config::tests::load(&FIXTURE.replacen(
            "gateway:\n",
            "gateway:\n  authority: web.example\n",
            1,
        ))
        .expect("loads");
        assert_eq!(written.gateway_authority().as_deref(), Some("web.example"));
        let generated = files(&written);
        assert!(!file(&generated, "routes.yaml").contains("web.example"));
    }

    #[test]
    fn no_generated_route_redirects() {
        let generated = files(&fixture());
        let routes = sequence(fragment_of(&generated, "routes.yaml"));
        assert_eq!(routes.len(), 14);
        assert!(!routes.iter().any(verify::redirects));
    }

    #[test]
    fn the_redirect_detector_sees_a_redirecting_route() {
        let generated = files(&fixture());
        let reserved = sequence(fragment_of(&generated, "routes.yaml"))[5].clone();
        assert!(!verify::redirects(&reserved));
        let mut found = reserved.clone();
        found["direct_response"]["status"] = json!(302);
        assert!(verify::redirects(&found));
        let mut found = reserved.clone();
        found["redirect"] = json!({"path_redirect": "/x"});
        assert!(verify::redirects(&found));
        let guarded = sequence(fragment_of(&generated, "routes.yaml"))[6].clone();
        assert!(!verify::redirects(&guarded));
        let mut found = guarded;
        found["route"]["internal_redirect_policy"] = json!({"max_internal_redirects": 1});
        assert!(verify::redirects(&found));
    }

    #[test]
    fn the_cookie_strip_matches_the_name_in_one_pass_with_no_lazy_pattern() {
        let generated = files(&fixture());
        let filters = file(&generated, "http-filters.yaml");
        assert!(
            !filters.contains(".-"),
            "a lazy pattern backtracks quadratically over a long run of spaces"
        );
        assert!(filters.contains("string.match(pair, \"^%s*([^=]*)\")"));
        assert!(
            filters.contains("string.gmatch(cookie, \"[^;,]+\")"),
            "repeated cookie fields joined with a comma are split too"
        );
    }

    /// A Lua 5.2 or later interpreter on the host. The strip uses only
    /// patterns that read the same in Lua 5.1, LuaJIT and later versions, but
    /// the test drivers iterate their fake header maps through `__pairs`,
    /// which Lua 5.1 and LuaJIT ignore, so under those a driver would see no
    /// header and every check would hold vacuously. The tests that run the
    /// generated Lua are ignored by default; run with `--include-ignored`, a
    /// host without such an interpreter fails them rather than skipping.
    fn lua() -> std::path::PathBuf {
        ["lua5.4", "lua5.3", "lua5.2", "lua"]
            .iter()
            .find_map(|name| {
                let found = std::process::Command::new(name)
                    .args(["-e", "io.write(_VERSION)"])
                    .output()
                    .ok()?;
                let version = String::from_utf8(found.stdout).ok()?;
                let minor = version.strip_prefix("Lua 5.")?.parse::<u32>().ok()?;
                (found.status.success() && minor >= 2).then(|| std::path::PathBuf::from(name))
            })
            .expect("a Lua 5.2 or later interpreter (lua5.4, lua5.3, lua5.2 or lua) on PATH")
    }

    #[test]
    #[ignore = "requires a Lua 5.2 or later interpreter"]
    fn the_cookie_strip_removes_the_services_cookies_when_run() {
        let lua = lua();
        let cases = [
            ("a=1; __Host-registry-session=T; b=2", Some("a=1; b=2")),
            ("__Host-registry-session=T", None),
            ("a=1,__Host-registry-session=T", Some("a=1")),
            ("a=1, registry-signin=F,b=2", Some("a=1; b=2")),
            ("  __Host-registry-signin=F ;c=3  ", Some("c=3")),
            (
                "__Host-registry-session2=x",
                Some("__Host-registry-session2=x"),
            ),
            (
                "x__Host-registry-session=T",
                Some("x__Host-registry-session=T"),
            ),
            (";;  ;", None),
        ];
        let mut script = lua_source(false);
        script.push_str(LUA_BODY_DRIVER);
        for (index, (input, _)) in cases.iter().enumerate() {
            script.push_str(&format!("run({index}, {})\n", quoted(input)));
        }
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("strip.lua");
        fs::write(&path, script).expect("script");
        let output = std::process::Command::new(lua)
            .arg(&path)
            .output()
            .expect("run lua");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let printed = String::from_utf8(output.stdout).expect("utf-8");
        let lines: Vec<&str> = printed.lines().collect();
        assert_eq!(lines.len(), cases.len(), "{printed}");
        for ((input, want), line) in cases.iter().zip(lines) {
            let want = want.map_or_else(|| "removed".to_owned(), |kept| format!("kept {kept}"));
            assert_eq!(
                line.split_once(' ').map(|(_, rest)| rest),
                Some(want.as_str()),
                "{input}"
            );
        }
    }

    /// Runs the strip over one header value with a stand-in for Envoy's
    /// handle, printing what the upstream would receive.
    const LUA_BODY_DRIVER: &str = r#"
function run(index, value)
  local stored = value
  local removed = false
  local headers = {
    get = function(_, _) return stored end,
    remove = function(_, _) removed = true end,
    replace = function(_, _, kept) stored = kept end,
  }
  envoy_on_request({ headers = function(_) return headers end })
  if removed then
    print(index .. " removed")
  else
    print(index .. " kept " .. stored)
  end
end
"#;

    #[test]
    fn page_routes_remove_authorization_with_the_cookie_and_modules_do_not() {
        let generated = files(&fixture());
        for block in route_blocks(file(&generated, "routes.yaml")) {
            if !block.contains("\"registry-session.check\":") {
                continue;
            }
            let page = block.contains("- name: \"page-");
            assert!(block.contains("request_headers_to_remove:\n    - \"cookie\"\n"));
            assert_eq!(block.contains("    - \"authorization\"\n"), page, "{block}");
        }
    }

    #[test]
    fn every_generated_file_is_valid_yaml_and_quotes_its_names() {
        let hostile = FIXTURE
            .replacen("prefix: /apply/", "prefix: /a:b/", 1)
            .replacen("- envoy.filters.http.cors", "- on", 1);
        let config = crate::config::tests::load(&hostile).expect("the fixture loads");
        for file in files(&config) {
            parse_fragment(&file).unwrap_or_else(|_| panic!("{} is not valid YAML", file.name));
            for line in file.content.lines() {
                if let Some(name) = line.trim_start_matches([' ', '-']).strip_prefix("name: ") {
                    if !name.starts_with('"') {
                        assert!(name.starts_with("\":authority\""), "{line}");
                    }
                }
            }
        }
        let generated = files(&config);
        assert!(file(&generated, "routes.yaml").contains("- name: \"page-a:b\"\n"));
        assert!(file(&generated, "routes.yaml").contains("    \"on\":\n"));
        assert!(file(&generated, "clusters.yaml").contains("address: \"registry-session\"\n"));
    }

    fn refusal(config: &RuntimeConfig) -> Vec<String> {
        match generate(config) {
            Err(GatewayError::Refused(findings)) => findings,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn two_routes_that_would_share_a_name_are_refused_naming_both() {
        let mut config = fixture();
        config.pages[0].prefix = "/a/b/".to_owned();
        config.pages[1].prefix = "/a-b/".to_owned();
        let found = refusal(&config);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].contains("/a/b/") && found[0].contains("/a-b/"),
            "{found:?}"
        );
        assert!(found[0].contains("page-a-b"), "{found:?}");
    }

    #[test]
    fn a_prefix_outside_the_path_grammar_is_refused() {
        let mut config = fixture();
        config.pages[0].prefix = "/a//b/".to_owned();
        let found = refusal(&config);
        assert!(
            found.iter().any(|finding| finding.contains("/a//b/")),
            "{found:?}"
        );
    }

    #[test]
    fn the_unavailable_answer_and_the_check_headers_come_from_the_wire_module() {
        let generated = files(&fixture());
        let reply = parse_fragment(
            generated
                .iter()
                .find(|file| file.name == "local-reply.yaml")
                .expect("local reply"),
        )
        .expect("parses");
        let body = reply
            .pointer("/local_reply_config/mappers/1/body_format_override/json_format")
            .expect("the body format");
        let kind = ProblemKind::Unavailable;
        assert_eq!(body["type"], kind.type_uri());
        assert_eq!(body["title"], kind.title());
        assert_eq!(body["code"], kind.code());
        let filters = fragment_of(&generated, "http-filters.yaml");
        let forwarded: Vec<&str> = filters
            .pointer("/2/typed_config/allowed_headers/patterns")
            .and_then(Value::as_array)
            .expect("the forwarded headers")
            .iter()
            .filter_map(|pattern| text(pattern, "exact"))
            .collect();
        assert_eq!(forwarded, CHECK_REQUEST_HEADERS);
        assert_eq!(
            CHECK_REQUEST_HEADERS,
            [
                "cookie",
                "origin",
                "sec-fetch-site",
                "registry-client",
                "registry-source-profile"
            ],
            "the headers the check reads"
        );
    }

    #[test]
    fn a_nested_page_is_routed_as_a_page_by_the_gateway_and_by_the_service() {
        let nested = FIXTURE.replacen(
            "  - prefix: /staff/\n    signIn: staff",
            "  - prefix: /api/registry/staff/\n    signIn: staff",
            1,
        );
        let config = crate::config::tests::load(&nested).expect("the nested fixture loads");
        assert!(matches!(
            config.route("/api/registry/staff/form"),
            Some(crate::config::Route::Page(_))
        ));
        assert!(matches!(
            config.route("/api/registry/records"),
            Some(crate::config::Route::Module(_))
        ));
    }

    #[test]
    fn the_runtime_file_is_never_read_with_the_environment() {
        for (from, to, pointer) in [
            (
                "host: registry-session",
                "host: ${SESSION_TEST_GATEWAY_HOST}",
                "/gateway",
            ),
            (
                "prefix: /api/registry/",
                "prefix: ${SESSION_TEST_PREFIX}",
                "/modules/0/prefix",
            ),
        ] {
            let directory = tempfile::tempdir().expect("temporary directory");
            let root = directory
                .path()
                .canonicalize()
                .expect("canonical directory");
            let runtime = root.join("runtime.yaml");
            fs::write(&runtime, FIXTURE.replacen(from, to, 1)).expect("runtime file");
            let error = run_envoy(&runtime, Mode::Write(&root.join("out")), TEST_PRODUCTION)
                .expect_err("an expression in a gateway member is refused");
            let GatewayError::Deferred(found) = &error else {
                panic!("expected a refusal, got {error:?}");
            };
            assert!(
                found.iter().any(|finding| finding.path == pointer),
                "{found:?}"
            );
            assert!(!root.join("out").exists(), "nothing was written");
        }
    }

    #[test]
    fn an_expression_in_a_member_the_fragments_ignore_is_allowed() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let root = directory
            .path()
            .canonicalize()
            .expect("canonical directory");
        let runtime = root.join("runtime.yaml");
        fs::write(
            &runtime,
            FIXTURE.replacen(
                "path: /var/lib/session/audit.jsonl",
                "path: ${SESSION_TEST_AUDIT}",
                1,
            ),
        )
        .expect("runtime file");
        run_envoy(&runtime, Mode::Write(&root.join("out")), TEST_PRODUCTION)
            .expect("the fragments are written");
    }

    #[test]
    fn a_host_filter_may_not_name_the_services_own_filters_or_the_router() {
        for reserved in [
            "registry-session.check",
            "registry-session.csrf",
            "registry-session.strip-cookies",
            "envoy.filters.http.router",
        ] {
            let text = FIXTURE.replacen(
                "    - envoy.filters.http.rbac\n",
                &format!("    - {reserved}\n"),
                1,
            );
            let found = codes(&text);
            assert!(
                found
                    .iter()
                    .any(|code| code == "platform.session-runtime.reserved-host-filter"),
                "{reserved}: {found:?}"
            );
        }
    }

    #[test]
    fn an_upper_case_authority_is_refused() {
        let text = FIXTURE.replacen("gateway:\n", "gateway:\n  authority: App.Example\n", 1);
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory
            .path()
            .canonicalize()
            .expect("canonical directory")
            .join("runtime.yaml");
        fs::write(&path, &text).expect("runtime file");
        let found = crate::config::check_runtime(&path, true, TEST_PRODUCTION).diagnostics;
        assert!(
            found
                .iter()
                .any(|diagnostic| diagnostic.path == "/gateway/authority"
                    && diagnostic.message.contains("lower-case")),
            "{found:?}"
        );
    }

    /// [`FIXTURE`] with a source pair on its Casework module. The deadline and
    /// the cap differ from their defaults, so the route timeout and the
    /// circuit breaker show that they are derived from them.
    pub(super) fn paired_fixture_text() -> String {
        let mut text = FIXTURE.to_owned();
        for (from, to) in [
            (
                "checkListener: 10.0.0.5:8121\n",
                "checkListener: 10.0.0.5:8121\nsenderListener: 10.0.0.5:8122\n",
            ),
            (
                "    checkPort: 8121\n",
                "    checkPort: 8121\n    senderPort: 8122\n",
            ),
            (
                "    signIns: [staff]\n    upstream:\n      cluster: casework\n",
                "    signIns: [staff]\n    sourcePair:\n      sourceAudience: person\n      \
                 sourceProfiles:\n        staff: proposal-reviewer\n      peer: \
                 https://casework.internal:8543/\n      caBundleRef: \
                 secret:file/casework-ca.pem\n      deadlineSeconds: 14\n      \
                 maximumConcurrentSends: 24\n    upstream:\n      cluster: casework\n",
            ),
        ] {
            assert_eq!(text.matches(from).count(), 1, "{from}");
            text = text.replacen(from, to, 1);
        }
        text
    }

    pub(super) fn paired_fixture() -> RuntimeConfig {
        crate::config::tests::load(&paired_fixture_text()).expect("paired gateway fixture")
    }

    const SENDER_PREFIX: &str = "registry-session.sender.";
    const TASK: &str = "00000000-0000-4000-8000-00000000000a";

    /// A request path for `shape` under `prefix`, with [`TASK`] for every
    /// identifier.
    fn shape_path(prefix: &str, shape: &crate::sender::shapes::Shape) -> String {
        let mut path = prefix.trim_end_matches('/').to_owned();
        for segment in shape.path[1..].split('/') {
            path.push('/');
            path.push_str(if segment.starts_with('{') {
                TASK
            } else {
                segment
            });
        }
        path
    }

    /// The generated sender routes, parsed, in output order.
    pub(super) fn sender_routes_of(config: &RuntimeConfig) -> Vec<Value> {
        sequence(fragment_of(&files(config), "routes.yaml"))
            .into_iter()
            .filter(|route| text(route, "name").is_some_and(|name| name.starts_with(SENDER_PREFIX)))
            .collect()
    }

    /// The route's path pattern as a whole-string Rust regex. Envoy's RE2
    /// matches the whole path too; the pattern uses only syntax both read
    /// alike.
    fn path_pattern(route: &Value) -> regex::Regex {
        let pattern = route
            .pointer("/match/safe_regex/regex")
            .and_then(Value::as_str)
            .expect("a safe_regex path match");
        regex::Regex::new(&format!("^(?:{pattern})$")).expect("the pattern compiles")
    }

    fn route_method(route: &Value) -> &str {
        route
            .pointer("/match/headers/0/string_match/exact")
            .and_then(Value::as_str)
            .expect("a method match")
    }

    /// The names of the sender routes `method` and `path` would match.
    pub(super) fn matching_sender_routes(
        routes: &[Value],
        method: &str,
        path: &str,
    ) -> Vec<String> {
        routes
            .iter()
            .filter(|route| route_method(route) == method && path_pattern(route).is_match(path))
            .map(|route| text(route, "name").expect("a name").to_owned())
            .collect()
    }

    fn assert_golden(directory: &Path, config: &RuntimeConfig) {
        if std::env::var_os("REGISTRY_SESSION_UPDATE_GOLDEN").is_some() {
            fs::create_dir_all(directory).expect("golden directory");
            for file in files(config) {
                fs::write(directory.join(file.name), file.content).expect("gateway fixture output");
            }
        }
        for file in &files(config) {
            let committed = fs::read_to_string(directory.join(file.name))
                .unwrap_or_else(|_| panic!("{} is committed", file.name));
            assert_eq!(file.content, committed, "{} differs", file.name);
        }
    }

    // The gateway's part of the service functions.

    /// [`FIXTURE`] with a `renew` function the citizen and staff may call,
    /// reaching BReg and Casework, its pass listener and internal listener.
    /// The complete runtime file with a `renew` function the citizen and
    /// staff may call, reaching BReg and Casework, its pass listener and
    /// internal listener: the reference for a host recipe's function block.
    pub(super) const FUNCTIONS_FIXTURE: &str =
        include_str!("../tests/gateway/runtime-functions.yaml");

    pub(super) fn functions_fixture_text() -> String {
        FUNCTIONS_FIXTURE.to_owned()
    }

    pub(super) fn functions_fixture() -> RuntimeConfig {
        crate::config::tests::load(&functions_fixture_text()).expect("the functions fixture loads")
    }

    #[test]
    fn the_functions_fixture_is_a_complete_runtime_file_without_a_finding() {
        assert_eq!(
            crate::config::tests::findings_of(FUNCTIONS_FIXTURE),
            Vec::<(String, String)>::new()
        );
        let config = functions_fixture();
        assert_eq!(config.functions().len(), 1);
        assert_eq!(config.passes().per_session.get(), 16);
    }

    #[test]
    fn the_functions_fixture_produces_the_committed_files_byte_for_byte() {
        assert_golden(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/gateway/golden-functions"),
            &functions_fixture(),
        );
    }

    #[test]
    fn the_machine_gateway_routes_to_its_own_check_and_rewrites_the_function_path() {
        let config =
            crate::config::tests::load(include_str!("../tests/gateway/runtime-machine.yaml"))
                .expect("the machine fixture loads");
        let generated = files(&config);
        let routes = sequence(fragment_of(&generated, "routes.yaml"));
        let route = routes
            .iter()
            .find(|route| route["match"]["path_separated_prefix"] == "/api/machine/functions/renew")
            .expect("a machine function route");
        assert_eq!(route["route"]["prefix_rewrite"], "/api/functions/renew");
        assert_eq!(route["route"]["cluster"], FUNCTIONS_CLUSTER);
        assert_eq!(
            route["typed_per_filter_config"]["registry-session.machine"]["check_settings"],
            json!({})
        );
        let filters = sequence(fragment_of(&generated, "http-filters.yaml"));
        let filter = filters
            .iter()
            .find(|f| f["name"] == "registry-session.machine")
            .expect("a machine check");
        assert_eq!(
            filter["typed_config"]["http_service"]["path_prefix"],
            "/machine"
        );
        assert_eq!(
            filter["typed_config"]["disallowed_headers"]["patterns"],
            json!([{"exact": "cookie"}])
        );
        assert!(filter["typed_config"]["allowed_headers"]["patterns"]
            .as_array()
            .expect("header rules")
            .contains(&json!({"exact": "idempotency-key"})));
        assert!(file(&generated, "clusters.yaml").contains("registry-session-machine"));
    }

    #[test]
    fn the_machine_gateway_restores_the_coordinators_504() {
        let machine = GeneratedFile {
            name: "local-reply.yaml",
            content: local_reply(None, true, true),
        };
        let document = parse_fragment(&machine).expect("valid YAML");
        assert!(document["local_reply_config"]["mappers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|mapper| {
                mapper["status_code"] == 504
                    && mapper.pointer("/filter/and_filter/filters/0/status_code_filter/comparison/value/default_value") == Some(&json!(CARRIER_STATUS))
                    && mapper.pointer("/filter/and_filter/filters/1/response_flag_filter/flags") == Some(&json!(["UAEX"]))
                    && mapper.pointer("/filter/and_filter/filters/2/extension_filter/typed_config/expression") == Some(&json!("response.headers['registry-session-status'] == '504'"))
                    && mapper.get("body_format_override").is_none()
            }));
        assert!(!local_reply(None, true, false)
            .contains("response.headers['registry-session-status'] == '504'"));
    }

    #[test]
    #[ignore = "requires a Lua 5.2 or later interpreter"]
    fn machine_access_logs_use_the_route_below_the_door_prefix() {
        let config =
            crate::config::tests::load(include_str!("../tests/gateway/runtime-machine.yaml"))
                .expect("the machine fixture loads");
        let filters = fragment_of(&files(&config), "http-filters.yaml");
        let mut script = filters[0]["typed_config"]["default_source_code"]["inline_string"]
            .as_str()
            .expect("Lua")
            .to_owned();
        script.push_str(HEADERS_DRIVER);
        script.push_str(
            "run('request', {{':path', '/api/machine/functions/renew/item123?omit=yes'}})\n",
        );
        let lines = run_lua(&lua(), &script);
        assert_eq!(
            lines[0].rsplit_once(" | ").expect("log metadata").1,
            format!("{LOG_NAMESPACE}.route=/renew/{{id}}")
        );
    }

    #[test]
    fn review_listener_only_routes_source_reads_to_the_fixed_breg_cluster() {
        let config =
            crate::config::tests::load(include_str!("../tests/gateway/runtime-review.yaml"))
                .expect("the review fixture loads");
        let generated = files(&config);
        let review = fragment_of(&generated, "review-listener.yaml");
        let manager = &review["filter_chains"][0]["filters"][0]["typed_config"];
        let routes = manager["route_config"]["virtual_hosts"][0]["routes"]
            .as_array()
            .expect("routes");
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0]["match"], json!({"prefix": "/source/"}));
        assert_eq!(
            routes[0]["route"],
            json!({
                "cluster": "registry", "prefix_rewrite": "/", "timeout": "30s",
            })
        );
        assert_eq!(routes[1]["direct_response"]["status"], 404);
        let filter = &manager["http_filters"][1]["typed_config"];
        let check = &filter["http_service"];
        assert_eq!(check["path_prefix"], "/review");
        assert_eq!(
            filter["allowed_headers"]["patterns"],
            json!([{"exact": "authorization"}])
        );
        assert_eq!(
            check["authorization_response"]["allowed_upstream_headers"]["patterns"],
            json!([{"exact": "authorization"}])
        );
        assert!(!file(&generated, "routes.yaml").contains("prefix: \"/source/\""));
    }

    #[test]
    fn the_review_fixture_produces_the_committed_files_byte_for_byte() {
        assert_golden(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/gateway/golden-review"),
            &crate::config::tests::load(include_str!("../tests/gateway/runtime-review.yaml"))
                .expect("the review fixture loads"),
        );
    }

    #[test]
    fn the_review_route_keeps_bregs_native_path_with_any_public_module_rewrite() {
        let config = include_str!("../tests/gateway/runtime-review.yaml").replacen(
            "cluster: registry\n      prefixRewrite: /\n",
            "cluster: registry\n      prefixRewrite: /v1/\n",
            1,
        );
        assert!(config.contains("prefixRewrite: /v1/"));
        let generated = files(&crate::config::tests::load(&config).expect("review configuration"));
        let route = &fragment_of(&generated, "review-listener.yaml")["filter_chains"][0]["filters"]
            [0]["typed_config"]["route_config"]["virtual_hosts"][0]["routes"][0];
        assert_eq!(route["match"]["prefix"], "/source/");
        assert_eq!(route["route"]["cluster"], "registry");
        assert_eq!(route["route"]["prefix_rewrite"], "/");
    }

    #[test]
    fn without_functions_there_is_no_internal_listener_pass_cluster_or_call_header() {
        let generated = files(&fixture());
        assert!(generated
            .iter()
            .all(|file| file.name != "internal-listener.yaml"));
        assert!(!file(&generated, "clusters.yaml").contains(PASS_CLUSTER));
        assert!(!file(&generated, "clusters.yaml").contains(FUNCTIONS_CLUSTER));
        assert!(!file(&generated, "http-filters.yaml").contains("registry-call-"));
    }

    #[test]
    fn a_function_call_carries_only_the_call_headers_and_its_route_is_sealed() {
        let generated = files(&functions_fixture());
        let filters = sequence(fragment_of(&generated, "http-filters.yaml"));
        let check = &filters[2]["typed_config"];
        assert_eq!(
            check["http_service"]["authorization_response"]["allowed_upstream_headers"]["patterns"],
            json!([
                {"exact": "authorization"},
                {"exact": "registry-call-pass"},
                {"exact": "registry-call-id"},
                {"exact": "registry-call-timeout"},
                {"exact": "registry-call-caller"},
                {"exact": "traceparent"},
            ])
        );
        let routes = sequence(fragment_of(&generated, "routes.yaml"));
        let names: Vec<&str> = routes
            .iter()
            .filter_map(|route| text(route, "name"))
            .collect();
        let renew = names
            .iter()
            .position(|name| *name == "function-renew")
            .expect("the function route");
        let casework = names
            .iter()
            .position(|name| *name == "module-casework")
            .expect("casework");
        assert!(renew < casework, "the longer prefix comes first: {names:?}");
        let route = &routes[renew];
        assert_eq!(
            route["match"],
            json!({"path_separated_prefix": "/api/functions/renew"})
        );
        // To the one function host, at the public path. Two seconds past
        // the host's own deadline, so the host's timeout answer is the one
        // the page reads, and never a retry.
        assert_eq!(
            route["route"],
            json!({"cluster": FUNCTIONS_CLUSTER, "timeout": "22s",
                   "retry_policy": {"num_retries": 0}})
        );
        assert_eq!(
            route["request_headers_to_remove"],
            json!(["cookie", "authorization", "registry-source-authorization"])
        );
        assert_eq!(
            route["response_headers_to_add"],
            json!([
                {
                    "header": {"key": "x-content-type-options", "value": "nosniff"},
                    "append_action": "OVERWRITE_IF_EXISTS_OR_ADD",
                },
                {
                    "header": {"key": "cache-control", "value": "private, no-store"},
                    "append_action": "ADD_IF_ABSENT",
                },
            ])
        );
        // A function's own cookies pass; the strip removes the service's.
        assert_eq!(
            route["response_headers_to_remove"],
            json!(["registry-session-answer", "registry-source-authorization"])
        );
        let per_filter = route["typed_per_filter_config"]
            .as_object()
            .expect("per-filter configuration");
        assert!(per_filter.contains_key(CSRF_FILTER));
        assert!(per_filter.contains_key(CHECK_FILTER));
        assert!(!per_filter.contains_key(STRIP_FILTER));
        for filter in [
            "envoy.filters.http.cors",
            "envoy.filters.http.basic_auth",
            "envoy.filters.http.rbac",
        ] {
            assert_eq!(per_filter[filter]["disabled"], json!(true), "{filter}");
        }
    }

    /// A path under the functions' prefix that no function holds reaches the
    /// check, which answers 404 `session.not-found`, and never a host route
    /// or a page above it. The route comes after every function route, and
    /// its own 404 is never reached.
    #[test]
    fn a_path_no_function_holds_goes_to_the_check_after_every_function_route() {
        let config = crate::config::tests::load(&functions_fixture_text().replace(
            "pages:\n",
            "pages:\n  - prefix: /api/\n    signIn: citizen\n    upstream:\n      cluster: pages\n",
        ))
        .expect("a page at /api/");
        let generated = files(&config);
        let routes = sequence(fragment_of(&generated, "routes.yaml"));
        let under: Vec<(usize, &str)> = routes
            .iter()
            .enumerate()
            .filter(|(_, route)| {
                ["prefix", "path_separated_prefix"].iter().any(|key| {
                    route["match"][*key]
                        .as_str()
                        .is_some_and(|prefix| prefix.starts_with("/api/functions"))
                })
            })
            .map(|(index, route)| (index, text(route, "name").expect("name")))
            .collect();
        let (last, name) = *under.last().expect("routes under the prefix");
        assert_eq!(name, UNKNOWN_FUNCTION_ROUTE);
        assert_eq!(under.len(), config.functions().len() + 1, "{under:?}");
        let route = &routes[last];
        assert_eq!(route["match"], json!({"prefix": FUNCTIONS_PREFIX}));
        assert_eq!(route["direct_response"], json!({"status": 404}));
        assert!(route.get("route").is_none());
        // Before the page at `/api/`, which would hold it otherwise.
        let page = routes
            .iter()
            .position(|route| route["match"]["prefix"] == json!("/api/"))
            .expect("the page at /api/");
        assert!(last < page);
        // Its headers are handled as a function route's.
        assert_eq!(
            route["request_headers_to_remove"],
            json!(["cookie", "authorization", "registry-source-authorization"])
        );
        assert_eq!(
            route["response_headers_to_remove"],
            json!(["registry-session-answer", "registry-source-authorization"])
        );
        let per_filter = route["typed_per_filter_config"]
            .as_object()
            .expect("per-filter configuration");
        assert!(per_filter.contains_key(CHECK_FILTER));
        assert!(per_filter.contains_key(CSRF_FILTER));
        assert!(!per_filter.contains_key(STRIP_FILTER));
        for filter in [
            "envoy.filters.http.cors",
            "envoy.filters.http.basic_auth",
            "envoy.filters.http.rbac",
        ] {
            assert_eq!(per_filter[filter]["disabled"], json!(true), "{filter}");
        }
        // Without functions, a module may hold the prefix and there is no
        // such route.
        assert!(!file(&files(&fixture()), "routes.yaml").contains(UNKNOWN_FUNCTION_ROUTE));
    }

    #[test]
    fn the_internal_listener_routes_only_the_reached_products_through_the_pass_door() {
        let generated = files(&functions_fixture());
        let listener = parse_fragment(
            generated
                .iter()
                .find(|file| file.name == "internal-listener.yaml")
                .expect("the internal listener"),
        )
        .expect("valid YAML");
        assert_eq!(listener["name"], json!(INTERNAL_LISTENER));
        assert_eq!(
            listener["address"],
            json!({"pipe": {"path": "/run/registry/doors/functions.sock"}})
        );
        let chains = listener["filter_chains"].as_array().expect("chains");
        assert_eq!(chains.len(), 1);
        let filters = chains[0]["filters"].as_array().expect("filters");
        assert_eq!(filters.len(), 1);
        let manager = &filters[0]["typed_config"];
        assert_eq!(manager["normalize_path"], json!(false));
        assert_eq!(manager["merge_slashes"], json!(false));
        assert_eq!(
            manager["path_with_escaped_slashes_action"],
            json!("REJECT_REQUEST")
        );
        let hosts = manager["route_config"]["virtual_hosts"]
            .as_array()
            .expect("virtual hosts");
        assert_eq!(hosts.len(), 1);
        let routes = hosts[0]["routes"].as_array().expect("routes");
        let shape: Vec<(&str, &Value)> = routes
            .iter()
            .map(|route| (text(route, "name").expect("name"), &route["match"]))
            .collect();
        assert_eq!(
            shape,
            [
                (
                    "registry-session.internal.release",
                    &json!({"path": "/registry-call-pass"})
                ),
                (
                    "registry-session.internal.product-casework",
                    &json!({"prefix": "/products/casework/"})
                ),
                (
                    "registry-session.internal.product-permits",
                    &json!({"prefix": "/products/permits/"})
                ),
                (
                    "registry-session.internal.reserved",
                    &json!({"prefix": "/"})
                ),
            ]
        );
        assert_eq!(routes[0]["direct_response"], json!({"status": 404}));
        assert_eq!(routes[3]["direct_response"], json!({"status": 404}));
        assert_eq!(
            routes[2]["route"],
            json!({"cluster": "registry", "prefix_rewrite": "/", "timeout": "30s"})
        );
        for route in &routes[1..3] {
            assert_eq!(
                route["request_headers_to_remove"],
                json!(["cookie", "registry-source-authorization"])
            );
            assert_eq!(
                route["response_headers_to_remove"],
                json!(["registry-session-answer", "registry-source-authorization"])
            );
            assert!(route.get("typed_per_filter_config").is_none());
        }
        let chain = manager["http_filters"].as_array().expect("filters");
        let names: Vec<&str> = chain
            .iter()
            .filter_map(|filter| text(filter, "name"))
            .collect();
        assert_eq!(
            names,
            [
                SOURCE_STRIP_FILTER,
                PASS_FILTER,
                "envoy.filters.http.router"
            ]
        );
        let head = sequence(fragment_of(&generated, "http-filters.yaml"));
        // The public chain's head filter, with the internal door's prefix.
        let public = serde_json::to_string(&head[0]).expect("json").replace(
            &quoted(PUBLIC_DOOR_PATTERN)[1..PUBLIC_DOOR_PATTERN.len() + 1],
            &quoted(INTERNAL_DOOR_PATTERN)[1..INTERNAL_DOOR_PATTERN.len() + 1],
        );
        assert_ne!(chain[0], head[0]);
        assert_eq!(
            serde_json::to_string(&chain[0]).expect("json"),
            public,
            "the same head filter as the public chain"
        );
        let pass = &chain[1]["typed_config"];
        assert_eq!(pass["failure_mode_allow"], json!(false));
        assert!(pass.get("disabled").is_none() && chain[1].get("disabled").is_none());
        assert_eq!(
            pass["http_service"]["server_uri"]["cluster"],
            json!(PASS_CLUSTER)
        );
        assert_eq!(pass["http_service"]["path_prefix"], json!("/pass"));
        assert_eq!(
            pass["http_service"]["authorization_response"]["allowed_upstream_headers"]["patterns"],
            json!([{"exact": "authorization"}, {"exact": "traceparent"}])
        );
        // What the binding sends, and the two the door reads only to refuse.
        assert_eq!(
            pass["allowed_headers"]["patterns"],
            json!([
                {"exact": "authorization"},
                {"exact": "registry-function-authority"},
                {"exact": "registry-declaration-digest"},
                {"exact": "registry-bundle-digest"},
                {"exact": "registry-function-status"},
                {"exact": "cookie"},
                {"exact": "registry-source-profile"},
            ])
        );
        let clusters = sequence(fragment_of(&generated, "clusters.yaml"));
        let cluster = clusters
            .iter()
            .find(|cluster| cluster["name"] == PASS_CLUSTER)
            .expect("the pass cluster");
        assert_eq!(
            cluster.pointer(
                "/load_assignment/endpoints/0/lb_endpoints/0/endpoint/address/socket_address"
            ),
            Some(&json!({"address": "registry-session", "port_value": 8124}))
        );
        // No more swaps in flight than passes may be live.
        assert_eq!(
            cluster["circuit_breakers"],
            json!({"thresholds": [{"priority": "DEFAULT", "max_connections": 1024,
                   "max_pending_requests": 1024, "max_requests": 1024, "max_retries": 0}]})
        );
        // A door the gateway cannot reach is the service's marked answer.
        let manager = &listener["filter_chains"][0]["filters"][0]["typed_config"];
        let mappers = manager
            .pointer("/local_reply_config/mappers")
            .and_then(Value::as_array)
            .expect("the internal listener's mappers");
        // The door's own 503s are restored first, as on the public listener.
        assert_eq!(mappers.len(), 2);
        let local = parse_fragment(
            generated
                .iter()
                .find(|file| file.name == "local-reply.yaml")
                .expect("local replies"),
        )
        .expect("valid YAML");
        assert_eq!(mappers[0], local["local_reply_config"]["mappers"][0]);
        assert_eq!(mappers[1], local["local_reply_config"]["mappers"][1]);
        assert!(serde_json::to_string(&mappers[1])
            .expect("json")
            .contains("UAEX"));
    }

    #[test]
    fn the_check_never_receives_a_bearer_and_hands_back_retry_after() {
        for config in [fixture(), functions_fixture(), paired_fixture()] {
            let generated = files(&config);
            let filters = sequence(fragment_of(&generated, "http-filters.yaml"));
            let check = &filters
                .iter()
                .find(|filter| text(filter, "name") == Some(CHECK_FILTER))
                .expect("the check")["typed_config"];
            assert_eq!(
                check["disallowed_headers"],
                json!({"patterns": [{"exact": "authorization"}]})
            );
            let client = check
                .pointer("/http_service/authorization_response/allowed_client_headers/patterns")
                .and_then(Value::as_array)
                .expect("client headers");
            for name in ["retry-after", "registry-session-status"] {
                assert!(client.contains(&json!({"exact": name})), "{name}");
            }
        }
    }

    /// Session's own 5xx arrives as the carrier status with its real status
    /// in a header. The mapper that gives it back comes first, on both
    /// listeners, and only the carrier with the check's flag and that header
    /// matches it. It writes no body, so the check's problem, `Retry-After`,
    /// the call id and the marker pass as the check gave them.
    #[test]
    fn the_checks_own_503_is_restored_first_on_both_listeners() {
        for config in [fixture(), functions_fixture(), paired_fixture()] {
            let generated = files(&config);
            let local = parse_fragment(
                generated
                    .iter()
                    .find(|file| file.name == "local-reply.yaml")
                    .expect("local replies"),
            )
            .expect("valid YAML");
            let restoring = &local["local_reply_config"]["mappers"][0];
            assert_eq!(
                restoring,
                &json!({
                    "filter": {"and_filter": {"filters": [
                        {"status_code_filter": {"comparison": {"op": "EQ", "value": {
                            "default_value": 424,
                            "runtime_key": LOCAL_REPLY_RUNTIME_KEY}}}},
                        {"response_flag_filter": {"flags": ["UAEX"]}},
                        {"extension_filter": {
                            "name": "envoy.access_loggers.extension_filters.cel",
                            "typed_config": {
                                "@type": "type.googleapis.com/envoy.extensions.access_loggers.filters.cel.v3.ExpressionFilter",
                                "expression": "response.headers['registry-session-status'] == '503'"}}},
                    ]}},
                    "status_code": 503,
                })
            );
            // The check unreachable: a 503 the check did not mark.
            let unreachable = &local["local_reply_config"]["mappers"][1];
            assert_eq!(
                unreachable.pointer("/filter/and_filter/filters/2"),
                Some(&json!({"extension_filter": {
                    "name": "envoy.access_loggers.extension_filters.cel",
                    "typed_config": {
                        "@type": "type.googleapis.com/envoy.extensions.access_loggers.filters.cel.v3.ExpressionFilter",
                        "expression": "!('registry-session-answer' in response.headers)"}}}))
            );
            assert_eq!(
                unreachable.pointer("/body_format_override/json_format/code"),
                Some(&json!("session.unavailable"))
            );
        }
        // The head filter takes the carried status off every answer, with
        // or without functions.
        let filters = file(&files(&fixture()), "http-filters.yaml").to_owned();
        assert!(
            filters.contains("handle:headers():remove(\"registry-session-status\")"),
            "{filters}"
        );
        let generated = files(&functions_fixture());
        let listener = fragment_of(&generated, "internal-listener.yaml");
        let filters = listener
            .pointer("/filter_chains/0/filters/0/typed_config/http_filters")
            .and_then(Value::as_array)
            .expect("the internal listener's filters");
        let pass = filters
            .iter()
            .find(|filter| text(filter, "name") == Some(PASS_FILTER))
            .expect("the pass filter");
        assert_eq!(
            pass.pointer(
                "/typed_config/http_service/authorization_response/allowed_client_headers/patterns"
            ),
            Some(&json!([
                {"exact": "content-type"},
                {"exact": "cache-control"},
                {"exact": "registry-session-answer"},
                {"exact": "retry-after"},
                {"exact": "registry-session-status"},
            ]))
        );
    }

    /// The cluster that reaches the function host, from the generated
    /// clusters of `config`.
    fn function_host_cluster(config: &RuntimeConfig) -> Value {
        sequence(fragment_of(&files(config), "clusters.yaml"))
            .into_iter()
            .find(|cluster| cluster["name"] == FUNCTIONS_CLUSTER)
            .expect("the function host cluster")
    }

    #[test]
    fn every_function_reaches_the_one_function_host() {
        let cluster = function_host_cluster(&functions_fixture());
        assert_eq!(
            cluster,
            json!({
                "name": FUNCTIONS_CLUSTER,
                "type": "STATIC",
                "connect_timeout": "1s",
                "load_assignment": {
                    "cluster_name": FUNCTIONS_CLUSTER,
                    "endpoints": [{"lb_endpoints": [{"endpoint": {"address": {
                        "pipe": {"path": "/run/registry/functions/host.sock"}
                    }}}]}],
                },
            })
        );
        // A socket address is resolved as the service's own clusters are.
        for (address, host, port) in [
            ("function-host:8080", "function-host", 8080),
            ("10.0.0.7:8080", "10.0.0.7", 8080),
            ("\"[::1]:8080\"", "::1", 8080),
        ] {
            let text = functions_fixture_text().replace(
                "    address: unix:/run/registry/functions/host.sock\n",
                &format!("    address: {address}\n"),
            );
            let cluster = function_host_cluster(&crate::config::tests::load(&text).expect("loads"));
            assert_eq!(cluster["type"], json!("STRICT_DNS"), "{address}");
            assert_eq!(
                cluster.pointer(
                    "/load_assignment/endpoints/0/lb_endpoints/0/endpoint/address/socket_address"
                ),
                Some(&json!({"address": host, "port_value": port})),
                "{address}"
            );
        }
        // Two functions share the cluster, each at its own public path.
        let two = functions_fixture_text().replace(
            "pages:\n",
            "    status:\n      prefix: /api/functions/status\n      callers:\n        \
             page:\n          signIns: [citizen]\npages:\n",
        );
        let generated = files(&crate::config::tests::load(&two).expect("loads"));
        let routes = sequence(fragment_of(&generated, "routes.yaml"));
        for name in ["function-renew", "function-status"] {
            let route = routes
                .iter()
                .find(|route| text(route, "name") == Some(name))
                .expect("the function route");
            assert_eq!(
                route["route"]["cluster"],
                json!(FUNCTIONS_CLUSTER),
                "{name}"
            );
            assert!(route["route"].get("prefix_rewrite").is_none(), "{name}");
        }
    }

    /// The internal routes of `text`, by name, each with its match and
    /// route.
    fn internal_routes(runtime: &str) -> Vec<(String, Value, Value)> {
        let generated = files(&crate::config::tests::load(runtime).expect("loads"));
        let listener = fragment_of(&generated, "internal-listener.yaml");
        listener
            .pointer("/filter_chains/0/filters/0/typed_config/route_config/virtual_hosts/0/routes")
            .and_then(Value::as_array)
            .expect("routes")
            .iter()
            .map(|route| {
                (
                    text(route, "name").expect("name").to_owned(),
                    route["match"].clone(),
                    route["route"].clone(),
                )
            })
            .collect()
    }

    /// A product is reached at `/products/<product>` as its module's public
    /// route reaches it: the same matching, and the module's path in place
    /// of the product's prefix.
    #[test]
    fn a_product_route_gives_the_module_the_path_its_public_route_gives() {
        // Without a prefixRewrite the module sees its own public prefix; a
        // prefix without a closing / holds that path too.
        let text = functions_fixture_text()
            .replace(
                "    prefix: /api/registry/\n    audience: person\n    upstream:\n      \
                 cluster: registry\n      prefixRewrite: /\n",
                "    prefix: /api/registry\n    audience: person\n    upstream:\n      \
                 cluster: registry\n      prefixRewrite: /v1\n",
            )
            .replace(
                "      cluster: casework\n      prefixRewrite: /\n",
                "      cluster: casework\n",
            );
        assert_ne!(text, functions_fixture_text());
        let routes = internal_routes(&text);
        let product = |name: &str| {
            routes
                .iter()
                .find(|(found, _, _)| found == name)
                .unwrap_or_else(|| panic!("{name}"))
                .clone()
        };
        let (_, matched, route) = product("registry-session.internal.product-permits");
        assert_eq!(
            matched,
            json!({"path_separated_prefix": "/products/permits"})
        );
        assert_eq!(
            route,
            json!({"cluster": "registry", "prefix_rewrite": "/v1", "timeout": "30s"})
        );
        let (_, matched, route) = product("registry-session.internal.product-casework");
        assert_eq!(matched, json!({"prefix": "/products/casework/"}));
        assert_eq!(
            route,
            json!({"cluster": "casework", "prefix_rewrite": "/api/casework/", "timeout": "30s"})
        );
        // Two functions reaching one product share its route; a module
        // reaching two products gives each its own.
        let text = functions_fixture_text().replace(
            "pages:\n",
            "    status:\n      prefix: /api/functions/status\n      asCaller:\n        \
             - {product: permits, module: registry}\n        \
             - {product: licences, module: registry}\n      callers:\n        page:\n          \
             signIns: [citizen]\npages:\n",
        );
        let names: Vec<String> = internal_routes(&text)
            .into_iter()
            .map(|(name, _, _)| name)
            .collect();
        assert_eq!(
            names,
            [
                "registry-session.internal.release",
                "registry-session.internal.product-casework",
                "registry-session.internal.product-licences",
                "registry-session.internal.product-permits",
                "registry-session.internal.reserved",
            ]
        );
    }

    #[test]
    fn a_socket_internal_door_binds_its_socket_address() {
        let text = functions_fixture_text().replace(
            "    functions: unix:/run/registry/doors/functions.sock\n",
            "    functions: 10.0.0.7:8130\n",
        );
        let generated = files(&crate::config::tests::load(&text).expect("loads"));
        let listener = fragment_of(&generated, "internal-listener.yaml");
        assert_eq!(
            listener["address"],
            json!({"socket_address": {"address": "10.0.0.7", "port_value": 8130}})
        );
    }

    #[test]
    fn a_function_never_reaches_a_module_without_an_upstream() {
        // The internal listener needs a route to every module a function
        // reaches; with a gateway block the file is refused before that.
        let text = functions_fixture_text().replacen(
            "    signIns: [staff]\n    upstream:\n      cluster: casework\n      prefixRewrite: /\n",
            "    signIns: [staff]\n",
            1,
        );
        assert_ne!(text, functions_fixture_text());
        let refused = crate::config::tests::load(&text).expect_err("refused");
        assert!(
            refused
                .diagnostics
                .iter()
                .any(|finding| finding.code == "platform.session-runtime.upstream-missing"),
            "{refused:?}"
        );
    }

    #[test]
    #[ignore = "requires a Lua 5.2 or later interpreter"]
    fn the_head_filter_removes_every_call_header_and_the_source_authorization_when_run() {
        let lua = lua();
        let mut script = call_strip_source(PUBLIC_DOOR_PATTERN, false);
        script.push_str(HEADERS_DRIVER);
        script.push_str(
            "run('request', {{'registry-call-pass', 'rcp_x'}, {'Registry-Call-Id', 'c'}, \
             {'registry-call-person', 'p'}, {'registry-source-authorization', 's'}, \
             {'authorization', 'Bearer t'}, {'registry-caller', 'k'}, {'x-registry-call-pass', 'y'}})\n\
             run('response', {{'registry-call-deadline', '1'}, {'content-type', 'text/plain'}, \
             {'Registry-Session-Status', '503'}})\n",
        );
        let lines = run_lua(&lua, &script);
        assert_eq!(
            lines,
            [
                "request authorization=Bearer t; registry-caller=k; x-registry-call-pass=y",
                "response content-type=text/plain",
            ]
        );
    }

    /// An answer leaves with one call id at most: the one the check gave the
    /// call, kept by the strip after the check, or the one on the service's
    /// own marked refusal. A host's or a product's own is removed.
    #[test]
    #[ignore = "requires a Lua 5.2 or later interpreter"]
    fn the_head_filter_puts_only_the_checks_call_id_on_an_answer_when_run() {
        let lua = lua();
        let id = "0123456789abcdef".repeat(2);
        let other = "fedcba9876543210".repeat(2);
        let mut script = call_strip_source(PUBLIC_DOOR_PATTERN, false);
        script.push_str(HEADERS_DRIVER);
        script.push_str(&format!(
            "local id = '{id}'\nlocal other = '{other}'\nlocal call = {{['{CALL_NAMESPACE}'] = {{id = id}}}}\n\
             run('response', {{{{'Registry-Call-Id', other}}, {{'registry-call-pass', 'rcp_x'}}, \
             {{'content-type', 'text/html'}}}}, call)\n\
             run('response', {{{{'registry-session-answer', '1'}}, {{'registry-call-id', other}}}})\n\
             run('response', {{{{'registry-call-id', other}}, {{'content-type', 'text/html'}}}})\n\
             run('response', {{{{'registry-session-answer', '1'}}, {{'registry-call-id', 'short'}}}})\n\
             run('response', {{{{'registry-session-answer', '1'}}, {{'registry-call-id', id}}, \
             {{'registry-call-id', other}}}})\n\
             run('response', {{{{'registry-session-answer', '1'}}, {{'registry-call-id', id .. ' '}}}})\n\
             run('response', {{{{'registry-session-answer', '1'}}, {{'registry-call-id', '{upper}'}}}})\n\
             run('response', {{{{'registry-session-answer', '1'}}, {{'registry-call-id', '{old}'}}}})\n",
            upper = id.to_uppercase(),
            old = "A".repeat(43),
        ));
        let lines = run_lua(&lua, &script);
        assert_eq!(
            lines,
            [
                // The id the answer leaves with is the one the access log
                // writes.
                format!(
                    "response content-type=text/html; registry-call-id={id} | \
                     {CALL_NAMESPACE}.id={id}; {LOG_NAMESPACE}.callId={id}"
                ),
                format!(
                    "response registry-call-id={other}; registry-session-answer=1 | \
                     {LOG_NAMESPACE}.callId={other}"
                ),
                "response content-type=text/html".to_owned(),
                "response registry-session-answer=1".to_owned(),
                "response registry-session-answer=1".to_owned(),
                "response registry-session-answer=1".to_owned(),
                // Only 32 lower-case hex is a call id.
                "response registry-session-answer=1".to_owned(),
                "response registry-session-answer=1".to_owned(),
            ]
        );
    }

    /// With functions, the strip after the check keeps the call id the check
    /// set, for the head filter to put on the answer.
    #[test]
    #[ignore = "requires a Lua 5.2 or later interpreter"]
    fn the_cookie_strip_keeps_the_checks_call_id_for_the_answer_when_run() {
        let lua = lua();
        let id = "0123456789abcdef".repeat(2);
        let mut script = lua_source(true);
        script.push_str(HEADERS_DRIVER);
        script.push_str(&format!(
            "run('request', {{{{'registry-call-id', '{id}'}}, \
             {{'cookie', '__Host-registry-session=s; a=1'}}}})\n\
             run('request', {{{{'cookie', 'a=1'}}}})\n\
             run('response', {{{{'set-cookie', '__Host-registry-session=x'}}, {{'set-cookie', 'a=1'}}}})\n"
        ));
        assert_eq!(
            run_lua(&lua, &script),
            [
                format!("request cookie=a=1; registry-call-id={id} | {CALL_NAMESPACE}.id={id}"),
                "request cookie=a=1".to_owned(),
                "response set-cookie=a=1".to_owned(),
            ]
        );
        // Without functions the strip keeps nothing.
        let mut script = lua_source(false);
        script.push_str(HEADERS_DRIVER);
        script.push_str(&format!(
            "run('request', {{{{'registry-call-id', '{id}'}}, {{'cookie', 'a=1'}}}})\n"
        ));
        assert_eq!(
            run_lua(&lua, &script),
            [format!("request cookie=a=1; registry-call-id={id}")]
        );
    }

    /// The head filter's Lua computes the route value exactly as
    /// [`crate::route_value::route_value`] does: over the shared cases, and
    /// over every path of up to three segments drawn from words, versions,
    /// ids and edge cases.
    #[test]
    #[ignore = "requires a Lua 5.2 or later interpreter"]
    fn the_head_filter_computes_the_route_value_as_the_service_does_when_run() {
        let lua = lua();
        let pool = [
            "",
            "a",
            "v",
            "v1",
            "v1a",
            "V2",
            "bn-20261",
            "a1b2c3",
            "review-context",
            "proposals",
            "-",
            "x_y",
            "%41",
            "caf\u{e9}",
            &"a".repeat(40),
            &"a".repeat(41),
            "0",
        ];
        let mut paths: Vec<String> = crate::route_value::CASES
            .iter()
            .map(|(path, _)| (*path).to_owned())
            .collect();
        for first in pool {
            paths.push(format!("/{first}"));
            for second in pool {
                paths.push(format!("/{first}/{second}"));
                for third in pool {
                    paths.push(format!("/{first}/{second}/{third}"));
                }
            }
        }
        for door in [PUBLIC_DOOR_PATTERN, INTERNAL_DOOR_PATTERN] {
            let mut script = call_strip_source(door, false);
            for path in &paths {
                script.push_str(&format!("print(route_value([==[{path}]==]))\n"));
            }
            let lines = run_lua(&lua, &script);
            assert_eq!(lines.len(), paths.len());
            for (path, line) in paths.iter().zip(&lines) {
                assert_eq!(*line, crate::route_value::route_value(path), "{path:?}");
            }
        }
        for (path, want) in crate::route_value::CASES {
            assert_eq!(crate::route_value::route_value(path), want);
        }
    }

    /// On a request the head filter keeps the route value of the path after
    /// the door's prefix, without the query, for the access log. On an
    /// answer it keeps the call id, from the check's own id or, on the
    /// internal listener, from the trace context the pass door set, and the
    /// check's status when the check answered.
    #[test]
    #[ignore = "requires a Lua 5.2 or later interpreter"]
    fn the_head_filter_keeps_what_the_access_log_writes_when_run() {
        let lua = lua();
        let id = "0123456789abcdef".repeat(2);
        let log = LOG_NAMESPACE;
        let mut script = call_strip_source(PUBLIC_DOOR_PATTERN, false);
        script.push_str(HEADERS_DRIVER);
        script.push_str(&format!(
            "run('request', {{{{':path', '/api/functions/renew/bn-20261/step?q=a1b2'}}}})\n\
             run('request', {{{{':path', '/api/functions/renew'}}}})\n\
             run('request', {{{{':path', '/api/functions/'}}}})\n\
             run('request', {{{{':path', '/api/registry/records/7'}}}})\n\
             run('request', {{{{'x', '1'}}}})\n\
             run('response', {{{{':status', '200'}}}}, {{['{CALL_NAMESPACE}'] = {{id = '{id}'}}}})\n\
             run('response', {{{{':status', '401'}}, {{'registry-session-answer', '1'}}, \
             {{'registry-call-id', '{id}'}}}})\n\
             run('response', {{{{':status', '404'}}, {{'registry-session-answer', '1'}}}})\n\
             run('response', {{{{':status', '200'}}}})\n"
        ));
        assert_eq!(
            run_lua(&lua, &script),
            [
                format!("request :path=/api/functions/renew/bn-20261/step?q=a1b2 | {log}.route=/renew/{{id}}/step"),
                format!("request :path=/api/functions/renew | {log}.route=/renew"),
                format!("request :path=/api/functions/ | {log}.route=/"),
                format!("request :path=/api/registry/records/7 | {log}.route=/api/registry/records/{{id}}"),
                "request x=1".to_owned(),
                format!(
                    "response :status=200; registry-call-id={id} | {CALL_NAMESPACE}.id={id}; \
                     {log}.callId={id}"
                ),
                format!(
                    "response :status=401; registry-call-id={id}; registry-session-answer=1 | \
                     {log}.callId={id}; {log}.checkStatus=401"
                ),
                format!("response :status=404; registry-session-answer=1 | {log}.checkStatus=404"),
                "response :status=200".to_owned(),
            ]
        );
        let mut script = call_strip_source(INTERNAL_DOOR_PATTERN, false);
        script.push_str(HEADERS_DRIVER);
        script.push_str(&format!(
            "run('request', {{{{':path', '/products/permits/v1/records/bn-20261?x=1'}}}})\n\
             run('request', {{{{':path', '/products/permits'}}}})\n\
             run('request', {{{{':path', '/registry-call-pass'}}}})\n\
             run('request', {{{{':path', '/api/functions/renew'}}}})\n\
             run('response', {{{{':status', '200'}}}}, \
             {{['{CHECK_METADATA_NAMESPACE}'] = {{traceparent = '00-{id}-00f067aa0ba902b7-01'}}}})\n\
             run('response', {{{{':status', '200'}}}}, \
             {{['{CHECK_METADATA_NAMESPACE}'] = {{traceparent = '00-{upper}-00f067aa0ba902b7-01'}}}})\n\
             run('response', {{{{':status', '403'}}, {{'registry-session-answer', '1'}}}})\n",
            upper = id.to_uppercase(),
        ));
        assert_eq!(
            run_lua(&lua, &script),
            [
                format!("request :path=/products/permits/v1/records/bn-20261?x=1 | {log}.route=/v1/records/{{id}}"),
                format!("request :path=/products/permits | {log}.route=/"),
                format!("request :path=/registry-call-pass | {log}.route=/registry-call-pass"),
                format!("request :path=/api/functions/renew | {log}.route=/api/functions/renew"),
                format!(
                    "response :status=200 | {CHECK_METADATA_NAMESPACE}.traceparent=00-{id}-00f067aa0ba902b7-01; \
                     {log}.callId={id}"
                ),
                format!(
                    "response :status=200 | {CHECK_METADATA_NAMESPACE}.traceparent=00-{}-00f067aa0ba902b7-01",
                    id.to_uppercase()
                ),
                format!("response :status=403; registry-session-answer=1 | {log}.checkStatus=403"),
            ]
        );
    }

    /// The gateway writes one JSON line per request on the function routes
    /// and on the internal door, to its standard output, with the fields of
    /// the access log and no credential.
    #[test]
    fn the_access_log_covers_the_function_routes_and_the_internal_door() {
        let generated = files(&functions_fixture());
        let public = sequence(fragment_of(&generated, "access-log.yaml"));
        assert_eq!(public.len(), 1);
        let mut fields = json!({
            "time": "%START_TIME(%Y-%m-%dT%H:%M:%S.%3fZ)%",
            "door": "cookie",
            "callId": "%DYNAMIC_METADATA(registry-session.log:callId)%",
            "method": "%REQ(:METHOD)%",
            "route": "%DYNAMIC_METADATA(registry-session.log:route)%",
            "status": "%RESPONSE_CODE%",
            "checkStatus": "%DYNAMIC_METADATA(registry-session.log:checkStatus)%",
            "responseFlags": "%RESPONSE_FLAGS%",
            "durationMs": "%DURATION%",
            "upstreamMs": "%COMMON_DURATION(US_TX_BEG:US_RX_END:ms)%",
            "bytesIn": "%BYTES_RECEIVED%",
            "bytesOut": "%BYTES_SENT%",
        });
        let logger = &public[0];
        assert_eq!(
            logger["typed_config"]["@type"],
            json!("type.googleapis.com/envoy.extensions.access_loggers.stream.v3.StdoutAccessLog")
        );
        assert_eq!(logger["typed_config"]["log_format"]["json_format"], fields);
        assert_eq!(
            logger["typed_config"]["log_format"]["omit_empty_values"],
            json!(true)
        );
        // Only the function routes, the route for a function that does not
        // exist included, on the public listener.
        assert_eq!(
            logger["filter"],
            json!({"header_filter": {"header": {
                "name": ":path", "string_match": {"prefix": "/api/functions/"}}}})
        );
        let listener = parse_fragment(
            generated
                .iter()
                .find(|file| file.name == "internal-listener.yaml")
                .expect("the internal listener"),
        )
        .expect("valid YAML");
        let manager = &listener["filter_chains"][0]["filters"][0]["typed_config"];
        let internal = manager["access_log"].as_array().expect("an access log");
        assert_eq!(internal.len(), 1);
        assert!(internal[0].get("filter").is_none(), "every request");
        fields["door"] = json!("pass");
        fields["module"] = json!("%METADATA(ROUTE:registry-session.log:module)%");
        assert_eq!(
            internal[0]["typed_config"]["log_format"]["json_format"],
            fields
        );
        // Each product route names its module for the line.
        let modules: Vec<(String, Value)> = manager["route_config"]["virtual_hosts"][0]["routes"]
            .as_array()
            .expect("routes")
            .iter()
            .map(|route| {
                (
                    text(route, "name").expect("name").to_owned(),
                    route
                        .pointer("/metadata/filter_metadata/registry-session.log/module")
                        .cloned()
                        .unwrap_or(Value::Null),
                )
            })
            .collect();
        assert_eq!(
            modules,
            [
                ("registry-session.internal.release".to_owned(), Value::Null),
                (
                    "registry-session.internal.product-casework".to_owned(),
                    json!("casework")
                ),
                (
                    "registry-session.internal.product-permits".to_owned(),
                    json!("registry")
                ),
                ("registry-session.internal.reserved".to_owned(), Value::Null),
            ]
        );
        // The pass door's trace context reaches the head filter, which
        // takes the call id from it.
        let pass = manager["http_filters"]
            .as_array()
            .expect("filters")
            .iter()
            .find(|filter| text(filter, "name") == Some(PASS_FILTER))
            .expect("the pass door");
        assert_eq!(
            pass.pointer(
                "/typed_config/http_service/authorization_response/dynamic_metadata_from_headers"
            ),
            Some(&json!({"patterns": [{"exact": "traceparent"}]}))
        );
        // No field reads a request or answer header but the method.
        let text = serde_json::to_string(&(public, internal)).expect("json");
        assert_eq!(text.matches("%REQ(").count(), 2);
        assert_eq!(text.matches("%REQ(:METHOD)%").count(), 2);
        assert!(!text.contains("%RESP("));
        // Without a function, no access log is generated.
        assert!(files(&fixture())
            .iter()
            .all(|file| file.name != "access-log.yaml"));
        // The door patterns take off the prefixes the service routes by.
        assert_eq!(
            PUBLIC_DOOR_PATTERN,
            format!("^{}(/.*)$", FUNCTIONS_PREFIX.trim_end_matches('/'))
        );
        assert_eq!(
            INTERNAL_DOOR_PATTERN,
            format!("^{PRODUCTS_PREFIX}[^/]+(.*)$")
        );
    }

    #[test]
    fn a_session_refusal_of_a_function_call_reaches_the_browser_with_its_call_id() {
        let generated = files(&functions_fixture());
        let filters = sequence(fragment_of(&generated, "http-filters.yaml"));
        let check = filters
            .iter()
            .find(|filter| text(filter, "name") == Some(CHECK_FILTER))
            .expect("the check");
        let client = check
            .pointer(
                "/typed_config/http_service/authorization_response/allowed_client_headers/patterns",
            )
            .expect("client headers");
        assert!(client
            .as_array()
            .expect("patterns")
            .contains(&json!({"exact": CALL_ID_HEADER})));
        let generated = files(&fixture());
        let filters = sequence(fragment_of(&generated, "http-filters.yaml"));
        assert!(!serde_json::to_string(&filters)
            .expect("json")
            .contains(CALL_ID_HEADER));
    }

    #[test]
    #[ignore = "requires a Lua 5.2 or later interpreter"]
    fn the_cookie_strip_matches_reserved_names_in_any_case() {
        let mut script = lua_source(false);
        script.push_str(HEADERS_DRIVER);
        for name in own_cookies() {
            let upper = name.to_ascii_uppercase();
            let mixed = name.to_ascii_lowercase().replace("registry", "rEgIsTrY");
            let kept = format!("app-{upper}-suffix=kept");
            assert_ne!(upper, name);
            assert_ne!(mixed, name);
            for variant in [upper, mixed] {
                let pair = format!("{variant}=reserved");
                let request = quoted(&format!("{pair}; {kept}"));
                script.push_str(&format!("run('request', {{{{'cookie', {request}}}}})\n"));
                script.push_str(&format!(
                    "run('response', {{{{'set-cookie', {}}}, {{'set-cookie', {}}}}})\n",
                    quoted(&pair),
                    quoted(&kept),
                ));
            }
        }
        let lines = run_lua(&lua(), &script);
        let expected = own_cookies().into_iter().flat_map(|name| {
            let kept = format!("app-{}-suffix=kept", name.to_ascii_uppercase());
            let request = format!("request cookie={kept}");
            let response = format!("response set-cookie={kept}");
            [request.clone(), response.clone(), request, response]
        });
        assert_eq!(lines, expected.collect::<Vec<_>>());
    }

    #[test]
    #[ignore = "requires a Lua 5.2 or later interpreter"]
    fn the_cookie_strip_removes_the_services_set_cookies_from_an_answer_when_run() {
        let lua = lua();
        let mut script = lua_source(false);
        script.push_str(HEADERS_DRIVER);
        script.push_str(
            "run('response', {{'set-cookie', 'a=1; Path=/'}, \
             {'set-cookie', '__Host-registry-session=T; Path=/; Secure'}, \
             {'Set-Cookie', '  __Host-registry-signin =F'}, {'set-cookie', 'registry-session=x'}, \
             {'set-cookie', 'registry-signin=; Max-Age=0'}, {'content-type', 'text/html'}, \
             {'set-cookie', '__Host-registry-session2=k'}, {'set-cookie', 'b=2'}})\n\
             run('response', {{'set-cookie', 'a=1'}, {'set-cookie', 'b=2'}})\n",
        );
        let lines = run_lua(&lua, &script);
        assert_eq!(
            lines,
            [
                "response content-type=text/html; set-cookie=__Host-registry-session2=k; \
                 set-cookie=a=1; Path=/; set-cookie=b=2",
                "response set-cookie=a=1; set-cookie=b=2",
            ]
        );
    }

    #[test]
    fn the_services_own_routes_keep_their_set_cookie_and_every_upstream_route_strips_it() {
        for config in [fixture(), functions_fixture(), paired_fixture()] {
            let generated = files(&config);
            for route in sequence(fragment_of(&generated, "routes.yaml")) {
                let name = text(&route, "name").expect("name");
                let strip_off = route
                    .pointer(&format!("/typed_per_filter_config/{STRIP_FILTER}/disabled"))
                    == Some(&json!(true));
                let own = name.starts_with(OWN_PREFIX) && route.get("route").is_some();
                assert_eq!(strip_off, own, "{name}");
            }
            for path in ["/session/sign-in", "/session/callback", "/session/sign-out"] {
                assert!(sequence(fragment_of(&generated, "routes.yaml"))
                    .iter()
                    .any(|route| {
                        route["match"] == json!({"path": path})
                            && route.pointer(&format!(
                                "/typed_per_filter_config/{STRIP_FILTER}/disabled"
                            )) == Some(&json!(true))
                    }));
            }
        }
    }

    /// Runs a filter over a list of headers with a stand-in for Envoy's
    /// handle, printing what is left, sorted, after each phase.
    const HEADERS_DRIVER: &str = r#"
function run(phase, list, metadata)
  metadata = metadata or {}
  local entries = {}
  for _, pair in ipairs(list) do
    table.insert(entries, { pair[1], pair[2] })
  end
  local headers = {}
  setmetatable(headers, { __pairs = function(_)
    local index = 0
    local snapshot = {}
    for _, entry in ipairs(entries) do
      table.insert(snapshot, entry)
    end
    return function()
      index = index + 1
      local entry = snapshot[index]
      if entry then
        return entry[1], entry[2]
      end
    end, headers, nil
  end })
  function headers:remove(name)
    local kept = {}
    for _, entry in ipairs(entries) do
      if string.lower(entry[1]) ~= string.lower(name) then
        table.insert(kept, entry)
      end
    end
    entries = kept
  end
  function headers:add(name, value)
    table.insert(entries, { name, value })
  end
  function headers:replace(name, value)
    headers:remove(name)
    headers:add(name, value)
  end
  -- Envoy joins repeated values with ",".
  function headers:get(name)
    local values = {}
    for _, entry in ipairs(entries) do
      if string.lower(entry[1]) == string.lower(name) then
        table.insert(values, entry[2])
      end
    end
    if #values > 0 then
      return table.concat(values, ",")
    end
  end
  local dynamic = {}
  function dynamic:get(namespace)
    return metadata[namespace]
  end
  function dynamic:set(namespace, key, value)
    metadata[namespace] = metadata[namespace] or {}
    metadata[namespace][key] = value
  end
  local info = { dynamicMetadata = function(_) return dynamic end }
  local handle = {
    headers = function(_) return headers end,
    streamInfo = function(_) return info end,
  }
  if phase == "request" then
    envoy_on_request(handle)
  else
    envoy_on_response(handle)
  end
  local left = {}
  for _, entry in ipairs(entries) do
    table.insert(left, string.lower(entry[1]) .. "=" .. entry[2])
  end
  table.sort(left)
  local kept = {}
  for namespace, values in pairs(metadata) do
    for key, value in pairs(values) do
      table.insert(kept, namespace .. "." .. key .. "=" .. value)
    end
  end
  table.sort(kept)
  local line = phase .. " " .. table.concat(left, "; ")
  if #kept > 0 then
    line = line .. " | " .. table.concat(kept, "; ")
  end
  print(line)
end
"#;

    fn run_lua(lua: &Path, script: &str) -> Vec<String> {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("filter.lua");
        fs::write(&path, script).expect("script");
        let output = std::process::Command::new(lua)
            .arg(&path)
            .output()
            .expect("run lua");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .expect("utf-8")
            .lines()
            .map(str::to_owned)
            .collect()
    }

    // Test 17: the gateway's part of the source pair.

    #[test]
    fn the_source_pair_fixture_produces_the_committed_files_byte_for_byte() {
        assert_golden(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/gateway/golden-source-pair"),
            &paired_fixture(),
        );
    }

    #[test]
    fn one_sender_route_per_shape_sits_just_before_the_casework_route() {
        let generated = files(&paired_fixture());
        let names = route_names(file(&generated, "routes.yaml"));
        let casework = names
            .iter()
            .position(|name| name == "module-casework")
            .expect("the Casework route");
        let expected: Vec<String> = crate::sender::shapes::SHAPES
            .iter()
            .map(|shape| format!("{SENDER_PREFIX}{}", shape.operation))
            .collect();
        assert!(casework >= expected.len(), "{names:?}");
        assert_eq!(names[casework - expected.len()..casework], expected[..]);
        assert_eq!(
            names
                .iter()
                .filter(|name| name.starts_with(SENDER_PREFIX))
                .count(),
            25
        );
        assert_eq!(names.len(), 14 + 25);
        assert_eq!(
            sender_routes_of(&fixture()),
            Vec::<Value>::new(),
            "a file without a source pair generates no sender route"
        );
    }

    #[test]
    fn a_sender_route_keeps_the_cookie_and_the_marker_and_skips_the_check() {
        let routes = sender_routes_of(&paired_fixture());
        assert_eq!(routes.len(), 25);
        for (route, shape) in routes.iter().zip(crate::sender::shapes::SHAPES) {
            let name = text(route, "name").expect("a name");
            assert_eq!(
                route["match"]["headers"],
                json!([{"name": ":method", "string_match": {"exact": shape.method}}]),
                "{name}"
            );
            assert_eq!(
                route["route"],
                json!({
                    "cluster": "registry-session-sender",
                    "timeout": "15s",
                    "idle_timeout": "15s",
                    "retry_policy": {"num_retries": 0},
                }),
                "{name}: the deadline plus one second for the whole call and for an idle \
                 stream, in place of the manager's, so the sender answers first; no retry, no \
                 rewrite"
            );
            assert_eq!(
                route["request_headers_to_remove"],
                json!(["registry-source-authorization"]),
                "{name}: the cookie stays for the sender"
            );
            assert_eq!(
                route["response_headers_to_remove"],
                json!(["registry-source-authorization"]),
                "{name}: the answer marker stays, so a page can tell the service's answer"
            );
            assert_eq!(
                route["response_headers_to_add"],
                json!([{"header": {"key": "cache-control", "value": "no-store"},
                        "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}]),
                "{name}"
            );
            let switches = route["typed_per_filter_config"]
                .as_object()
                .expect("per-filter switches");
            let keys: Vec<&str> = switches.keys().map(String::as_str).collect();
            assert_eq!(
                keys,
                [
                    "envoy.filters.http.basic_auth",
                    "envoy.filters.http.cors",
                    "envoy.filters.http.rbac",
                    "registry-session.csrf",
                    "registry-session.strip-cookies",
                ],
                "{name}: no check switch, so the check stays off"
            );
            assert_eq!(
                switches["registry-session.csrf"]["@type"],
                json!("type.googleapis.com/envoy.extensions.filters.http.csrf.v3.CsrfPolicy")
            );
            for off in [
                "registry-session.strip-cookies",
                "envoy.filters.http.basic_auth",
                "envoy.filters.http.cors",
                "envoy.filters.http.rbac",
            ] {
                assert_eq!(switches[off]["disabled"], json!(true), "{name}: {off}");
            }
        }
    }

    #[test]
    fn the_sender_path_pattern_admits_exactly_the_identifier_segment() {
        use crate::sender::shapes::{identifier_segment, SHAPES};
        let routes = sender_routes_of(&paired_fixture());
        for shape in SHAPES {
            let path = shape_path("/api/casework/", &shape);
            assert_eq!(
                matching_sender_routes(&routes, shape.method, &path),
                [format!("{SENDER_PREFIX}{}", shape.operation)],
                "{path}"
            );
        }
        let get = routes
            .iter()
            .find(|route| text(route, "name") == Some("registry-session.sender.getReviewTask"))
            .map(path_pattern)
            .expect("the single-task route");
        for segment in [
            TASK,
            "00000000-0000-4000-8000-00000000000A",
            "00000000000040008000000000000001",
            "{00000000-0000-4000-8000-000000000001}",
            "urn:uuid:00000000-0000-4000-8000-000000000001",
            "00000000-0000-4000-8000-0000000000011",
            "00000000%2D0000-4000-8000-000000000001",
            "0000000g-0000-4000-8000-000000000001",
            "00000000-0000-4000-8000-00000000000a;x",
            "next",
            "",
        ] {
            let path = format!("/api/casework/v1/review-tasks/{segment}");
            assert_eq!(
                get.is_match(&path),
                identifier_segment(segment),
                "{segment}"
            );
        }
        let task = format!("/api/casework/v1/review-tasks/{TASK}");
        for (method, near_miss) in [
            ("GET", format!("{task}/")),
            ("GET", format!("{task}/context/x")),
            ("GET", "/api/casework/v1/review-tasks/".to_owned()),
            ("GET", "/api/casework/V1/review-tasks".to_owned()),
            ("GET", "/api/casework/v1/Review-Tasks".to_owned()),
            ("GET", "/api/casework/v1/review%2Dtasks".to_owned()),
            ("GET", "/api/casework/v1/./review-tasks".to_owned()),
            ("GET", "/api/casework/v1/review-tasks;x".to_owned()),
            ("GET", "/api/casework/v1%2Freview-tasks".to_owned()),
            ("GET", "/api/casework//v1/review-tasks".to_owned()),
            ("GET", "/api/Casework/v1/review-tasks".to_owned()),
            ("GET", "/v1/review-tasks".to_owned()),
            ("GET", "/api/casework/v1/review-policies".to_owned()),
            ("POST", task.clone()),
            ("HEAD", task.clone()),
            ("OPTIONS", task.clone()),
            ("get", task.clone()),
            ("PATCH", format!("{task}/draft")),
        ] {
            assert_eq!(
                matching_sender_routes(&routes, method, &near_miss),
                Vec::<String>::new(),
                "{method} {near_miss}"
            );
        }
    }

    #[test]
    fn a_module_prefix_with_regex_characters_is_matched_literally() {
        let prefix = "/api/case.work+(v)*[x]{2}|^/";
        let runtime = paired_fixture_text().replacen(
            "    prefix: /api/casework/\n",
            &format!("    prefix: {}\n", quoted(prefix)),
            1,
        );
        let config = crate::config::tests::load(&runtime).expect("the fixture loads");
        let routes = sender_routes_of(&config);
        assert_eq!(routes.len(), 25);
        let list = routes
            .iter()
            .find(|route| text(route, "name") == Some("registry-session.sender.listReviewTasks"))
            .expect("the task list route");
        assert_eq!(
            list.pointer("/match/safe_regex/regex"),
            Some(&json!(
                r"/api/case\.work\+\(v\)\*\[x\]\{2\}\|\^/v1/review-tasks"
            ))
        );
        let pattern = path_pattern(list);
        assert!(pattern.is_match("/api/case.work+(v)*[x]{2}|^/v1/review-tasks"));
        for other in [
            "/api/caseXwork+(v)*[x]{2}|^/v1/review-tasks",
            "/api/case.workk(v)*[x]{2}|^/v1/review-tasks",
            "/api/case.work+vvv[x]{2}|^/v1/review-tasks",
            "/api/case.work+(v)*xx|^/v1/review-tasks",
            "/v1/review-tasks",
        ] {
            assert!(!pattern.is_match(other), "{other}");
        }
    }

    #[test]
    fn a_prefix_without_a_slash_joins_the_shape_path_at_a_segment() {
        let runtime = paired_fixture_text()
            .replacen(
                "    prefix: /api/casework/\n",
                "    prefix: /api/casework\n",
                1,
            )
            .replacen(
                "      cluster: casework\n      prefixRewrite: /\n",
                "      cluster: casework\n      prefixRewrite: /v0\n",
                1,
            )
            // The ordinary route rewrites as the sender maps the path.
            .replacen(
                "peer: https://casework.internal:8543/",
                "peer: https://casework.internal:8543/v0/",
                1,
            );
        let routes = sender_routes_of(&crate::config::tests::load(&runtime).expect("loads"));
        assert_eq!(
            matching_sender_routes(&routes, "GET", "/api/casework/v1/review-tasks"),
            ["registry-session.sender.listReviewTasks"]
        );
        assert_eq!(
            matching_sender_routes(&routes, "GET", "/api/caseworkv1/review-tasks"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn the_sender_cluster_is_bounded_by_the_global_cap() {
        let clusters = sequence(fragment_of(&files(&paired_fixture()), "clusters.yaml"));
        let names: Vec<&str> = clusters.iter().filter_map(|c| text(c, "name")).collect();
        assert_eq!(
            names,
            [
                "registry-session-public",
                "registry-session-check",
                "registry-session-sender"
            ]
        );
        let sender = &clusters[2];
        assert_eq!(
            sender.pointer(
                "/load_assignment/endpoints/0/lb_endpoints/0/endpoint/address/socket_address"
            ),
            Some(&json!({"address": "registry-session", "port_value": 8122}))
        );
        assert_eq!(
            sender["circuit_breakers"],
            json!({"thresholds": [{
                "priority": "DEFAULT",
                "max_connections": 24,
                "max_pending_requests": 24,
                "max_requests": 24,
                "max_retries": 0,
            }]})
        );
        for cluster in &clusters[..2] {
            assert!(cluster.get("circuit_breakers").is_none(), "{cluster}");
        }
    }

    /// Whether the local reply filter `filter` matches a request with `method`
    /// and `path`, for the members the generated mappers use. A status or flag
    /// filter is taken as matched: the case is an unreachable upstream's 503.
    fn reply_filter_matches(filter: &Value, method: &str, path: &str) -> bool {
        if let Some(filters) = filter.pointer("/and_filter/filters") {
            return filters
                .as_array()
                .expect("filters")
                .iter()
                .all(|inner| reply_filter_matches(inner, method, path));
        }
        if let Some(filters) = filter.pointer("/or_filter/filters") {
            return filters
                .as_array()
                .expect("filters")
                .iter()
                .any(|inner| reply_filter_matches(inner, method, path));
        }
        if let Some(header) = filter.pointer("/header_filter/header") {
            let value = match text(header, "name") {
                Some(":method") => method,
                Some(":path") => path,
                other => panic!("an unexpected header {other:?}"),
            };
            let matcher = &header["string_match"];
            if let Some(exact) = text(matcher, "exact") {
                return value == exact;
            }
            if let Some(prefix) = text(matcher, "prefix") {
                return value.starts_with(prefix);
            }
            let pattern = matcher
                .pointer("/safe_regex/regex")
                .and_then(Value::as_str)
                .expect("an exact, prefix or regex match");
            return regex::Regex::new(&format!("^(?:{pattern})$"))
                .expect("the pattern compiles")
                .is_match(value);
        }
        assert!(
            filter.get("status_code_filter").is_some()
                || filter.get("response_flag_filter").is_some(),
            "{filter}"
        );
        true
    }

    #[test]
    fn the_local_reply_marks_an_unreachable_sender_route_and_no_casework_failure() {
        let reply = fragment_of(&files(&paired_fixture()), "local-reply.yaml");
        let mappers = reply
            .pointer("/local_reply_config/mappers")
            .and_then(Value::as_array)
            .expect("mappers");
        assert_eq!(mappers.len(), 9);
        let sender = &mappers[4];
        let filters = sender
            .pointer("/filter/and_filter/filters")
            .and_then(Value::as_array)
            .expect("an and_filter");
        assert_eq!(filters.len(), 3, "status, flags and request: {filters:?}");
        assert_eq!(
            filters[0].pointer("/status_code_filter/comparison/value/default_value"),
            Some(&json!(503))
        );
        // Only the failures that leave the call unsent: the busy mapper
        // before it takes UO, the one after it the failures after dispatch.
        assert_eq!(
            filters[1].pointer("/response_flag_filter/flags"),
            Some(&json!(["UF", "UH", "NC", "DF"]))
        );
        // The check's answer, sealed as the sender seals its own: a host's
        // site-wide policy added only where absent stays off the answer.
        let mut sealed = mappers[1]["headers_to_add"]
            .as_array()
            .expect("headers")
            .clone();
        for (key, value) in [
            ("x-content-type-options", "nosniff"),
            ("content-security-policy", SENDER_CONTENT_SECURITY_POLICY),
        ] {
            sealed.push(json!({"header": {"key": key, "value": value},
                               "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}));
        }
        assert_eq!(sender["headers_to_add"], json!(sealed));
        assert_eq!(
            sender["body_format_override"],
            mappers[1]["body_format_override"]
        );
        let matches =
            |method: &str, path: &str| reply_filter_matches(&sender["filter"], method, path);
        for shape in crate::sender::shapes::SHAPES {
            let path = shape_path("/api/casework/", &shape);
            assert!(matches(shape.method, &path), "{} {path}", shape.method);
            assert!(
                matches(shape.method, &format!("{path}?accessProfile=staff&limit=2")),
                "{} {path} with a query",
                shape.method
            );
            assert!(matches(shape.method, &format!("{path}?")), "{path}?");
        }
        let task = format!("/api/casework/v1/review-tasks/{TASK}");
        for (method, path) in [
            ("GET", "/api/casework/v1/review-policies".to_owned()),
            ("GET", "/api/casework/v1/review-policies?x=1".to_owned()),
            ("POST", task.clone()),
            ("HEAD", task.clone()),
            ("GET", format!("{task}/")),
            ("GET", format!("{task}/?x")),
            ("GET", format!("{task}x?y")),
            ("GET", "/api/casework/v1/review-tasks/next/x".to_owned()),
            ("GET", "/api/casework/".to_owned()),
            ("GET", "/api/registry/v1/review-tasks".to_owned()),
            ("GET", "/session/me".to_owned()),
        ] {
            assert!(!matches(method, &path), "{method} {path}");
        }
        let unpaired = fragment_of(&files(&fixture()), "local-reply.yaml");
        assert_eq!(
            unpaired
                .pointer("/local_reply_config/mappers")
                .and_then(Value::as_array)
                .map(Vec::len),
            Some(3)
        );
    }

    /// When the function host is down, the gateway answers a function call
    /// itself in the shape of the binding's own problems: 503
    /// `function.not-started` when the call never reached the host, and 502
    /// `function.upstream-failed`, whose outcome is unknown, when it failed
    /// after it was sent. No such mapper names `UAEX`, so the check's own
    /// refusals keep their answers.
    #[test]
    fn the_local_reply_answers_for_a_function_host_that_is_down() {
        let reply = fragment_of(&files(&functions_fixture()), "local-reply.yaml");
        let mappers = reply
            .pointer("/local_reply_config/mappers")
            .and_then(Value::as_array)
            .expect("mappers");
        assert_eq!(mappers.len(), 7);
        assert_eq!(
            mappers[1].pointer("/filter/and_filter/filters/1/response_flag_filter/flags"),
            Some(&json!(["UAEX"]))
        );
        let mut seen = Vec::new();
        for (index, status, flags, answer, code, unknown) in [
            (
                3,
                503,
                json!(["UF", "UH", "UO", "NC", "DF"]),
                503,
                "not-started",
                false,
            ),
            (
                4,
                503,
                json!(["UR", "UC", "URX", "LR"]),
                502,
                "upstream-failed",
                true,
            ),
            (
                5,
                504,
                json!(["UT", "SI", "DT", "UMSDR"]),
                502,
                "upstream-failed",
                true,
            ),
            (6, 502, json!(["UPE"]), 502, "upstream-failed", true),
        ] {
            let mapper = &mappers[index];
            let filters = mapper
                .pointer("/filter/and_filter/filters")
                .and_then(Value::as_array)
                .expect("an and_filter");
            assert_eq!(filters.len(), 3, "{index}");
            assert_eq!(
                filters[0].pointer("/status_code_filter/comparison/value/default_value"),
                Some(&json!(status))
            );
            assert_eq!(filters[1]["response_flag_filter"]["flags"], flags);
            for flag in flags.as_array().expect("flags") {
                assert_ne!(flag, "UAEX");
                assert!(!seen.contains(flag), "{flag} in two mappers");
                seen.push(flag.clone());
            }
            let matches = |path: &str| reply_filter_matches(&mapper["filter"], "POST", path);
            assert!(matches("/api/functions/renew"));
            assert!(matches("/api/functions/renew/step?x=1"));
            for path in ["/api/registry/records", "/session/me", "/api/functionsx"] {
                assert!(!matches(path), "{path}");
            }
            if answer == status {
                assert!(mapper.get("status_code").is_none());
            } else {
                assert_eq!(mapper["status_code"], json!(answer));
            }
            let mut headers = vec![
                json!({"header": {"key": "cache-control", "value": "private, no-store"},
                       "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}),
                json!({"header": {"key": "x-content-type-options", "value": "nosniff"},
                       "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}),
            ];
            if code == "not-started" {
                headers.push(json!({"header": {"key": "retry-after", "value": "1"},
                                    "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}));
            }
            // Not the service's own answer: no marker.
            assert_eq!(mapper["headers_to_add"], json!(headers));
            let body = &mapper["body_format_override"];
            assert_eq!(body["content_type"], json!("application/problem+json"));
            let problem = &body["json_format"];
            assert_eq!(
                problem["type"],
                json!(format!(
                    "https://id.registrystack.org/problems/registry-platform/function/{code}"
                ))
            );
            assert_eq!(problem["code"], json!(format!("function.{code}")));
            assert_eq!(problem["status"], json!(answer));
            assert_eq!(problem["outcomeUnknown"], json!(unknown));
            assert_eq!(
                problem["traceId"],
                json!(format!("%DYNAMIC_METADATA({CALL_NAMESPACE}:id)%"))
            );
            assert!(problem["title"].as_str().is_some_and(|t| !t.is_empty()));
            assert!(problem["detail"].as_str().is_some_and(|d| !d.is_empty()));
        }
        // Without a function there is no function mapper.
        let reply = fragment_of(&files(&fixture()), "local-reply.yaml");
        assert!(!serde_json::to_string(&reply)
            .expect("json")
            .contains("/function/"));
    }

    #[tokio::test]
    async fn a_full_sender_cluster_answers_busy_as_the_sender_does() {
        let reply = fragment_of(&files(&paired_fixture()), "local-reply.yaml");
        let mappers = reply
            .pointer("/local_reply_config/mappers")
            .and_then(Value::as_array)
            .expect("mappers");
        assert_eq!(mappers.len(), 9);
        // Envoy uses the first mapper that matches: the busy answer comes
        // before the sender's unavailable one.
        let busy = &mappers[3];
        let filters = busy
            .pointer("/filter/and_filter/filters")
            .and_then(Value::as_array)
            .expect("an and_filter");
        assert_eq!(
            filters[1].pointer("/response_flag_filter/flags"),
            Some(&json!(["UO"]))
        );
        assert_eq!(filters[2], mappers[4]["filter"]["and_filter"]["filters"][2]);
        for shape in crate::sender::shapes::SHAPES {
            let path = shape_path("/api/casework/", &shape);
            assert!(reply_filter_matches(&busy["filter"], shape.method, &path));
        }
        assert!(!reply_filter_matches(
            &busy["filter"],
            "GET",
            "/api/casework/v1/review-policies"
        ));

        // The service's own busy answer, as the sender gives it.
        let service = crate::wire::problem(
            ProblemKind::Busy,
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
        );
        let mut added: Vec<(String, String)> = busy["headers_to_add"]
            .as_array()
            .expect("headers")
            .iter()
            .map(|entry| {
                assert_eq!(entry["append_action"], "OVERWRITE_IF_EXISTS_OR_ADD");
                (
                    text(&entry["header"], "key").expect("key").to_owned(),
                    text(&entry["header"], "value").expect("value").to_owned(),
                )
            })
            .collect();
        added.sort();
        let mut expected: Vec<(String, String)> = service
            .headers()
            .iter()
            .filter(|(name, _)| *name != axum::http::header::CONTENT_TYPE)
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    value.to_str().expect("ascii").to_owned(),
                )
            })
            .chain([
                ("x-content-type-options".to_owned(), "nosniff".to_owned()),
                (
                    "content-security-policy".to_owned(),
                    SENDER_CONTENT_SECURITY_POLICY.to_owned(),
                ),
            ])
            .collect();
        expected.sort();
        assert_eq!(added, expected);
        assert!(include_str!("sender.rs").contains(&format!(
            "const CONTENT_SECURITY_POLICY: &str = {};",
            quoted(SENDER_CONTENT_SECURITY_POLICY)
        )));
        assert_eq!(
            service.headers()[axum::http::header::CONTENT_TYPE],
            busy["body_format_override"]["content_type"]
                .as_str()
                .expect("content type")
        );
        let body = axum::body::to_bytes(service.into_body(), 4096)
            .await
            .expect("body");
        let body: Value = serde_json::from_slice(&body).expect("JSON");
        assert_eq!(busy["body_format_override"]["json_format"], body);
    }

    #[tokio::test]
    async fn a_sender_call_that_fails_after_dispatch_is_answered_as_the_sender_does() {
        let reply = fragment_of(&files(&paired_fixture()), "local-reply.yaml");
        let mappers = reply
            .pointer("/local_reply_config/mappers")
            .and_then(Value::as_array)
            .expect("mappers");
        let failed = &mappers[5];
        let filters = failed
            .pointer("/filter/and_filter/filters")
            .and_then(Value::as_array)
            .expect("an and_filter");
        assert_eq!(
            filters[0].pointer("/status_code_filter/comparison/value/default_value"),
            Some(&json!(503))
        );
        // A reset or a lost connection once the call is sent may follow a
        // write that landed.
        assert_eq!(
            filters[1].pointer("/response_flag_filter/flags"),
            Some(&json!(["UR", "UC", "URX", "LR"]))
        );
        assert_eq!(filters[2], mappers[4]["filter"]["and_filter"]["filters"][2]);
        // The three sender mappers for a 503 share out the unreachable flags.
        // An upstream protocol error, Envoy's 502, may also follow a call
        // the sender has sent on.
        let protocol = &mappers[8]["filter"]["and_filter"]["filters"];
        assert_eq!(
            protocol[0].pointer("/status_code_filter/comparison/value/default_value"),
            Some(&json!(502))
        );
        assert_eq!(
            protocol[1].pointer("/response_flag_filter/flags"),
            Some(&json!(["UPE"]))
        );
        assert_eq!(
            protocol[2],
            mappers[4]["filter"]["and_filter"]["filters"][2]
        );
        assert_eq!(mappers[8]["headers_to_add"], failed["headers_to_add"]);
        assert_eq!(
            mappers[8]["body_format_override"],
            failed["body_format_override"]
        );
        assert_eq!(mappers[8].get("status_code"), None, "Envoy's 502 stays");
        let mut flags: Vec<&str> = mappers[3..6]
            .iter()
            .flat_map(|mapper| {
                mapper["filter"]["and_filter"]["filters"][1]["response_flag_filter"]["flags"]
                    .as_array()
                    .expect("flags")
                    .iter()
                    .map(|flag| flag.as_str().expect("flag"))
            })
            .collect();
        flags.sort_unstable();
        let mut unreachable = UNREACHABLE_FLAGS.to_vec();
        unreachable.sort_unstable();
        assert_eq!(flags, unreachable);

        // The sender's own answer when Casework fails after the call is sent.
        let service = crate::wire::problem(
            ProblemKind::UpstreamUnavailable,
            axum::http::StatusCode::BAD_GATEWAY,
        );
        assert_eq!(failed["status_code"], json!(502));
        let mut added: Vec<(String, String)> = failed["headers_to_add"]
            .as_array()
            .expect("headers")
            .iter()
            .map(|entry| {
                (
                    text(&entry["header"], "key").expect("key").to_owned(),
                    text(&entry["header"], "value").expect("value").to_owned(),
                )
            })
            .collect();
        added.sort();
        let mut expected: Vec<(String, String)> = service
            .headers()
            .iter()
            .filter(|(name, _)| *name != axum::http::header::CONTENT_TYPE)
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    value.to_str().expect("ascii").to_owned(),
                )
            })
            .chain([
                ("x-content-type-options".to_owned(), "nosniff".to_owned()),
                (
                    "content-security-policy".to_owned(),
                    SENDER_CONTENT_SECURITY_POLICY.to_owned(),
                ),
            ])
            .collect();
        expected.sort();
        assert_eq!(added, expected);
        let body = axum::body::to_bytes(service.into_body(), 4096)
            .await
            .expect("body");
        let body: Value = serde_json::from_slice(&body).expect("JSON");
        assert_eq!(failed["body_format_override"]["json_format"], body);
    }

    #[tokio::test]
    async fn a_sender_call_that_envoy_times_out_is_answered_as_the_sender_does() {
        let reply = fragment_of(&files(&paired_fixture()), "local-reply.yaml");
        let mappers = reply
            .pointer("/local_reply_config/mappers")
            .and_then(Value::as_array)
            .expect("mappers");
        let service = crate::wire::problem(
            ProblemKind::UpstreamTimeout,
            axum::http::StatusCode::GATEWAY_TIMEOUT,
        );
        let mut expected: Vec<(String, String)> = service
            .headers()
            .iter()
            .filter(|(name, _)| *name != axum::http::header::CONTENT_TYPE)
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    value.to_str().expect("ascii").to_owned(),
                )
            })
            .chain([
                ("x-content-type-options".to_owned(), "nosniff".to_owned()),
                (
                    "content-security-policy".to_owned(),
                    SENDER_CONTENT_SECURITY_POLICY.to_owned(),
                ),
            ])
            .collect();
        expected.sort();
        let body = axum::body::to_bytes(service.into_body(), 4096)
            .await
            .expect("body");
        let body: Value = serde_json::from_slice(&body).expect("JSON");
        // Envoy's own timeouts on a sender call: the route timeout (UT), and
        // an idle or over-long stream (SI, DT or UMSDR), which Envoy answers
        // with 504 once the request has fully arrived and 408 before. Each
        // may follow a call the sender has sent on, so a page must check the
        // outcome.
        for (mapper, status, flags) in [
            (&mappers[6], 504, json!(["UT", "SI", "DT", "UMSDR"])),
            (&mappers[7], 408, json!(["SI", "DT", "UMSDR"])),
        ] {
            let filters = mapper
                .pointer("/filter/and_filter/filters")
                .and_then(Value::as_array)
                .expect("an and_filter");
            assert_eq!(
                filters[0].pointer("/status_code_filter/comparison/value/default_value"),
                Some(&json!(status))
            );
            assert_eq!(
                filters[1].pointer("/response_flag_filter/flags"),
                Some(&flags)
            );
            assert_eq!(filters[2], mappers[4]["filter"]["and_filter"]["filters"][2]);
            // A mapper changes the status only where Envoy's differs.
            assert_eq!(
                mapper.get("status_code").map_or(status, |code| {
                    u16::try_from(code.as_u64().expect("a status")).expect("a status")
                }),
                504,
                "{status}"
            );
            let mut added: Vec<(String, String)> = mapper["headers_to_add"]
                .as_array()
                .expect("headers")
                .iter()
                .map(|entry| {
                    (
                        text(&entry["header"], "key").expect("key").to_owned(),
                        text(&entry["header"], "value").expect("value").to_owned(),
                    )
                })
                .collect();
            added.sort();
            assert_eq!(added, expected, "{status}");
            assert_eq!(
                mapper["body_format_override"]["json_format"], body,
                "{status}"
            );
        }
    }

    #[test]
    fn every_mode_writes_and_checks_the_sender_files() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let root = directory
            .path()
            .canonicalize()
            .expect("canonical directory");
        let runtime = root.join("runtime.yaml");
        fs::write(&runtime, paired_fixture_text()).expect("fixture copy");
        let out = root.join("out");
        run_envoy(&runtime, Mode::Write(&out), TEST_PRODUCTION).expect("files are written");
        run_envoy(&runtime, Mode::Check(&out), TEST_PRODUCTION).expect("fresh output passes");
        for (name, needle) in [
            ("routes.yaml", "registry-session.sender.decideReviewTask"),
            ("clusters.yaml", "registry-session-sender"),
            ("local-reply.yaml", "or_filter"),
        ] {
            let path = out.join(name);
            let written = fs::read_to_string(&path).expect("written file");
            assert!(written.contains(needle), "{name}");
            fs::write(&path, written.replacen(needle, "changed", 1)).expect("changed file");
            let error = run_envoy(&runtime, Mode::Check(&out), TEST_PRODUCTION)
                .expect_err("a changed sender part fails the check");
            assert!(matches!(&error, GatewayError::Differs(names) if names == &[name]));
            run_envoy(&runtime, Mode::Write(&out), TEST_PRODUCTION).expect("rewritten");
        }
    }

    #[test]
    fn a_route_nested_under_the_casework_prefix_over_a_shape_is_refused_before_generation() {
        let nested = paired_fixture_text().replacen(
            "  - prefix: /staff/\n",
            "  - prefix: /api/casework/v1/review-tasks/\n",
            1,
        );
        let directory = tempfile::tempdir().expect("temporary directory");
        let root = directory
            .path()
            .canonicalize()
            .expect("canonical directory");
        let runtime = root.join("runtime.yaml");
        fs::write(&runtime, nested).expect("runtime file");
        let error = run_envoy(&runtime, Mode::Write(&root.join("out")), TEST_PRODUCTION)
            .expect_err("a shadowing route is refused");
        let GatewayError::Config(refused) = &error else {
            panic!("expected the configuration's refusal, got {error:?}");
        };
        assert!(
            refused.diagnostics.iter().any(|diagnostic| diagnostic.code
                == "platform.session-runtime.source-pair-shape-shadowed"),
            "{error}"
        );
        assert!(!root.join("out").exists());
    }

    #[test]
    fn the_sender_patterns_come_with_a_runtime_layer_that_admits_them() {
        let generated = files(&paired_fixture());
        let layer = fragment_of(&generated, "runtime-layer.yaml");
        assert_eq!(
            layer,
            json!({"name": "registry-session",
                   "static_layer": {"re2.max_program_size.error_level": 1024}})
        );
        assert!(
            files(&fixture())
                .iter()
                .all(|file| file.name != "runtime-layer.yaml"),
            "a file without a source pair needs no runtime layer"
        );
    }

    #[test]
    fn the_source_pair_files_are_valid_yaml_and_quote_their_names() {
        for file in files(&paired_fixture()) {
            parse_fragment(&file).unwrap_or_else(|_| panic!("{} is not valid YAML", file.name));
            assert!(!file.content.contains(" \n"), "{}", file.name);
            for line in file.content.lines() {
                if let Some(name) = line.trim_start_matches([' ', '-']).strip_prefix("name: ") {
                    assert!(name.starts_with('"'), "{line}");
                }
            }
        }
    }

    pub(super) fn sequence(value: Value) -> Vec<Value> {
        match value {
            Value::Array(items) => items,
            other => panic!("expected a sequence, got {other:?}"),
        }
    }

    pub(super) fn fragment_of(files: &[GeneratedFile], name: &str) -> Value {
        parse_fragment(
            files
                .iter()
                .find(|file| file.name == name)
                .unwrap_or_else(|| panic!("{name} is generated")),
        )
        .expect("the fragment parses")
    }
}
