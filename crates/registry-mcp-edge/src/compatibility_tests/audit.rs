// SPDX-License-Identifier: Apache-2.0

use std::{
    io::{self, Write},
    sync::{Arc, Mutex},
};

use registry_platform_audit::AuditWriter;
use registry_platform_httpsec::TraceId;
use serde_json::Value;

use crate::audit::{AuditOptions, ToolAudit, ToolAuditLog};

#[derive(Clone, Default)]
pub(super) struct Buffer(Arc<Mutex<Vec<u8>>>);

impl Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().expect("buffer lock").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn fixture() -> (ToolAuditLog, AuditWriter, Buffer, AuditOptions) {
    let buffer = Buffer::default();
    let writer = AuditWriter::from_line_sink(
        Box::new(buffer.clone()),
        registry_platform_config::Posture::Development,
    );
    (
        ToolAuditLog::new(writer.clone()),
        writer,
        buffer,
        AuditOptions::new("registry-breg-mcp.tool-call/v1", "breg_mcp.tool_call")
            .expect("audit options"),
    )
}

pub(super) fn entries(buffer: &Buffer) -> Vec<Value> {
    String::from_utf8(buffer.0.lock().expect("buffer lock").clone())
        .expect("UTF-8 audit")
        .lines()
        .map(|line| serde_json::from_str(line).expect("audit line"))
        .collect()
}

#[tokio::test]
async fn request_and_response_are_minimized_and_share_correlation() {
    let (audit, _, buffer, options) = fixture();
    let record = ToolAudit {
        tool: "get_my_details",
        principal_pseudonym: "principal-pseudonym",
        client_pseudonym: "client-pseudonym",
        trace_id: None,
    };
    let mut request = audit
        .begin("correlation-a".to_owned(), &options, &record)
        .await
        .expect("request audit");
    request
        .respond(record.response("breg_mcp.tool_call", "ok", None))
        .await
        .expect("response audit");

    let entries = entries(&buffer);
    assert_eq!(entries.len(), 2);
    assert!(entries
        .iter()
        .all(|entry| entry["posture"] == "development"));
    assert_eq!(entries[0]["schema"], "registry-breg-mcp.tool-call/v1");
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(entries[1]["phase"], "response");
    assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
    assert_eq!(entries[0]["correlation"], "correlation-a");
    assert_eq!(entries[0]["record"]["tool"], "get_my_details");
    assert_eq!(
        entries[0]["record"]["principalPseudonym"],
        "principal-pseudonym"
    );
    assert_eq!(entries[0]["record"]["clientPseudonym"], "client-pseudonym");
    assert!(entries[0]["record"].get("outcome").is_none());
    assert!(entries[0]["record"].get("traceId").is_none());
    assert!(entries[1]["record"].get("traceId").is_none());
    assert_eq!(entries[1]["record"]["outcome"], "ok");
    assert!(!buffer_text(&buffer).contains("requestId"));
    for forbidden in ["subject-a", "Bearer", "registry-value"] {
        assert!(!buffer_text(&buffer).contains(forbidden));
    }
}

#[tokio::test]
async fn a_dropped_request_writes_unfinished_with_the_same_correlation() {
    let (audit, writer, buffer, options) = fixture();
    let record = ToolAudit {
        tool: "update_application",
        principal_pseudonym: "principal-pseudonym",
        client_pseudonym: "client-pseudonym",
        trace_id: None,
    };
    let request = audit
        .begin("correlation-b".to_owned(), &options, &record)
        .await
        .expect("request audit");
    drop(request);
    writer.wait_for_detached_entries();

    let entries = entries(&buffer);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["schema"], "registry-breg-mcp.tool-call/v1");
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(entries[1]["phase"], "response");
    assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
    assert_eq!(entries[1]["correlation"], "correlation-b");
    assert_eq!(entries[1]["record"]["outcome"], "unfinished");
    assert!(entries[1]["record"].get("reason").is_none());
    assert!(entries[0]["record"].get("traceId").is_none());
    assert!(entries[1]["record"].get("traceId").is_none());
}

#[tokio::test]
async fn inbound_trace_id_is_recorded_on_request_response_and_detached_unfinished() {
    const OK_TRACE: &str = "0123456789abcdef0123456789abcdef";
    const REFUSED_TRACE: &str = "abcdef0123456789abcdef0123456789";
    const DROPPED_TRACE: &str = "fedcba9876543210fedcba9876543210";

    let (audit, writer, buffer, options) = fixture();
    let ok_trace = TraceId::parse(OK_TRACE).expect("ok trace");
    let refused_trace = TraceId::parse(REFUSED_TRACE).expect("refused trace");
    let dropped_trace = TraceId::parse(DROPPED_TRACE).expect("dropped trace");

    let ok_record = ToolAudit {
        tool: "get_my_details",
        principal_pseudonym: "principal-pseudonym",
        client_pseudonym: "client-pseudonym",
        trace_id: Some(&ok_trace),
    };
    let mut ok_req = audit
        .begin("correlation-ok".to_owned(), &options, &ok_record)
        .await
        .expect("ok request");
    ok_req
        .respond(ok_record.response("breg_mcp.tool_call", "ok", None))
        .await
        .expect("ok response");

    let refused_record = ToolAudit {
        tool: "get_my_details",
        principal_pseudonym: "principal-pseudonym",
        client_pseudonym: "client-pseudonym",
        trace_id: Some(&refused_trace),
    };
    let mut refused_req = audit
        .begin("correlation-refused".to_owned(), &options, &refused_record)
        .await
        .expect("refused request");
    refused_req
        .respond(refused_record.response("breg_mcp.tool_call", "refused", Some("not-found")))
        .await
        .expect("refused response");

    let dropped_record = ToolAudit {
        tool: "update_application",
        principal_pseudonym: "principal-pseudonym",
        client_pseudonym: "client-pseudonym",
        trace_id: Some(&dropped_trace),
    };
    let dropped_req = audit
        .begin("correlation-dropped".to_owned(), &options, &dropped_record)
        .await
        .expect("dropped request");
    drop(dropped_req);
    writer.wait_for_detached_entries();

    let entries = entries(&buffer);
    assert_eq!(entries.len(), 6);
    for (correlation, outcome, trace_id) in [
        ("correlation-ok", "ok", OK_TRACE),
        ("correlation-refused", "refused", REFUSED_TRACE),
        ("correlation-dropped", "unfinished", DROPPED_TRACE),
    ] {
        let paired: Vec<_> = entries
            .iter()
            .filter(|entry| entry["correlation"] == correlation)
            .collect();
        assert_eq!(paired.len(), 2);
        assert_eq!(paired[0]["phase"], "request");
        assert_eq!(paired[1]["phase"], "response");
        assert_eq!(paired[1]["record"]["outcome"], outcome);
        assert_eq!(paired[0]["record"]["traceId"], trace_id);
        assert_eq!(paired[1]["record"]["traceId"], trace_id);
    }
}

pub(super) fn buffer_text(buffer: &Buffer) -> String {
    String::from_utf8(buffer.0.lock().expect("buffer lock").clone()).expect("UTF-8 audit")
}
