// SPDX-License-Identifier: Apache-2.0
//! Pure expansion. Keep segments, pairs and file slots separate until the
//! host admits a peer and resolves exact private versions.
use super::*;

pub struct Rendered {
    pub method: String,
    pub path: Vec<String>,
    pub url: Option<String>,
    pub headers: Vec<(String, String)>,
    pub query: Vec<(String, String)>,
    pub body: Option<Payload>,
}

pub enum Payload {
    Json(Value),
    Form(Vec<(String, String)>),
    Text(String),
    File(String),
    Multipart(Vec<(String, String, PartValue)>),
}

pub enum PartValue {
    Text(String),
    File(String),
}

fn invalid() -> Diagnostic {
    error(
        "http",
        "Supply the selected method, complete segments, safe headers and bounded values.",
    )
}

pub(super) fn header_value(s: &str) -> bool {
    s.len() <= 8192
        && !s.is_empty()
        && s.trim() == s
        && s.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}

fn scalar(v: &Value) -> Checked<String> {
    match v {
        Value::String(s) => Ok(s.clone()),
        Value::Number(_) | Value::Bool(_) => Ok(v.to_string()),
        _ => Err(invalid()),
    }
}

struct Values<'a> {
    input: &'a Value,
    key: &'a str,
    bytes: usize,
}

impl Values<'_> {
    fn get(&mut self, s: &Source) -> Checked<Option<Value>> {
        let value = match s {
            Source::From(name) if name == "operationKey" => Some(Value::from(self.key)),
            Source::From(name) => self.input.get(name).cloned(),
            Source::Value(v) if valid_literal(v) => {
                Some(serde_json::to_value(v).map_err(|_may_quote_request_literal| invalid())?)
            }
            _ => return Err(invalid()),
        };
        // Reusing one input many times must not amplify a bounded input
        // into an unbounded allocation before the host measures wire bytes.
        if let Some(v) = &value {
            self.bytes += v.as_str().map_or(1, str::len);
            if self.bytes > 1_048_576 {
                return Err(invalid());
            }
        }
        Ok(value)
    }

    fn text(&mut self, s: &Source) -> Checked<String> {
        scalar(&self.get(s)?.ok_or_else(invalid)?)
    }

    fn pairs(&mut self, items: &[HttpParameter]) -> Checked<Vec<(String, String)>> {
        let mut pairs = Vec::new();
        for p in items {
            if let Some(v) = self.get(&p.value)? {
                pairs.push((p.name.clone(), scalar(&v)?));
            }
        }
        Ok(pairs)
    }

    fn body(&mut self, body: &HttpBody, inputs: &Fields) -> Checked<Payload> {
        Ok(match body {
            HttpBody::Text(s) => Payload::Text(self.text(s)?),
            HttpBody::Form(items) => Payload::Form(self.pairs(items)?),
            HttpBody::Json(items) => {
                let mut root = Value::Object(Default::default());
                for (p, s) in items {
                    let Some(v) = self.get(s)? else { continue };
                    if !valid_pointer(p) || p.matches('/').count() > 32 {
                        return Err(invalid());
                    }
                    let mut target = &mut root;
                    for raw in p.split('/').skip(1) {
                        let key = raw.replace("~1", "/").replace("~0", "~");
                        target = target
                            .as_object_mut()
                            .ok_or_else(invalid)?
                            .entry(key)
                            .or_insert_with(|| Value::Object(Default::default()));
                    }
                    if !target.as_object().is_some_and(|o| o.is_empty()) {
                        return Err(invalid());
                    }
                    *target = v;
                }
                Payload::Json(root)
            }
            HttpBody::File(s) => Payload::File(s.file_input(inputs).ok_or_else(invalid)?.into()),
            HttpBody::Multipart(items) => {
                let mut parts = Vec::new();
                for p in items {
                    let value = match p.source.file_input(inputs) {
                        Some(k) => PartValue::File(k.into()),
                        None => PartValue::Text(self.text(&p.source)?),
                    };
                    parts.push((p.name.clone(), p.media_type.clone(), value));
                }
                Payload::Multipart(parts)
            }
        })
    }
}

impl HttpMapping {
    /// Render a validated mapping without performing I/O. Only the worker
    /// provides the operation key. Do not retain or log the returned data.
    pub fn render(
        &self,
        inputs: &Fields,
        values: &Value,
        operation_key: &str,
    ) -> Checked<Rendered> {
        self.validate_values(inputs, values)?;
        if operation_key.is_empty() || inputs.contains_key("operationKey") {
            return Err(invalid());
        }
        let mut v = Values {
            input: values,
            key: operation_key,
            bytes: 0,
        };
        let method = match &self.method {
            HttpMethod::Literal(s) => s.clone(),
            HttpMethod::Mapped(s) => v.text(s)?,
        };
        if !application_method(&method)
            || self.body.is_some() && matches!(method.as_str(), "GET" | "HEAD")
        {
            return Err(invalid());
        }
        let mut path = Vec::new();
        if let Some(template) = self.path.as_deref().filter(|p| *p != "/") {
            if !valid_http_path(template, inputs) {
                return Err(invalid());
            }
            for raw in template.split('/').skip(1) {
                let segment = match path_input(raw) {
                    Some(k) => v.text(&Source::From(k.to_owned()))?,
                    None => raw.to_owned(),
                };
                if !registry_platform_config::valid_path_value(&segment)
                    || segment.chars().any(char::is_control)
                {
                    return Err(invalid());
                }
                path.push(segment);
            }
        }
        let url = self.url.as_ref().map(|s| v.text(s)).transpose()?;
        let mut headers = Vec::new();
        for (k, h) in &self.headers {
            for s in h.sources() {
                let value = v.text(s)?;
                if !header_value(&value) {
                    return Err(invalid());
                }
                headers.push((k.clone(), value));
            }
        }
        let query = v.pairs(&self.query)?;
        if query.iter().any(|(_, v)| v.chars().any(char::is_control)) {
            return Err(invalid());
        }
        let body = self.body.as_ref().map(|b| v.body(b, inputs)).transpose()?;
        Ok(Rendered {
            method,
            path,
            url,
            headers,
            query,
            body,
        })
    }
}
