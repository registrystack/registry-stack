// SPDX-License-Identifier: Apache-2.0
use super::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HttpWhen {
    pub pointer: String,
    #[cfg_attr(feature = "schema", schemars(schema_with = "literal_schema"))]
    pub equals: DataLiteral,
}

impl HttpWhen {
    pub fn valid(&self) -> bool {
        valid_pointer(&self.pointer) && valid_literal(&self.equals)
    }
    pub fn matches(&self, value: &Value) -> bool {
        self.valid()
            && value.pointer(&self.pointer).is_some_and(|v| {
                serde_json::to_value(&self.equals)
                    .as_ref()
                    .is_ok_and(|expected| v == expected)
            })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HttpResponse {
    pub status: LocalId,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub when: Option<HttpWhen>,
    #[serde(default)]
    pub fields: Index<HttpField>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpField {
    #[serde(rename = "type")]
    pub kind: Type,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub pointer: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub header: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub body: Option<Body>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub optional: bool,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub minimum: Option<i64>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub maximum: Option<i64>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub minimum_length: Option<BoundedU32<1, 65536>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub maximum_length: Option<BoundedU32<1, 65536>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub maximum_utf8_bytes: Option<BoundedU32<1, 262144>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub scale: Option<BoundedU32<0, 18>>,
    #[serde(default, skip_serializing_if = "no_codes")]
    pub codes: UniqueList<LocalId>,
}

fn no_codes(codes: &UniqueList<LocalId>) -> bool {
    codes.is_empty()
}

fn invalid() -> Diagnostic {
    error("http.responses","Map each outcome to a local status and one compatible bounded source per output. Reserve status and receipt for the worker.")
}

impl HttpField {
    fn field(&self, name: &str) -> Checked<Field> {
        let mut f = Field {
            kind: self.kind,
            optional: self.optional,
            minimum: self.minimum,
            maximum: self.maximum,
            minimum_length: self.minimum_length,
            maximum_length: self.maximum_length,
            maximum_utf8_bytes: self.maximum_utf8_bytes,
            scale: self.scale,
            codes: self.codes.clone(),
            basis: Basis::Proposed,
            ..Field::default()
        };
        match (&self.pointer, &self.header, &self.body) {
            (None, None, None)
                if name == "httpStatus" && f.kind == Type::Integer && !f.optional =>
            {
                if f.minimum.is_none() && f.maximum.is_none() {
                    f.minimum = Some(100);
                    f.maximum = Some(599);
                }
                if !f.bounds().is_some_and(|(lo, hi)| lo >= 100 && hi <= 599) {
                    return Err(invalid());
                }
            }
            (Some(p), None, None) if name != "httpStatus" && valid_pointer(p) => {}
            (None, Some(h), None)
                if name != "httpStatus"
                    && token(h)
                    && safe_name(h)
                    && !matches!(f.kind, Type::Boolean | Type::Integer) => {}
            (None, None, Some(Body::Text)) if name != "httpStatus" && f.kind == Type::String => {}
            _ => return Err(invalid()),
        }
        if !fields::field_name(name)
            || matches!(
                name,
                "status" | "receipt" | "evidence" | "operationKey" | "requestDigest"
            )
            || matches!(f.kind, Type::Collection | Type::Reference)
            || !f.well_formed()
        {
            return Err(invalid());
        }
        Ok(f)
    }
}

fn mappable(code: u16) -> bool {
    matches!(code,200..=299|400..=499) && !matches!(code, 401 | 403 | 407 | 408 | 425 | 429 | 451)
}

impl HttpMapping {
    pub fn response(&self, code: u16) -> Option<&HttpResponse> {
        if !mappable(code) {
            return None;
        }
        self.responses.get(&code.to_string()).or_else(|| {
            if code < 300 {
                self.responses.get("default")
            } else {
                None
            }
        })
    }

    pub fn statuses(&self) -> impl Iterator<Item = &str> {
        self.responses
            .values()
            .map(|r| r.status.as_str())
            .chain(self.after_budget.iter().map(|s| s.as_str()))
            .collect::<BTreeSet<_>>()
            .into_iter()
    }

    pub fn mapped_fields(&self) -> impl Iterator<Item = &str> {
        self.responses
            .values()
            .flat_map(|r| r.fields.keys().map(String::as_str))
            .collect::<BTreeSet<_>>()
            .into_iter()
    }

    /// The same local status always has the same required fields. Each
    /// individual response must be able to produce that shape.
    pub fn outputs(&self) -> Checked<Fields> {
        let codes = self
            .statuses()
            .map(LocalId::new)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_invalid_response_status| invalid())?;
        if self.responses.is_empty() || self.responses.len() > 128 || codes.len() > 128 {
            return Err(invalid());
        }
        let mut result = Fields::new();
        let mut active = Index::<BTreeSet<LocalId>>::new();
        for (code, r) in &self.responses {
            let status = code
                .parse::<u16>()
                .ok()
                .filter(|n| mappable(*n) && n.to_string() == *code);
            if (code != "default" && status.is_none())
                || self.after_budget.as_ref() == Some(&r.status)
                || matches!(r.status.as_str(), "expired" | "not-checked")
                || r.when.as_ref().is_some_and(|w| !w.valid())
            {
                return Err(invalid());
            }
            let mut headers = BTreeSet::new();
            let mut text = false;
            let mut json = r.when.is_some();
            for (name, mapped) in &r.fields {
                let f = mapped.field(name)?;
                if name == "httpStatus"
                    && !status.map_or_else(
                        || f.accepts(&Value::from(200)) && f.accepts(&Value::from(299)),
                        |n| f.accepts(&Value::from(n)),
                    )
                {
                    return Err(invalid());
                }
                if let Some(h) = &mapped.header {
                    if !headers.insert(h.to_ascii_lowercase()) || headers.len() > 32 {
                        return Err(invalid());
                    }
                }
                if mapped.body.is_some() && std::mem::replace(&mut text, true) {
                    return Err(invalid());
                }
                json |= mapped.pointer.is_some();
                if let Some(prior) = result.get(name) {
                    if !f.accepts_type(prior) || !prior.accepts_type(&f) {
                        return Err(invalid());
                    }
                } else {
                    result.insert(name.clone(), f);
                }
                active
                    .entry(name.clone())
                    .or_default()
                    .insert(r.status.clone());
            }
            if text && json || (text || json) && matches!(status, Some(204 | 205)) {
                return Err(invalid());
            }
        }
        if result.len() > 127 {
            return Err(invalid());
        }
        for (name, statuses) in active {
            let f = result.get_mut(&name).ok_or_else(invalid)?;
            if !f.optional
                && self
                    .responses
                    .values()
                    .any(|r| statuses.contains(&r.status) && !r.fields.contains_key(&name))
            {
                return Err(invalid());
            }
            if statuses.len() != codes.len() {
                f.on = UniqueList::new(statuses.into_iter().collect())
                    .map_err(|_duplicate_field_status| invalid())?;
            }
        }
        result.insert(
            "status".to_owned(),
            Field {
                kind: Type::Code,
                basis: Basis::Proposed,
                codes: UniqueList::new(codes).map_err(|_duplicate_output_status| invalid())?,
                ..Field::default()
            },
        );
        Ok(result)
    }

    pub(super) fn check_outputs(&self, outputs: &Fields) -> Checked<()> {
        let expected = self.outputs()?;
        if expected.len() != outputs.len() {
            return Err(invalid());
        }
        for (name, mut f) in expected {
            let actual = outputs.get(&name).ok_or_else(invalid)?;
            // A named provider may request a confirmed projection. Only the
            // trusted installation can approve it for the original contract.
            f.basis = actual.basis;
            if !actual.well_formed()
                || actual.constant
                || !matches!(actual.basis, Basis::Proposed | Basis::Confirmed)
                || !f.accepts_type(actual)
                || !actual.accepts_type(&f)
                || f.on.len() != actual.on.len()
                || f.on.iter().any(|v| !actual.on.contains(v))
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
}
