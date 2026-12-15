// SPDX-License-Identifier: Apache-2.0
//! JUnit XML for CLI test reports. Each product maps its results to suites.

pub struct Suite {
    pub name: String,
    pub cases: Vec<Case>,
}

impl Suite {
    #[must_use]
    pub fn failures(&self) -> usize {
        self.cases
            .iter()
            .filter(|case| case.failure.is_some())
            .count()
    }
}

pub struct Case {
    pub name: String,
    pub failure: Option<Failure>,
}

pub struct Failure {
    pub message: String,
    pub detail: Option<String>,
}

/// Render the JUnit document for a run that failed before it evaluated
/// anything: one `setup` suite whose single case carries the failure.
#[must_use]
pub fn render_setup_failure(binary: &str, command: &str, message: &str) -> String {
    let suites = [Suite {
        name: "setup".to_owned(),
        cases: vec![Case {
            name: format!("{binary} {command}"),
            failure: Some(Failure {
                message: message.to_owned(),
                detail: None,
            }),
        }],
    }];
    render_suites(binary, command, &suites)
}

/// Render the supplied suites and cases in order as one JUnit XML document.
#[must_use]
pub fn render_suites(binary: &str, command: &str, suites: &[Suite]) -> String {
    let tests: usize = suites.iter().map(|suite| suite.cases.len()).sum();
    let failures: usize = suites.iter().map(Suite::failures).sum();
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    xml.push_str(&format!(
        "<testsuites name=\"{}\" tests=\"{tests}\" failures=\"{failures}\" errors=\"0\">\n",
        escape(&format!("{binary} {command}"))
    ));
    for suite in suites {
        xml.push_str(&format!(
            "  <testsuite name=\"{}\" tests=\"{}\" failures=\"{}\" errors=\"0\" skipped=\"0\">\n",
            escape(&suite.name),
            suite.cases.len(),
            suite.failures()
        ));
        for case in &suite.cases {
            let open = format!(
                "    <testcase classname=\"{}\" name=\"{}\"",
                escape(&suite.name),
                escape(&case.name)
            );
            match &case.failure {
                None => xml.push_str(&format!("{open}/>\n")),
                Some(failure) => {
                    xml.push_str(&format!("{open}>\n"));
                    match failure
                        .detail
                        .as_deref()
                        .filter(|detail| !detail.is_empty())
                    {
                        None => xml.push_str(&format!(
                            "      <failure message=\"{}\"/>\n",
                            escape(&failure.message)
                        )),
                        Some(detail) => xml.push_str(&format!(
                            "      <failure message=\"{}\">{}</failure>\n",
                            escape(&failure.message),
                            escape(detail)
                        )),
                    }
                    xml.push_str("    </testcase>\n");
                }
            }
        }
        xml.push_str("  </testsuite>\n");
    }
    xml.push_str("</testsuites>\n");
    xml
}

/// Escape text for an XML attribute or element, dropping the control
/// characters XML 1.0 cannot carry at all.
fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            '\t' | '\n' | '\r' => escaped.push(character),
            control if control < ' ' => {}
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn junit_document_matches_the_evidence_bytes() {
        let suites = [
            Suite {
                name: "check".to_owned(),
                cases: vec![Case {
                    name: "evidence check".to_owned(),
                    failure: None,
                }],
            },
            Suite {
                name: "fixtures/a&b.yaml".to_owned(),
                cases: vec![
                    Case {
                        name: "positive".to_owned(),
                        failure: None,
                    },
                    Case {
                        name: "negative".to_owned(),
                        failure: Some(Failure {
                            message: "expected \"refused\"".to_owned(),
                            detail: Some("actual: <passed>\n".to_owned()),
                        }),
                    },
                ],
            },
        ];
        let document = render_suites("evidencectl", "fixtures run", &suites);
        assert_eq!(
            document.as_bytes(),
            br#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="evidencectl fixtures run" tests="3" failures="1" errors="0">
  <testsuite name="check" tests="1" failures="0" errors="0" skipped="0">
    <testcase classname="check" name="evidence check"/>
  </testsuite>
  <testsuite name="fixtures/a&amp;b.yaml" tests="2" failures="1" errors="0" skipped="0">
    <testcase classname="fixtures/a&amp;b.yaml" name="positive"/>
    <testcase classname="fixtures/a&amp;b.yaml" name="negative">
      <failure message="expected &quot;refused&quot;">actual: &lt;passed&gt;
</failure>
    </testcase>
  </testsuite>
</testsuites>
"#
        );

        let setup = render_setup_failure("evidencectl", "fixtures run", "missing <project>");
        assert_eq!(
            setup.as_bytes(),
            br#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="evidencectl fixtures run" tests="1" failures="1" errors="0">
  <testsuite name="setup" tests="1" failures="1" errors="0" skipped="0">
    <testcase classname="setup" name="evidencectl fixtures run">
      <failure message="missing &lt;project&gt;"/>
    </testcase>
  </testsuite>
</testsuites>
"#
        );
    }

    #[test]
    fn junit_escaping_covers_markup_quotes_and_forbidden_controls() {
        assert_eq!(
            escape("a<b>&\"c\"'d'\u{1}\n"),
            "a&lt;b&gt;&amp;&quot;c&quot;&apos;d&apos;\n"
        );
        assert_eq!(escape("\0\t\n\u{b}\r\u{1f} "), "\t\n\r ");
    }
}
