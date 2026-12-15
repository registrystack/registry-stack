// SPDX-License-Identifier: Apache-2.0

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
