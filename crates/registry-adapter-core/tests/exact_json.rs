// SPDX-License-Identifier: Apache-2.0

use registry_adapter_core::{parse_exact_json, parse_exact_schema_json};
use serde_json::json;

#[test]
fn exact_json_preserves_numeric_kinds_and_integer_identity() {
    let value =
        parse_exact_json(br#"[1,1.0,9007199254740992,9007199254740993,1.20e-1,"a\\\"123"]"#)
            .unwrap();
    assert_ne!(value[0], value[1]);
    assert_ne!(value[2], value[3]);
    assert_eq!(value[4], json!(0.12));
    assert_eq!(value[5], json!("a\\\"123"));
}

#[test]
fn schema_bounds_keep_the_full_unsigned_range_separate_from_engine_values() {
    for key in ["minimum", "exclusiveMinimum", "maximum", "exclusiveMaximum"] {
        let schema = format!(r#"{{"properties":{{"size":{{"{key}":18446744073709551615}}}}}}"#);
        let got = parse_exact_schema_json(schema.as_bytes()).unwrap();
        assert_eq!(got["properties"]["size"][key].as_u64(), Some(u64::MAX));
        assert!(parse_exact_json(schema.as_bytes()).is_err());
    }
    for invalid in [
        r#"{"maximum":18446744073709551616}"#,
        r#"{"maximum":[18446744073709551615]}"#,
        r#"{"anyOf":5,"maximum":18446744073709551615}"#,
        r#"{"maximum":1,"maximum":2}"#,
        r#"{"maximum":0.10000000000000001}"#,
        r#"{"minimum":-0}"#,
        r#"{"const":9223372036854775808}"#,
        r#"{"multipleOf":9223372036854775808}"#,
        r#"{"const":{"maximum":9223372036854775808}}"#,
        r#"{"enum":[{"minimum":18446744073709551615}]}"#,
        r#"{"default":{"exclusiveMinimum":18446744073709551615}}"#,
        r#"{"examples":[{"exclusiveMaximum":18446744073709551615}]}"#,
        r#"{"properties":{"maximum":18446744073709551615}}"#,
        r#"{"unknownKeyword":{"properties":{"n":{"minimum":18446744073709551615}}}}"#,
    ] {
        assert!(
            parse_exact_schema_json(invalid.as_bytes()).is_err(),
            "{invalid}"
        );
    }
    let nested = br#"{"$defs":{"const":{"anyOf":[{"items":{"maximum":18446744073709551615}}]}}}"#;
    assert!(parse_exact_schema_json(nested).is_ok());
}

#[test]
fn refuse_duplicate_members_and_lossy_json_at_any_depth() {
    for bad in [
        r#"{"a": null, "\u0061": true}"#,
        r#"[{"v":1,"v":2}]"#,
        r#"{"opaque":[{"value":0.12345678901234567890123}]}"#,
        "9223372036854775808",
        "18446744073709551615",
        "18446744073709551616",
        "-9223372036854775809",
        "1e-500",
        "1e900",
        "-0",
        "01",
        "[true] []",
    ] {
        assert!(parse_exact_json(bad.as_bytes()).is_err(), "{bad}");
    }
}
