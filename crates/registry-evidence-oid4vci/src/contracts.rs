//! Deterministic OpenAPI contract for the complete public delivery listener.

use serde_json::{json, Value};

use crate::{
    draft13,
    service::{
        AUTHORIZATION_SERVER_METADATA_PATH, CREDENTIAL_PATH, HEALTH_PATH, ISSUER_METADATA_PATH,
        NONCE_PATH, OFFERS_PATH, READY_PATH, TOKEN_PATH,
    },
    CREDENTIAL_FORMAT, PRE_AUTHORIZED_CODE_GRANT_TYPE,
};

#[cfg(test)]
use crate::service::PUBLIC_ROUTES;

/// Generate the committed public HTTP contract from the same route constants
/// and closed profile vocabulary used by the runtime.
#[must_use]
pub fn openapi_document() -> Value {
    let mut paths = serde_json::Map::new();
    paths.insert(
        HEALTH_PATH.to_owned(),
        json!({"get": probe_operation("health", "Liveness probe", "HealthResponse")}),
    );
    paths.insert(READY_PATH.to_owned(), json!({"get": readiness_operation()}));
    paths.insert(
        ISSUER_METADATA_PATH.to_owned(),
        json!({
            "get": {
                "operationId": "getCredentialIssuerMetadata",
                "summary": "Discover the frozen wallet-delivery profile",
                "responses": {
                    "200": json_response("Credential issuer metadata", "CredentialIssuerMetadata"),
                    "403": catalog_refusal_response(),
                    "408": problem_response("The configured request deadline elapsed"),
                    "503": problem_response("Backing Evidence discovery is unavailable")
                }
            }
        }),
    );
    paths.insert(
        AUTHORIZATION_SERVER_METADATA_PATH.to_owned(),
        json!({
            "get": {
                "operationId": "getAuthorizationServerMetadata",
                "summary": "Discover the anonymous pre-authorized token endpoint",
                "responses": {
                    "200": json_response("Authorization server metadata", "AuthorizationServerMetadata"),
                    "408": problem_response("The configured request deadline elapsed")
                }
            }
        }),
    );
    paths.insert(
        OFFERS_PATH.to_owned(),
        json!({
            "post": {
                "operationId": "createCredentialOffer",
                "summary": "Create one adopter-authorized credential offer",
                "security": [{"offerBearer": []}],
                "requestBody": required_json_body("OfferRequest"),
                "responses": {
                    "201": json_response("Credential offer", "OfferResponse"),
                    "400": problem_response("The offer request is outside the published catalog"),
                    "401": bearer_problem_response("The offer bearer token is missing or refused"),
                    "403": offer_forbidden_response(),
                    "408": problem_response("The configured request deadline elapsed"),
                    "429": retry_response("The request budget is spent; retry after the interval in Retry-After"),
                    "413": framework_response("The request body exceeds the configured byte limit"),
                    "503": problem_response("Authorization, Evidence discovery, or bounded state is unavailable")
                }
            }
        }),
    );
    paths.insert(
        TOKEN_PATH.to_owned(),
        json!({
            "post": {
                "operationId": "redeemPreAuthorizedCode",
                "summary": "Redeem one pre-authorized code anonymously",
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/x-www-form-urlencoded": {
                            "schema": {"$ref": "#/components/schemas/TokenRequest"}
                        }
                    }
                },
                "responses": {
                    "200": json_response("Single-use access token", "TokenResponse"),
                    "400": problem_response("The form cannot be decoded, or the grant or code was refused"),
                    "408": problem_response("The configured request deadline elapsed"),
                    "429": retry_response("The request budget is spent; retry after the interval in Retry-After"),
                    "413": framework_response("The request body exceeds the configured byte limit"),
                    "415": framework_response("The request is not form encoded"),
                    "503": problem_response("The bounded state store is unavailable")
                }
            }
        }),
    );
    paths.insert(
        NONCE_PATH.to_owned(),
        json!({
            "post": {
                "operationId": "createCredentialNonce",
                "summary": "Mint one stateless proof nonce",
                "requestBody": {
                    "required": false,
                    "content": {"application/json": {"schema": {"type": "object", "maxProperties": 0}}}
                },
                "responses": {
                    "200": json_response("Stateless nonce", "NonceResponse"),
                    "400": problem_response("The nonce request was not empty"),
                    "408": problem_response("The configured request deadline elapsed"),
                    "429": retry_response("The request budget is spent; retry after the interval in Retry-After"),
                    "413": framework_response("The request body exceeds the configured byte limit")
                }
            }
        }),
    );
    paths.insert(
        CREDENTIAL_PATH.to_owned(),
        json!({
            "post": {
                "operationId": "issueHolderBoundCredentials",
                "summary": "Exchange one claimed token and plural proofs for plural credentials",
                "security": [{"credentialBearer": []}],
                "requestBody": required_json_body("CredentialRequest"),
                "responses": {
                    "200": json_response("Evidence credentials, byte-for-byte", "CredentialResponse"),
                    "400": credential_bad_request_response(),
                    "401": bearer_problem_response("The access token is missing, unknown, expired, or already claimed"),
                    "408": problem_response("The configured request deadline elapsed"),
                    "429": retry_response("The request budget is spent; retry after the interval in Retry-After"),
                    "413": framework_response("The request body exceeds the configured byte limit"),
                    "503": problem_response("Bounded state is unavailable before the access token can be claimed")
                }
            }
        }),
    );
    for (path, item) in draft13::openapi_paths() {
        paths.insert(path.to_owned(), item);
    }
    let mut component_schemas = schemas();
    if let (Some(target), Value::Object(additions)) = (
        component_schemas.as_object_mut(),
        draft13::openapi_schemas(),
    ) {
        target.extend(additions);
    }

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Registry Evidence OID4VCI delivery API",
            "version": "1",
            "description": "Narrow OID4VCI 1.0 Final delivery profile, plus an optional, separately identified OID4VCI Draft 13 compatibility profile under /protocol/oid4vci/draft-13 that exists only when the deployment configures draft13Profile. The normative source is products/evidence/contracts/oid4vci-profile.yaml. This contract does not claim full issuer certification or conformance."
        },
        "paths": Value::Object(paths),
        "components": {
            "securitySchemes": {
                "offerBearer": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
                "credentialBearer": {"type": "http", "scheme": "bearer"}
            },
            "schemas": component_schemas
        },
        "x-unsupported-capabilities": [
            "authorization-code", "par", "dpop", "remote-did-resolution",
            "additional-credential-formats", "deferred-issuance", "notifications",
            "credential-status-or-lifecycle", "multi-replica-state", "plugin-extensibility"
        ],
        "x-compatibility-profiles": {
            "draft-13": {
                "pathPrefix": draft13::PATH_PREFIX,
                "enabledBy": "draft13Profile",
                "scope": "pre-authorized code only, for wallets that accept third-party issuance over OpenID4VCI Draft 13 only"
            }
        }
    })
}

fn probe_operation(operation: &str, summary: &str, schema: &str) -> Value {
    json!({
        "operationId": operation,
        "summary": summary,
        "responses": {
            "200": json_response("Process status", schema),
            "408": problem_response("The configured request deadline elapsed")
        }
    })
}

fn readiness_operation() -> Value {
    let mut operation =
        probe_operation("readiness", "Process readiness probe", "ReadinessResponse");
    operation["responses"]["503"] = json_response(
        "The required local audit destination is stopped or stalled",
        "ReadinessResponse",
    );
    operation
}

fn required_json_body(schema: &str) -> Value {
    json!({
        "required": true,
        "content": {"application/json": {"schema": {"$ref": format!("#/components/schemas/{schema}")}}}
    })
}

pub(crate) fn json_response(description: &str, schema: &str) -> Value {
    json!({
        "description": description,
        "headers": {
            "Cache-Control": {"schema": {"type": "string", "const": "no-store"}},
            "Pragma": {"schema": {"type": "string", "const": "no-cache"}}
        },
        "content": {"application/json": {"schema": {"$ref": format!("#/components/schemas/{schema}")}}}
    })
}

pub(crate) fn problem_response(description: &str) -> Value {
    json!({
        "description": description,
        "headers": {
            "Cache-Control": {"schema": {"type": "string", "const": "no-store"}},
            "Pragma": {"schema": {"type": "string", "const": "no-cache"}}
        },
        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Problem"}}}
    })
}

fn credential_bad_request_response() -> Value {
    let mut response = problem_response(
        "The configuration, nonce, proof, or post-claim credential request was terminally refused",
    );
    response["content"]["application/json"]["schema"] = json!({
        "allOf": [
            {"$ref": "#/components/schemas/Problem"},
            {
                "type": "object",
                "properties": {
                    "error": {"enum": [
                        "invalid_credential_request", "invalid_proof", "invalid_nonce",
                        "credential_request_denied"
                    ]}
                }
            }
        ]
    });
    response["content"]["application/json"]["examples"] = json!({
        "postClaimCredentialRequestDenied": {
            "summary": "A claimed authorization cannot be retried",
            "value": {
                "error": "credential_request_denied",
                "error_description": "this credential request cannot be completed"
            }
        }
    });
    response
}

pub(crate) fn offer_forbidden_response() -> Value {
    let mut response = problem_response(
        "The authenticated caller is not admitted to create offers, or backing Evidence refused authenticated catalog discovery",
    );
    response["content"]["application/json"]["schema"] = json!({
        "allOf": [
            {"$ref": "#/components/schemas/Problem"},
            {
                "type": "object",
                "properties": {
                    "error": {"enum": ["access_denied", "invalid_credential_request"]}
                }
            }
        ]
    });
    response["content"]["application/json"]["examples"] = json!({
        "callerNotAuthorized": {
            "summary": "The verified offer caller is not admitted",
            "value": {
                "error": "access_denied",
                "error_description": "the caller is not authorized to create offers"
            }
        },
        "catalogRefused": {
            "summary": "The authenticated Evidence catalog was refused",
            "value": {
                "error": "invalid_credential_request",
                "error_description": "the credential source refused this request"
            }
        }
    });
    response
}

pub(crate) fn catalog_refusal_response() -> Value {
    let mut response = problem_response("Backing Evidence refused authenticated catalog discovery");
    response["content"]["application/json"]["schema"] = json!({
        "allOf": [
            {"$ref": "#/components/schemas/Problem"},
            {
                "type": "object",
                "properties": {
                    "error": {"enum": ["invalid_credential_request"]}
                }
            }
        ]
    });
    response["content"]["application/json"]["examples"] = json!({
        "catalogRefused": {
            "summary": "The authenticated Evidence catalog was refused",
            "value": {
                "error": "invalid_credential_request",
                "error_description": "the credential source refused this request"
            }
        }
    });
    response
}

pub(crate) fn bearer_problem_response(description: &str) -> Value {
    let mut response = problem_response(description);
    response["headers"]["WWW-Authenticate"] =
        json!({"schema": {"type": "string", "const": "Bearer"}});
    response
}

pub(crate) fn framework_response(description: &str) -> Value {
    problem_response(description)
}

/// A refusal that tells the caller when to come back.
pub(crate) fn retry_response(description: &str) -> Value {
    let mut response = problem_response(description);
    response["headers"]["Retry-After"] = json!({"schema": {"type": "integer", "minimum": 1}});
    response
}

fn schemas() -> Value {
    let display_text = json!({"type": "string", "minLength": 1, "maxLength": 256});
    let locale = json!({
        "type": "string", "maxLength": 35, "pattern": "^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$"
    });
    let color = json!({"type": "string", "pattern": "^#[0-9A-Fa-f]{6}$"});
    json!({
        "HealthResponse": {
            "type": "object", "additionalProperties": false, "required": ["status"],
            "properties": {"status": {"const": "ok"}}
        },
        "ReadinessResponse": {
            "type": "object", "additionalProperties": false, "required": ["status"],
            "properties": {
                "status": {"enum": ["ready", "not_ready"]},
                "posture": {"enum": ["development", "production"]},
                "developmentSettings": {
                    "type": "array",
                    "items": {"type": "object", "required": ["code"], "additionalProperties": false,
                        "properties": {"code": {"type": "string"}, "pointer": {"type": "string"}}}
                }
            },
            "if": {"properties": {"status": {"const": "ready"}}},
            "then": {"required": ["posture", "developmentSettings"]},
            "else": {"maxProperties": 1}
        },
        "Problem": {
            "type": "object", "additionalProperties": false,
            "required": ["error", "error_description"],
            "properties": {
                "error": {"enum": [
                    "access_denied", "invalid_request", "invalid_token", "unsupported_grant_type",
                    "invalid_grant", "invalid_credential_request", "invalid_proof", "invalid_nonce",
                    "credential_request_denied", "temporarily_unavailable", "server_error"
                ]},
                "error_description": {"type": "string"},
                "failedCheck": {"type": "string", "description": "The check that refused the request, included only in development."}
            }
        },
        "CredentialIssuerMetadata": {
            "type": "object", "additionalProperties": false,
            "required": [
                "credential_issuer", "credential_endpoint", "nonce_endpoint",
                "authorization_servers", "credential_configurations_supported"
            ],
            "properties": {
                "credential_issuer": {"type": "string", "format": "uri"},
                "display": {
                    "type": "array", "minItems": 1, "maxItems": 32,
                    "items": {"$ref": "#/components/schemas/IssuerDisplay"}
                },
                "credential_endpoint": {"type": "string", "format": "uri"},
                "nonce_endpoint": {"type": "string", "format": "uri"},
                "authorization_servers": {
                    "type": "array", "minItems": 1, "maxItems": 1,
                    "items": {"type": "string", "format": "uri"}
                },
                "batch_credential_issuance": {
                    "type": "object", "additionalProperties": false, "required": ["batch_size"],
                    "properties": {"batch_size": {"type": "integer", "minimum": 2, "maximum": 16}}
                },
                "credential_configurations_supported": {
                    "type": "object", "additionalProperties": {"$ref": "#/components/schemas/CredentialConfiguration"}
                }
            }
        },
        "CredentialConfiguration": {
            "type": "object", "additionalProperties": false,
            "required": [
                "format", "vct", "cryptographic_binding_methods_supported",
                "credential_signing_alg_values_supported", "proof_types_supported",
                "credential_metadata"
            ],
            "properties": {
                "format": {"const": CREDENTIAL_FORMAT},
                "vct": {"type": "string", "format": "uri"},
                "credential_metadata": {"$ref": "#/components/schemas/CredentialMetadata"},
                "cryptographic_binding_methods_supported": {
                    "type": "array", "prefixItems": [{"const": "jwk"}, {"const": "did:jwk"}],
                    "minItems": 2, "maxItems": 2
                },
                "credential_signing_alg_values_supported": {
                    "type": "array", "prefixItems": [{"const": "ES256"}], "minItems": 1, "maxItems": 1
                },
                "proof_types_supported": {
                    "type": "object", "additionalProperties": false, "required": ["jwt"],
                    "properties": {"jwt": {
                        "type": "object", "additionalProperties": false,
                        "required": ["proof_signing_alg_values_supported"],
                        "properties": {"proof_signing_alg_values_supported": {
                            "type": "array", "prefixItems": [{"const": "ES256"}], "minItems": 1, "maxItems": 1
                        }}
                    }}
                }
            }
        },
        "IssuerDisplay": {
            "type": "object", "additionalProperties": false, "required": ["name"],
            "properties": {
                "name": display_text, "locale": locale,
                "logo": {"$ref": "#/components/schemas/DisplayLogo"}
            }
        },
        "DisplayLogo": {
            "type": "object", "additionalProperties": false, "required": ["uri"],
            "properties": {
                "uri": {
                    "type": "string", "format": "uri", "maxLength": 2048,
                    "pattern": r"^[Hh][Tt][Tt][Pp][Ss]://[^/?#@\u005C\u0000-\u0020\u007F-\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]+([/?#][^\u005C\u0000-\u0020\u007F-\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000]*)?$"
                },
                "alt_text": display_text
            }
        },
        "CredentialMetadata": {
            "type": "object", "additionalProperties": false, "required": ["display", "claims"],
            "properties": {
                "display": {
                    "type": "array", "minItems": 1, "maxItems": 32,
                    "items": {"$ref": "#/components/schemas/CredentialDisplay"}
                },
                "claims": {
                    "type": "array", "minItems": 1, "maxItems": 16,
                    "items": {"$ref": "#/components/schemas/ClaimMetadata"}
                }
            }
        },
        "CredentialDisplay": {
            "type": "object", "additionalProperties": false, "required": ["name"],
            "properties": {
                "name": display_text, "locale": locale,
                "logo": {"$ref": "#/components/schemas/DisplayLogo"},
                "background_color": color, "text_color": color
            },
            "dependentRequired": {
                "background_color": ["text_color"], "text_color": ["background_color"]
            }
        },
        "ClaimMetadata": {
            "type": "object", "additionalProperties": false, "required": ["path", "display"],
            "properties": {
                "path": {
                    "type": "array", "minItems": 1, "maxItems": 1, "items": {"type": "string"}
                },
                "display": {
                    "type": "array", "minItems": 1, "maxItems": 32,
                    "items": {"$ref": "#/components/schemas/ClaimDisplay"}
                }
            }
        },
        "ClaimDisplay": {
            "type": "object", "additionalProperties": false, "required": ["name"],
            "properties": {"name": display_text, "locale": locale}
        },
        "AuthorizationServerMetadata": {
            "type": "object", "additionalProperties": false,
            "required": [
                "issuer", "token_endpoint", "grant_types_supported",
                "token_endpoint_auth_methods_supported", "pre-authorized_grant_anonymous_access_supported"
            ],
            "properties": {
                "issuer": {"type": "string", "format": "uri"},
                "token_endpoint": {"type": "string", "format": "uri"},
                "grant_types_supported": {
                    "type": "array", "prefixItems": [{"const": PRE_AUTHORIZED_CODE_GRANT_TYPE}],
                    "minItems": 1, "maxItems": 1
                },
                "token_endpoint_auth_methods_supported": {
                    "type": "array", "prefixItems": [{"const": "none"}], "minItems": 1, "maxItems": 1
                },
                "pre-authorized_grant_anonymous_access_supported": {"const": true}
            }
        },
        "RequestedSubject": {
            "type": "object", "additionalProperties": false, "required": ["role"],
            "properties": {
                "role": {"type": "string", "pattern": "^[a-z][a-z0-9._-]{0,63}$"},
                "selectorValues": {
                    "type": "object", "maxProperties": 16,
                    "additionalProperties": {"type": ["string", "integer", "boolean"]}
                }
            }
        },
        "OfferRequest": {
            "type": "object", "additionalProperties": false,
            "required": ["credentialConfigurationId", "subjects"],
            "properties": {
                "credentialConfigurationId": {"type": "string"},
                "subjects": {"type": "array", "minItems": 1, "maxItems": 8, "items": {"$ref": "#/components/schemas/RequestedSubject"}},
                "transactionCode": {"type": "boolean", "default": false}
            }
        },
        "OfferResponse": {
            "type": "object", "additionalProperties": false,
            "required": ["credentialOffer", "credentialOfferUri", "expiresIn"],
            "properties": {
                "credentialOffer": {"$ref": "#/components/schemas/CredentialOffer"},
                "credentialOfferUri": {"type": "string", "format": "uri"},
                "expiresIn": {"type": "integer", "minimum": 60, "maximum": 900},
                "transactionCode": {"type": "string", "pattern": "^[0-9]{6}$"}
            }
        },
        "CredentialOffer": {
            "type": "object", "additionalProperties": false,
            "required": ["credential_issuer", "credential_configuration_ids", "grants"],
            "properties": {
                "credential_issuer": {"type": "string", "format": "uri"},
                "credential_configuration_ids": {
                    "type": "array", "minItems": 1, "maxItems": 1,
                    "items": {"type": "string"}
                },
                "grants": {
                    "type": "object", "additionalProperties": false,
                    "required": [PRE_AUTHORIZED_CODE_GRANT_TYPE],
                    "properties": {
                        PRE_AUTHORIZED_CODE_GRANT_TYPE: {
                            "$ref": "#/components/schemas/PreAuthorizedCodeGrant"
                        }
                    }
                }
            }
        },
        "PreAuthorizedCodeGrant": {
            "type": "object", "additionalProperties": false,
            "required": ["pre-authorized_code"],
            "properties": {
                "pre-authorized_code": {"type": "string"},
                "tx_code": {"$ref": "#/components/schemas/TransactionCodeDescription"}
            }
        },
        "TransactionCodeDescription": {
            "type": "object", "additionalProperties": false,
            "required": ["input_mode", "length"],
            "properties": {
                "input_mode": {"const": "numeric"},
                "length": {"const": 6}
            }
        },
        "TokenRequest": {
            "type": "object", "additionalProperties": false,
            "required": ["grant_type", "pre-authorized_code"],
            "properties": {
                "grant_type": {"const": PRE_AUTHORIZED_CODE_GRANT_TYPE},
                "pre-authorized_code": {"type": "string"},
                "tx_code": {"type": "string", "pattern": "^[0-9]{6}$"}
            }
        },
        "TokenResponse": {
            "type": "object", "additionalProperties": false,
            "required": ["access_token", "token_type", "expires_in"],
            "properties": {
                "access_token": {"type": "string"},
                "token_type": {"const": "Bearer"},
                "expires_in": {"type": "integer", "minimum": 60, "maximum": 900}
            }
        },
        "NonceResponse": {
            "type": "object", "additionalProperties": false, "required": ["c_nonce"],
            "properties": {"c_nonce": {"type": "string"}}
        },
        "CredentialRequest": {
            "type": "object", "additionalProperties": false,
            "required": ["credential_configuration_id", "proofs"],
            "properties": {
                "credential_configuration_id": {"type": "string"},
                "proofs": {
                    "type": "object", "additionalProperties": false, "required": ["jwt"],
                    "properties": {"jwt": {
                        "type": "array", "minItems": 1, "maxItems": 16,
                        "items": {"type": "string", "maxLength": 8192}
                    }}
                }
            }
        },
        "CredentialResponse": {
            "type": "object", "additionalProperties": false, "required": ["credentials"],
            "properties": {"credentials": {
                "type": "array", "minItems": 1, "maxItems": 16,
                "items": {
                    "type": "object", "additionalProperties": false, "required": ["credential"],
                    "properties": {"credential": {"type": "string"}}
                }
            }}
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn the_openapi_contract_covers_exactly_the_public_route_table() {
        let document = openapi_document();
        let actual = document["paths"]
            .as_object()
            .expect("paths are an object")
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        let expected = PUBLIC_ROUTES
            .into_iter()
            .map(|route| route.path())
            .chain(draft13::ROUTES)
            .collect::<BTreeSet<_>>();
        assert_eq!(actual, expected);
    }

    #[test]
    fn the_contract_includes_middleware_and_extractor_refusals() {
        let document = openapi_document();
        for path in PUBLIC_ROUTES
            .map(|route| route.path())
            .into_iter()
            .chain(draft13::ROUTES)
        {
            let operation = document["paths"][path]
                .as_object()
                .expect("a route publishes an operation")
                .values()
                .next()
                .expect("a route has one operation");
            assert!(operation["responses"].get("408").is_some(), "{path}");
        }
        for path in [
            OFFERS_PATH,
            TOKEN_PATH,
            NONCE_PATH,
            CREDENTIAL_PATH,
            draft13::OFFERS_PATH,
            draft13::TOKEN_PATH,
            draft13::CREDENTIAL_PATH,
        ] {
            assert!(
                document["paths"][path]["post"]["responses"]
                    .get("413")
                    .is_some(),
                "{path}"
            );
        }
        for path in [
            OFFERS_PATH,
            TOKEN_PATH,
            NONCE_PATH,
            CREDENTIAL_PATH,
            draft13::OFFERS_PATH,
            draft13::TOKEN_PATH,
            draft13::CREDENTIAL_PATH,
        ] {
            let refusal = &document["paths"][path]["post"]["responses"]["429"];
            assert_eq!(
                refusal["headers"]["Retry-After"]["schema"]["minimum"], 1,
                "{path}"
            );
            assert!(
                refusal["content"].get("application/json").is_some(),
                "{path}"
            );
            // A framework rejection is re-answered in the service's error
            // shape, so none of them is documented as plain text.
            let responses = document["paths"][path]["post"]["responses"]
                .as_object()
                .expect("an operation has responses");
            for status in ["413", "415"] {
                if let Some(rejection) = responses.get(status) {
                    assert!(
                        rejection["content"].get("application/json").is_some(),
                        "{path} {status}"
                    );
                }
            }
            // An undecodable body is re-answered as 400 `invalid_request`,
            // as OAuth 2.0 token errors require, so no operation answers 422.
            assert!(responses.get("422").is_none(), "{path}");
        }
        for path in [TOKEN_PATH, draft13::TOKEN_PATH] {
            assert!(
                document["paths"][path]["post"]["responses"]
                    .get("415")
                    .is_some(),
                "{path}"
            );
        }
        for path in [OFFERS_PATH, CREDENTIAL_PATH] {
            assert_eq!(
                document["paths"][path]["post"]["responses"]["401"]["headers"]["WWW-Authenticate"]
                    ["schema"]["const"],
                "Bearer",
                "{path}"
            );
        }
    }

    #[test]
    fn catalog_refusal_is_value_free_on_every_path_that_reads_discovery() {
        let document = openapi_document();
        for path in [ISSUER_METADATA_PATH, OFFERS_PATH] {
            let operation = if path == ISSUER_METADATA_PATH {
                &document["paths"][path]["get"]
            } else {
                &document["paths"][path]["post"]
            };
            let refusal = &operation["responses"]["403"];
            let expected_errors = if path == ISSUER_METADATA_PATH {
                assert_eq!(
                    refusal["description"],
                    "Backing Evidence refused authenticated catalog discovery"
                );
                json!(["invalid_credential_request"])
            } else {
                assert_eq!(
                    refusal["description"],
                    "The authenticated caller is not admitted to create offers, or backing Evidence refused authenticated catalog discovery"
                );
                assert_eq!(
                    refusal["content"]["application/json"]["examples"]["callerNotAuthorized"]
                        ["value"],
                    json!({
                        "error": "access_denied",
                        "error_description": "the caller is not authorized to create offers"
                    }),
                    "{path}"
                );
                json!(["access_denied", "invalid_credential_request"])
            };
            assert_eq!(
                refusal["content"]["application/json"]["schema"]["allOf"][1]["properties"]["error"]
                    ["enum"],
                expected_errors,
                "{path}"
            );
            assert_eq!(
                refusal["content"]["application/json"]["examples"]["catalogRefused"]["value"],
                json!({
                    "error": "invalid_credential_request",
                    "error_description": "the credential source refused this request"
                }),
                "{path}"
            );
        }
    }

    #[test]
    fn the_contract_pins_only_the_frozen_profile() {
        let document = openapi_document();
        let rendered = document.to_string();
        for required in [
            CREDENTIAL_FORMAT,
            PRE_AUTHORIZED_CODE_GRANT_TYPE,
            "pre-authorized_grant_anonymous_access_supported",
            "did:jwk",
            "ES256",
        ] {
            assert!(rendered.contains(required), "contract omitted {required}");
        }
        for unsupported in ["authorization-code", "dpop", "remote-did-resolution"] {
            assert!(document["x-unsupported-capabilities"]
                .as_array()
                .expect("unsupported list")
                .iter()
                .any(|entry| entry == unsupported));
        }
    }

    #[test]
    fn draft13_is_published_as_a_separate_optional_profile() {
        let document = openapi_document();
        assert!(!document["x-unsupported-capabilities"]
            .as_array()
            .expect("unsupported list")
            .iter()
            .any(|entry| entry == "draft-13"));
        assert_eq!(
            document["x-compatibility-profiles"]["draft-13"]["pathPrefix"],
            draft13::PATH_PREFIX
        );
        // The 1.0 operations are untouched by the compatibility profile.
        for path in [ISSUER_METADATA_PATH, TOKEN_PATH, CREDENTIAL_PATH] {
            assert!(
                !document["paths"][path].to_string().contains("Draft13"),
                "{path}"
            );
        }
        let schemas = &document["components"]["schemas"];
        assert_eq!(
            schemas["Draft13CredentialConfiguration"]["properties"]
                ["cryptographic_binding_methods_supported"]["prefixItems"][0]["const"],
            "cose_key"
        );
        assert!(!schemas["CredentialConfiguration"]
            .to_string()
            .contains("cose_key"));
        assert!(schemas["Draft13CredentialRequest"]["required"]
            .as_array()
            .expect("required members")
            .iter()
            .any(|member| member == "proof"));
    }

    #[test]
    fn batch_metadata_is_optional_and_only_advertises_plural_batches() {
        let document = openapi_document();
        let metadata = &document["components"]["schemas"]["CredentialIssuerMetadata"];
        assert!(!metadata["required"]
            .as_array()
            .expect("metadata required members are an array")
            .iter()
            .any(|member| member == "batch_credential_issuance"));
        let batch_size =
            &metadata["properties"]["batch_credential_issuance"]["properties"]["batch_size"];
        assert_eq!(batch_size["minimum"], json!(2));
        assert_eq!(batch_size["maximum"], json!(16));
    }

    #[test]
    fn the_openapi_contract_describes_display_metadata() {
        let openapi = openapi_document();
        let mut response = openapi["paths"][ISSUER_METADATA_PATH]["get"]["responses"]["200"]
            ["content"]["application/json"]["schema"]
            .clone();
        response["components"] = openapi["components"].clone();
        let schema = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&response)
            .expect("Final issuer metadata schema");

        let definitions = crate::metadata::tests::document();
        let catalog = crate::metadata::CredentialCatalog::derive(&definitions).expect("catalog");
        let mut issuer = catalog.issuer_metadata(&crate::config::tests::valid_config());
        assert!(schema.is_valid(&issuer), "default display");
        issuer["display"] = json!([{"name": "Registry"}]);
        assert!(schema.is_valid(&issuer), "plain issuer name");

        let configuration =
            "/credential_configurations_supported/urn:example:requirement:holder-bound";
        let metadata = format!("{configuration}/credential_metadata");
        let claim = format!("{metadata}/claims/0");
        let logo = json!({"uri": "https://example.org/logo.png"});
        issuer["display"][0]["locale"] = json!("en");
        issuer["display"][0]["logo"] = logo.clone();
        let credential = issuer.pointer_mut(&metadata).expect("credential metadata");
        credential["display"][0]["locale"] = json!("en");
        credential["display"][0]["logo"] = logo;
        credential["display"][0]["background_color"] = json!("#12107C");
        credential["display"][0]["text_color"] = json!("#FFFFFF");
        credential["claims"][0]["display"][0]["locale"] = json!("en");
        assert!(schema.is_valid(&issuer), "logos without alternative text");
        issuer["display"][0]["logo"]["alt_text"] = json!("Seal");
        issuer.pointer_mut(&metadata).expect("credential metadata")["display"][0]["logo"]
            ["alt_text"] = json!("Seal");
        assert!(schema.is_valid(&issuer), "localized display with branding");

        let check = |path: &str, required: &[&str], extra: &str, value: Value| {
            for member in required {
                let mut missing = issuer.clone();
                missing
                    .pointer_mut(path)
                    .and_then(Value::as_object_mut)
                    .expect("object")
                    .remove(*member)
                    .expect("required member");
                assert!(!schema.is_valid(&missing), "{path} requires {member}");
            }
            let mut unknown = issuer.clone();
            unknown.pointer_mut(path).expect("object")[extra] = value;
            assert!(!schema.is_valid(&unknown), "{path} must reject {extra}");
        };
        let display = format!("{metadata}/display/0");
        let logo = issuer["display"][0]["logo"].clone();
        let names = issuer["display"].clone();
        check("", &[], "unknown", json!(true));
        check(
            "/display/0",
            &["name"],
            "background_color",
            json!("#12107C"),
        );
        check("/display/0/logo", &["uri"], "url", logo["uri"].clone());
        check(configuration, &["credential_metadata"], "display", names);
        check(
            &metadata,
            &["display", "claims"],
            "order",
            json!(["outcome"]),
        );
        check(&display, &["name"], "description", json!("Description"));
        check(
            &format!("{display}/logo"),
            &["uri"],
            "url",
            logo["uri"].clone(),
        );
        check(&claim, &["path", "display"], "mandatory", json!(true));
        check(&format!("{claim}/display/0"), &["name"], "logo", logo);
        for path in [json!([]), json!(["output", "field"])] {
            issuer.pointer_mut(&claim).expect("claim")["path"] = path;
            assert!(!schema.is_valid(&issuer), "a path names exactly one claim");
        }
    }

    #[test]
    fn final_logo_uri_matches_the_governed_definitions_contract() {
        let openapi = openapi_document();
        let uri = &openapi["components"]["schemas"]["DisplayLogo"]["properties"]["uri"];
        let schema = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .should_validate_formats(true)
            .compile(uri)
            .expect("Final logo URI schema");
        assert!(schema.is_valid(&json!("https://example.org/logo.png?v=2")));
        assert!(!schema.is_valid(&json!("http://example.org/logo.png")));
        assert!(!schema.is_valid(&json!("https://user@example.org/logo.png")));

        let definitions = registry_platform_yaml::Reader::new("definitions.schema.yaml")
            .scan(include_bytes!(
                "../../../products/evidence/contracts/definitions.schema.yaml"
            ))
            .expect("definitions schema parses")
            .expect("definitions schema is present")
            .to_json_value();
        let governed = &definitions["$defs"]["display-logo"]["properties"]["uri"];
        for key in ["type", "format", "maxLength", "pattern"] {
            assert_eq!(uri[key], governed[key], "logo URI {key}");
        }
    }

    #[test]
    fn final_credential_shapes_are_plural_and_accept_one_proof() {
        let document = openapi_document();
        let schemas = &document["components"]["schemas"];
        assert!(schemas["CredentialRequest"]["required"]
            .as_array()
            .expect("credential request required members are an array")
            .iter()
            .any(|member| member == "proofs"));
        let proofs = &schemas["CredentialRequest"]["properties"]["proofs"]["properties"]["jwt"];
        assert_eq!(proofs["type"], "array");
        assert_eq!(proofs["minItems"], json!(1));
        assert_eq!(proofs["maxItems"], json!(16));

        assert!(schemas["CredentialResponse"]["required"]
            .as_array()
            .expect("credential response required members are an array")
            .iter()
            .any(|member| member == "credentials"));
        let credentials = &schemas["CredentialResponse"]["properties"]["credentials"];
        assert_eq!(credentials["type"], "array");
        assert_eq!(credentials["minItems"], json!(1));
        assert_eq!(credentials["maxItems"], json!(16));
        assert!(schemas["Problem"]["properties"]["error"]["enum"]
            .as_array()
            .expect("problem errors are an array")
            .iter()
            .any(|error| error == "credential_request_denied"));
        assert!(
            document["paths"][CREDENTIAL_PATH]["post"]["responses"]["400"]["content"]
                ["application/json"]["schema"]["allOf"][1]["properties"]["error"]["enum"]
                .as_array()
                .expect("credential bad-request errors are an array")
                .iter()
                .any(|error| error == "credential_request_denied")
        );
        assert_eq!(
            document["paths"][CREDENTIAL_PATH]["post"]["responses"]["400"]["content"]
                ["application/json"]["examples"]["postClaimCredentialRequestDenied"]["value"],
            json!({
                "error": "credential_request_denied",
                "error_description": "this credential request cannot be completed"
            })
        );
        assert!(document["paths"][CREDENTIAL_PATH]["post"]["responses"]
            .get("403")
            .is_none());
        assert!(document["paths"][CREDENTIAL_PATH]["post"]["responses"]
            .get("503")
            .is_some());
        assert_eq!(
            document["paths"][CREDENTIAL_PATH]["post"]["responses"]["503"]["description"],
            "Bounded state is unavailable before the access token can be claimed"
        );
    }
}
