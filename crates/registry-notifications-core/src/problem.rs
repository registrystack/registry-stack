// SPDX-License-Identifier: Apache-2.0

//! The closed problem vocabulary of Registry Notifications.
//!
//! The vocabulary is closed on purpose: a caller can enumerate every problem
//! this product can ever return, and a problem code outside this list is a
//! defect, not a compatibility event. A code joins the list in the same change
//! that first returns it. `authorization.refused` is deliberately absent: it
//! is an audit reason family used by other Registry Stack products, and audit
//! reasons and problem codes must not be conflated. The authorization
//! refusals callers see here are `authentication.refused`,
//! `operation.not-authorized`, `profile.not-authorized`, and
//! `acting-for.unsupported`.
//!
//! `message.not-visible` answers every read of a message the caller may not
//! see, whether or not the message exists, so the status route is never an
//! existence oracle.
//!
//! `callback.unverified` answers every provider callback that does not
//! verify, including one naming a provider this deployment takes no
//! callbacks from, so the callback route never tells a caller which
//! providers are configured. It answers 403 rather than 401 because no HTTP
//! authentication scheme describes a provider signature to challenge with.
//!
//! The `request.*` family carries the request-edge rejections (a route that
//! does not exist, a method the route refuses, a body too large or not JSON)
//! under this product's own prefix, exactly as Casework and Booking do: no
//! shared platform problem prefix exists in the Registry Stack catalog.

use crate::naming::NOTIFICATIONS_PROBLEM_TYPE_BASE;

pub const ACTING_FOR_UNSUPPORTED_PROBLEM: &str = "acting-for.unsupported";
pub const AUTHENTICATION_REFUSED_PROBLEM: &str = "authentication.refused";
pub const CALL_CONTEXT_INVALID_PROBLEM: &str = "call-context.invalid";
pub const CALLBACK_UNREADABLE_PROBLEM: &str = "callback.unreadable";
pub const CALLBACK_UNVERIFIED_PROBLEM: &str = "callback.unverified";
pub const CONTENT_INVALID_PROBLEM: &str = "content.invalid";
pub const CONTENT_TOO_LARGE_PROBLEM: &str = "content.too-large";
pub const CONTENT_TOO_MANY_SEGMENTS_PROBLEM: &str = "content.too-many-segments";
pub const IDEMPOTENCY_EXPIRED_PROBLEM: &str = "idempotency.expired";
pub const IDEMPOTENCY_KEY_INVALID_PROBLEM: &str = "idempotency.key-invalid";
pub const IDEMPOTENCY_KEY_REUSED_PROBLEM: &str = "idempotency.key-reused";
pub const MESSAGE_DISPATCH_STARTED_PROBLEM: &str = "message.dispatch-started";
pub const MESSAGE_NOT_VISIBLE_PROBLEM: &str = "message.not-visible";
pub const MESSAGE_TERMINAL_PROBLEM: &str = "message.terminal";
pub const OPERATION_NOT_AUTHORIZED_PROBLEM: &str = "operation.not-authorized";
pub const PROFILE_NOT_AUTHORIZED_PROBLEM: &str = "profile.not-authorized";
pub const QUOTA_EXCEEDED_PROBLEM: &str = "quota.exceeded";
pub const RATE_LIMIT_EXCEEDED_PROBLEM: &str = "rate-limit.exceeded";
pub const RECEIPT_UNRESOLVED_PROBLEM: &str = "receipt.unresolved";
pub const RECIPIENT_QUOTA_EXCEEDED_PROBLEM: &str = "recipient-quota.exceeded";
pub const REQUEST_BODY_TOO_LARGE_PROBLEM: &str = "request.body-too-large";
pub const REQUEST_INVALID_PROBLEM: &str = "request.invalid";
pub const REQUEST_METHOD_NOT_ALLOWED_PROBLEM: &str = "request.method-not-allowed";
pub const REQUEST_NOT_FOUND_PROBLEM: &str = "request.not-found";
pub const REQUEST_UNPROCESSABLE_PROBLEM: &str = "request.unprocessable";
pub const REQUEST_UNSUPPORTED_MEDIA_TYPE_PROBLEM: &str = "request.unsupported-media-type";
pub const SERVICE_UNAVAILABLE_PROBLEM: &str = "service.unavailable";
pub const TEMPLATE_DATA_INVALID_PROBLEM: &str = "template.data-invalid";
pub const TEMPLATE_LOCALE_UNAVAILABLE_PROBLEM: &str = "template.locale-unavailable";
pub const TEMPLATE_NOT_FOUND_PROBLEM: &str = "template.not-found";
pub const TEMPLATE_RENDER_REFUSED_PROBLEM: &str = "template.render-refused";

/// Every problem code Registry Notifications can return, in code-string order.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ProblemCode {
    ActingForUnsupported,
    AuthenticationRefused,
    CallContextInvalid,
    CallbackUnreadable,
    CallbackUnverified,
    ContentInvalid,
    ContentTooLarge,
    ContentTooManySegments,
    IdempotencyExpired,
    IdempotencyKeyInvalid,
    IdempotencyKeyReused,
    MessageDispatchStarted,
    MessageNotVisible,
    MessageTerminal,
    OperationNotAuthorized,
    ProfileNotAuthorized,
    QuotaExceeded,
    RateLimitExceeded,
    ReceiptUnresolved,
    RecipientQuotaExceeded,
    RequestBodyTooLarge,
    RequestInvalid,
    RequestMethodNotAllowed,
    RequestNotFound,
    RequestUnprocessable,
    RequestUnsupportedMediaType,
    ServiceUnavailable,
    TemplateDataInvalid,
    TemplateLocaleUnavailable,
    TemplateNotFound,
    TemplateRenderRefused,
}

impl ProblemCode {
    /// The complete closed vocabulary, in code-string order.
    pub const ALL: &'static [Self] = &[
        Self::ActingForUnsupported,
        Self::AuthenticationRefused,
        Self::CallContextInvalid,
        Self::CallbackUnreadable,
        Self::CallbackUnverified,
        Self::ContentInvalid,
        Self::ContentTooLarge,
        Self::ContentTooManySegments,
        Self::IdempotencyExpired,
        Self::IdempotencyKeyInvalid,
        Self::IdempotencyKeyReused,
        Self::MessageDispatchStarted,
        Self::MessageNotVisible,
        Self::MessageTerminal,
        Self::OperationNotAuthorized,
        Self::ProfileNotAuthorized,
        Self::QuotaExceeded,
        Self::RateLimitExceeded,
        Self::ReceiptUnresolved,
        Self::RecipientQuotaExceeded,
        Self::RequestBodyTooLarge,
        Self::RequestInvalid,
        Self::RequestMethodNotAllowed,
        Self::RequestNotFound,
        Self::RequestUnprocessable,
        Self::RequestUnsupportedMediaType,
        Self::ServiceUnavailable,
        Self::TemplateDataInvalid,
        Self::TemplateLocaleUnavailable,
        Self::TemplateNotFound,
        Self::TemplateRenderRefused,
    ];

    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::ActingForUnsupported => ACTING_FOR_UNSUPPORTED_PROBLEM,
            Self::AuthenticationRefused => AUTHENTICATION_REFUSED_PROBLEM,
            Self::CallContextInvalid => CALL_CONTEXT_INVALID_PROBLEM,
            Self::CallbackUnreadable => CALLBACK_UNREADABLE_PROBLEM,
            Self::CallbackUnverified => CALLBACK_UNVERIFIED_PROBLEM,
            Self::ContentInvalid => CONTENT_INVALID_PROBLEM,
            Self::ContentTooLarge => CONTENT_TOO_LARGE_PROBLEM,
            Self::ContentTooManySegments => CONTENT_TOO_MANY_SEGMENTS_PROBLEM,
            Self::IdempotencyExpired => IDEMPOTENCY_EXPIRED_PROBLEM,
            Self::IdempotencyKeyInvalid => IDEMPOTENCY_KEY_INVALID_PROBLEM,
            Self::IdempotencyKeyReused => IDEMPOTENCY_KEY_REUSED_PROBLEM,
            Self::MessageDispatchStarted => MESSAGE_DISPATCH_STARTED_PROBLEM,
            Self::MessageNotVisible => MESSAGE_NOT_VISIBLE_PROBLEM,
            Self::MessageTerminal => MESSAGE_TERMINAL_PROBLEM,
            Self::OperationNotAuthorized => OPERATION_NOT_AUTHORIZED_PROBLEM,
            Self::ProfileNotAuthorized => PROFILE_NOT_AUTHORIZED_PROBLEM,
            Self::QuotaExceeded => QUOTA_EXCEEDED_PROBLEM,
            Self::RateLimitExceeded => RATE_LIMIT_EXCEEDED_PROBLEM,
            Self::ReceiptUnresolved => RECEIPT_UNRESOLVED_PROBLEM,
            Self::RecipientQuotaExceeded => RECIPIENT_QUOTA_EXCEEDED_PROBLEM,
            Self::RequestBodyTooLarge => REQUEST_BODY_TOO_LARGE_PROBLEM,
            Self::RequestInvalid => REQUEST_INVALID_PROBLEM,
            Self::RequestMethodNotAllowed => REQUEST_METHOD_NOT_ALLOWED_PROBLEM,
            Self::RequestNotFound => REQUEST_NOT_FOUND_PROBLEM,
            Self::RequestUnprocessable => REQUEST_UNPROCESSABLE_PROBLEM,
            Self::RequestUnsupportedMediaType => REQUEST_UNSUPPORTED_MEDIA_TYPE_PROBLEM,
            Self::ServiceUnavailable => SERVICE_UNAVAILABLE_PROBLEM,
            Self::TemplateDataInvalid => TEMPLATE_DATA_INVALID_PROBLEM,
            Self::TemplateLocaleUnavailable => TEMPLATE_LOCALE_UNAVAILABLE_PROBLEM,
            Self::TemplateNotFound => TEMPLATE_NOT_FOUND_PROBLEM,
            Self::TemplateRenderRefused => TEMPLATE_RENDER_REFUSED_PROBLEM,
        }
    }

    /// Resolve a code string back to its variant, or `None` for any string
    /// outside the closed vocabulary.
    #[must_use]
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|candidate| candidate.code() == code)
    }

    /// The HTTP status this problem answers with. The map lives here, beside
    /// the vocabulary it belongs to, so the runtime emits and every client
    /// validates one pinned status per code.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::CallContextInvalid | Self::IdempotencyKeyInvalid | Self::RequestInvalid => 400,
            Self::AuthenticationRefused => 401,
            Self::ActingForUnsupported
            | Self::CallbackUnverified
            | Self::OperationNotAuthorized
            | Self::ProfileNotAuthorized => 403,
            Self::MessageNotVisible | Self::RequestNotFound | Self::TemplateNotFound => 404,
            Self::RequestMethodNotAllowed => 405,
            Self::IdempotencyKeyReused | Self::MessageDispatchStarted | Self::MessageTerminal => {
                409
            }
            Self::IdempotencyExpired => 410,
            Self::ReceiptUnresolved => 409,
            Self::RequestBodyTooLarge => 413,
            Self::RequestUnsupportedMediaType => 415,
            Self::CallbackUnreadable
            | Self::ContentInvalid
            | Self::ContentTooLarge
            | Self::ContentTooManySegments
            | Self::RequestUnprocessable
            | Self::TemplateDataInvalid
            | Self::TemplateLocaleUnavailable
            | Self::TemplateRenderRefused => 422,
            Self::QuotaExceeded | Self::RateLimitExceeded | Self::RecipientQuotaExceeded => 429,
            Self::ServiceUnavailable => 503,
        }
    }

    /// The fixed, value-free problem title. Titles and details carry no
    /// identifiers, recipients, or message content.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::ActingForUnsupported => "Acting for a party is unsupported",
            Self::AuthenticationRefused => "Authentication refused",
            Self::CallContextInvalid => "Call context invalid",
            Self::CallbackUnreadable => "Callback unreadable",
            Self::CallbackUnverified => "Callback not verified",
            Self::ContentInvalid => "Content invalid for the channel",
            Self::ContentTooLarge => "Content too large",
            Self::ContentTooManySegments => "Too many SMS segments",
            Self::IdempotencyExpired => "Idempotency window expired",
            Self::IdempotencyKeyInvalid => "Idempotency key invalid",
            Self::IdempotencyKeyReused => "Idempotency key reused",
            Self::MessageDispatchStarted => "Message dispatch started",
            Self::MessageNotVisible => "Message not visible",
            Self::MessageTerminal => "Message already final",
            Self::OperationNotAuthorized => "Operation not authorized",
            Self::ProfileNotAuthorized => "Profile not authorized",
            Self::QuotaExceeded => "Daily limit reached",
            Self::RateLimitExceeded => "Request rate exceeded",
            Self::ReceiptUnresolved => "Original receipt unresolved",
            Self::RecipientQuotaExceeded => "Daily limit for this address reached",
            Self::RequestBodyTooLarge => "Payload too large",
            Self::RequestInvalid => "Request invalid",
            Self::RequestMethodNotAllowed => "Method not allowed",
            Self::RequestNotFound => "Route not found",
            Self::RequestUnprocessable => "Request unprocessable",
            Self::RequestUnsupportedMediaType => "Unsupported media type",
            Self::ServiceUnavailable => "Notifications service unavailable",
            Self::TemplateDataInvalid => "Template data invalid",
            Self::TemplateLocaleUnavailable => "Template locale unavailable",
            Self::TemplateNotFound => "Template not found",
            Self::TemplateRenderRefused => "Template render refused",
        }
    }

    /// The fixed remediation sentence, value-free like the title.
    #[must_use]
    pub const fn detail(self) -> &'static str {
        match self {
            Self::ActingForUnsupported => {
                "Notifications does not accept requests on behalf of a represented party."
            }
            Self::AuthenticationRefused => {
                "The bearer credential is missing, invalid, or expired. Sign in again."
            }
            Self::CallContextInvalid => {
                "The signed call context could not be verified for this request."
            }
            Self::CallbackUnreadable => {
                "The callback was verified, but the provider's receipt script could not read a delivery report from it."
            }
            Self::CallbackUnverified => {
                "The callback did not verify for a provider this deployment accepts callbacks from."
            }
            Self::ContentInvalid => {
                "The content does not have the parts the channel requires, or the template's channel differs from the sender profile's."
            }
            Self::ContentTooLarge => {
                "A content part exceeds the size the channel accepts. Shorten the content or the data."
            }
            Self::ContentTooManySegments => {
                "The SMS text needs more segments than the sender profile allows. Shorten the text or the data."
            }
            Self::IdempotencyExpired => {
                "The stored response for this idempotency key has expired. Reconcile the original submission before choosing a new key."
            }
            Self::IdempotencyKeyInvalid => {
                "Supply one Idempotency-Key header of 1 to 256 visible ASCII bytes."
            }
            Self::IdempotencyKeyReused => {
                "This idempotency key was used for a different request."
            }
            Self::MessageDispatchStarted => {
                "The message is being sent or has been handed to the provider, so it can no longer be cancelled."
            }
            Self::MessageNotVisible => {
                "No message with this identifier is visible to the caller."
            }
            Self::MessageTerminal => {
                "The message has reached a final state, so it can no longer be cancelled."
            }
            Self::OperationNotAuthorized => {
                "Your Notifications access profile does not allow this operation."
            }
            Self::ProfileNotAuthorized => {
                "No Notifications access profile authorizes this caller for this request."
            }
            Self::QuotaExceeded => {
                "Your Notifications access profile has accepted its daily limit of messages. Try again after the time in Retry-After."
            }
            Self::RateLimitExceeded => {
                "The request rate accepted from this caller is exceeded. Try again after the time in Retry-After."
            }
            Self::ReceiptUnresolved => "No retained success receipt matches this caller, key, and original request. The original outcome remains unknown; this is not evidence that no effect occurred.",
            Self::RecipientQuotaExceeded => {
                "Your Notifications access profile has accepted its daily limit of messages to this address with this template, or without a template. Try again after the time in Retry-After."
            }
            Self::RequestBodyTooLarge => "The request body exceeds the accepted size.",
            Self::RequestInvalid => "The request could not be read as a Notifications request.",
            Self::RequestMethodNotAllowed => "The route exists but not for this method.",
            Self::RequestNotFound => "The requested route does not exist.",
            Self::RequestUnprocessable => "The request body could not be processed.",
            Self::RequestUnsupportedMediaType => "The request body is not JSON.",
            Self::ServiceUnavailable => {
                "Notifications is unavailable. Try again after the service recovers."
            }
            Self::TemplateDataInvalid => {
                "The data does not match the template's data schema."
            }
            Self::TemplateLocaleUnavailable => {
                "The template version has no content in the requested locale. Choose one of its declared locales."
            }
            Self::TemplateNotFound => {
                "No template with this identifier and version is available to the caller."
            }
            Self::TemplateRenderRefused => {
                "The template could not be rendered with this data within the rendering limits."
            }
        }
    }
}

/// Expand a dotted problem code into its full problem type URI.
#[must_use]
pub fn type_uri(code: &str) -> String {
    format!(
        "{}{}",
        NOTIFICATIONS_PROBLEM_TYPE_BASE,
        code.replace('.', "/")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_vocabulary_is_complete_and_closed() {
        assert_eq!(ProblemCode::ALL.len(), 31);
        assert!(ProblemCode::ALL.contains(&ProblemCode::RecipientQuotaExceeded));
        assert_eq!(
            ProblemCode::from_code("call-context.invalid")
                .unwrap()
                .http_status(),
            400
        );
        assert_eq!(
            ProblemCode::from_code("acting-for.unsupported")
                .unwrap()
                .http_status(),
            403
        );
        for code in ProblemCode::ALL {
            assert_eq!(ProblemCode::from_code(code.code()), Some(*code));
        }
        assert_eq!(ProblemCode::from_code("authorization.refused"), None);
        assert_eq!(ProblemCode::from_code("message.visible"), None);
        assert_eq!(ProblemCode::from_code(""), None);
    }

    #[test]
    fn codes_are_listed_in_code_string_order() {
        let codes: Vec<&str> = ProblemCode::ALL.iter().map(|code| code.code()).collect();
        let mut sorted = codes.clone();
        sorted.sort_unstable();
        assert_eq!(codes, sorted);
    }

    #[test]
    fn codes_are_family_dot_kebab_case() {
        for code in ProblemCode::ALL {
            let (family, name) = code.code().split_once('.').expect("a family and a name");
            for part in [family, name] {
                assert!(!part.is_empty(), "{}", code.code());
                assert!(
                    part.bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte == b'-'),
                    "{}",
                    code.code()
                );
            }
        }
    }

    #[test]
    fn type_uris_expand_dots_into_path_segments() {
        assert_eq!(
            type_uri(MESSAGE_NOT_VISIBLE_PROBLEM),
            format!("{NOTIFICATIONS_PROBLEM_TYPE_BASE}message/not-visible")
        );
        assert_eq!(
            type_uri(IDEMPOTENCY_KEY_REUSED_PROBLEM),
            format!("{NOTIFICATIONS_PROBLEM_TYPE_BASE}idempotency/key-reused")
        );
    }

    #[test]
    fn every_code_pins_a_status_title_and_detail() {
        let statuses = [400, 401, 403, 404, 405, 409, 410, 413, 415, 422, 429, 503];
        for code in ProblemCode::ALL {
            assert!(
                statuses.contains(&code.http_status()),
                "{}: {}",
                code.code(),
                code.http_status()
            );
            assert!(!code.title().is_empty(), "{}", code.code());
            assert!(!code.detail().is_empty(), "{}", code.code());
        }
    }

    /// The request-edge family pins Casework's and Booking's statuses, so
    /// the runtime's edge and every client agree on what a rejected request
    /// looks like.
    #[test]
    fn the_request_edge_family_pins_the_sibling_statuses() {
        assert_eq!(ProblemCode::RequestInvalid.http_status(), 400);
        assert_eq!(ProblemCode::RequestNotFound.http_status(), 404);
        assert_eq!(ProblemCode::RequestMethodNotAllowed.http_status(), 405);
        assert_eq!(ProblemCode::RequestBodyTooLarge.http_status(), 413);
        assert_eq!(ProblemCode::RequestUnsupportedMediaType.http_status(), 415);
        assert_eq!(ProblemCode::RequestUnprocessable.http_status(), 422);
    }

    /// A message the caller may not see answers 404, not 403, so the status
    /// route never confirms that another caller's message exists.
    #[test]
    fn an_invisible_message_answers_not_found() {
        assert_eq!(ProblemCode::MessageNotVisible.http_status(), 404);
        assert_eq!(ProblemCode::AuthenticationRefused.http_status(), 401);
        assert_eq!(ProblemCode::IdempotencyKeyReused.http_status(), 409);
        assert_eq!(ProblemCode::IdempotencyExpired.http_status(), 410);
        assert_eq!(ProblemCode::ServiceUnavailable.http_status(), 503);
    }

    /// Content refusals answer 422 except a template the package does not
    /// ship, which answers 404 like any other absent resource.
    #[test]
    fn content_and_template_refusals_pin_their_statuses() {
        for code in [
            ProblemCode::ContentInvalid,
            ProblemCode::ContentTooLarge,
            ProblemCode::ContentTooManySegments,
            ProblemCode::TemplateDataInvalid,
            ProblemCode::TemplateLocaleUnavailable,
            ProblemCode::TemplateRenderRefused,
        ] {
            assert_eq!(code.http_status(), 422, "{}", code.code());
        }
        assert_eq!(ProblemCode::TemplateNotFound.http_status(), 404);
    }

    /// A cancel that loses to dispatch, or arrives after a final state,
    /// answers 409 with a code that says which, so a caller knows whether
    /// the provider may have the message.
    #[test]
    fn cancel_refusals_answer_conflict() {
        assert_eq!(ProblemCode::MessageDispatchStarted.http_status(), 409);
        assert_eq!(ProblemCode::MessageTerminal.http_status(), 409);
        assert_eq!(
            ProblemCode::from_code("message.dispatch-started"),
            Some(ProblemCode::MessageDispatchStarted)
        );
        assert_eq!(
            ProblemCode::from_code("message.terminal"),
            Some(ProblemCode::MessageTerminal)
        );
    }

    /// A callback that does not verify is forbidden, not challenged: there
    /// is no bearer scheme to retry with. One that verifies but that the
    /// receipt script cannot read is unprocessable.
    #[test]
    fn callback_refusals_pin_their_statuses() {
        assert_eq!(ProblemCode::CallbackUnverified.http_status(), 403);
        assert_eq!(ProblemCode::CallbackUnreadable.http_status(), 422);
        assert_eq!(
            ProblemCode::from_code("callback.unverified"),
            Some(ProblemCode::CallbackUnverified)
        );
        assert_eq!(
            ProblemCode::from_code("callback.unreadable"),
            Some(ProblemCode::CallbackUnreadable)
        );
    }

    /// A caller over its access profile's request rate, one over its daily
    /// limit and one over the limit for one address answer 429 with codes
    /// that say which: the rate refusal clears within seconds, a quota
    /// refusal only as the day's oldest accepted messages age out. A provider over its callback rate gets the
    /// same rate refusal, so its detail names no access profile.
    #[test]
    fn limit_refusals_answer_too_many_requests() {
        assert_eq!(ProblemCode::RateLimitExceeded.http_status(), 429);
        assert!(!ProblemCode::RateLimitExceeded
            .detail()
            .contains("access profile"));
        assert_eq!(ProblemCode::QuotaExceeded.http_status(), 429);
        assert_eq!(
            ProblemCode::from_code("rate-limit.exceeded"),
            Some(ProblemCode::RateLimitExceeded)
        );
        assert_eq!(
            ProblemCode::from_code("quota.exceeded"),
            Some(ProblemCode::QuotaExceeded)
        );
        assert_eq!(ProblemCode::RecipientQuotaExceeded.http_status(), 429);
        assert_eq!(
            ProblemCode::from_code("recipient-quota.exceeded"),
            Some(ProblemCode::RecipientQuotaExceeded)
        );
    }
}
