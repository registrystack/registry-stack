"""Thin Registry Document Generation facade over its canonical Rust client."""

import json

from .registry_document_generation_client import __version__ as __version__
from .registry_document_generation_client import (
    _DocumentGenerationClient,
    validate_render_request,
)


class DocumentGenerationClientError(Exception):
    def __init__(
        self,
        kind,
        *,
        status=None,
        code=None,
        trace_id=None,
        outcome_unknown=False,
        transport_kind=None,
    ):
        super().__init__(f"Registry Document Generation client failed ({kind})")
        self.kind, self.status, self.code, self.trace_id = kind, status, code, trace_id
        self.outcome_unknown, self.transport_kind = outcome_unknown, transport_kind


def _mapped(error, fallback="invalid-request"):
    if isinstance(error, DocumentGenerationClientError):
        return error
    try:
        envelope = json.loads(str(error))
        return DocumentGenerationClientError(
            envelope["kind"],
            status=envelope.get("status"),
            code=envelope.get("code"),
            trace_id=envelope.get("traceId"),
            outcome_unknown=envelope["outcomeUnknown"],
            transport_kind=envelope.get("transportKind"),
        )
    except (ValueError, KeyError, TypeError):
        return DocumentGenerationClientError(fallback, outcome_unknown=fallback == "protocol")


def _json(value):
    try:
        return json.dumps(value, allow_nan=False, ensure_ascii=False)
    except (ValueError, TypeError, OverflowError):
        raise DocumentGenerationClientError("invalid-request") from None


class DocumentGenerationClient:
    def __init__(self, config, refuse_development_peer=False):
        try:
            self._native = _DocumentGenerationClient(_json(config), refuse_development_peer)
        except (ValueError, TypeError, RuntimeError, DocumentGenerationClientError) as error:
            raise _mapped(error, "configuration") from None

    def render(self, token, document_type, request):
        """Render once; token is text, a callable, or a resource token provider.

        Neither method resends.
        """
        return self._exchange(self._native.render, token, document_type, request)

    def seal(self, token, document_type, request):
        """Render and seal once; the arguments are as for render."""
        return self._exchange(self._native.seal, token, document_type, request)

    def _exchange(self, method, token, document_type, request):
        try:
            request = _json(request)
            validate_render_request(document_type, request)
        except (ValueError, TypeError, RuntimeError, DocumentGenerationClientError) as error:
            raise _mapped(error) from None
        if callable(token):
            token = token()
        elif not isinstance(token, str):
            token = token.bearer_token()
        if not isinstance(token, str):
            raise DocumentGenerationClientError("invalid-request")
        try:
            return json.loads(method(token, document_type, request))
        except (ValueError, TypeError, RuntimeError, DocumentGenerationClientError) as error:
            raise _mapped(error, "protocol") from None


__all__ = ["DocumentGenerationClient", "DocumentGenerationClientError"]
