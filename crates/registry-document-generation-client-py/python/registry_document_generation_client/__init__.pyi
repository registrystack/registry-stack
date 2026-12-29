from collections.abc import Callable
from typing import Any

class DocumentGenerationClientError(Exception):
    outcome_unknown: bool
    transport_kind: str | None
    kind: str
    status: int | None
    code: str | None
    trace_id: str | None

class DocumentGenerationClient:
    def __init__(self, config: dict[str, Any], refuse_development_peer: bool = False) -> None: ...
    def render(
        self,
        token: str | Callable[[], str] | Any,
        document_type: str,
        request: dict[str, Any],
    ) -> dict[str, Any]: ...
    def seal(
        self,
        token: str | Callable[[], str] | Any,
        document_type: str,
        request: dict[str, Any],
    ) -> dict[str, Any]: ...

__version__: str
