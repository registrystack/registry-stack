"""One versioned Python entry point for Registry Stack client APIs."""

import registry_client.auth as auth
import registry_client.breg as breg
import registry_client.casework as casework
import registry_client.discovery as discovery
import registry_client.evidence as evidence
import registry_client.notifications as notifications
import registry_client.booking as booking
import registry_client.document_generation as document_generation

__all__ = ["auth", "breg", "casework", "discovery", "evidence", "notifications", "booking", "document_generation"]
__version__ = "0.63.0"
