#!/usr/bin/env python3
"""Offline construction smoke for the unified Registry Stack wheel."""

from importlib.metadata import version

import registry_client


def main() -> None:
    if registry_client.__version__ != version("registry-stack-client"):
        raise SystemExit("the Registry Stack client module version is inconsistent")
    if not all(
        callable(value)
        for value in (
            registry_client.breg.BaseRegistryClient,
            registry_client.casework.CaseworkClient,
            registry_client.discovery.DiscoveryClient,
            registry_client.evidence.EvidenceClient,
        )
    ):
        raise SystemExit("a Registry Stack client constructor is missing")
    public_types = (
        ("breg", registry_client.breg.BaseRegistryClient),
        ("breg", registry_client.breg.BaseRegistryClientError),
        ("breg", registry_client.breg.BRegProposal),
        ("breg", registry_client.breg.BRegProposalCollection),
        ("breg", registry_client.breg.BRegProposalPage),
        ("casework", registry_client.casework.CaseworkClient),
        ("casework", registry_client.casework.CaseworkClientError),
        ("discovery", registry_client.discovery.DiscoveryClient),
        ("discovery", registry_client.discovery.DiscoveryClientError),
        ("evidence", registry_client.evidence.EvidenceClient),
        ("evidence", registry_client.evidence.EvidenceClientError),
    )
    if hasattr(registry_client, "notifications"):
        public_types += (
            ("notifications", registry_client.notifications.NotificationsClient),
            ("notifications", registry_client.notifications.NotificationsClientError),
        )
    if hasattr(registry_client, "booking"):
        public_types += (
            ("booking", registry_client.booking.BookingClient),
            ("booking", registry_client.booking.BookingClientError),
        )
    if hasattr(registry_client, "document_generation"):
        public_types += (
            ("document_generation", registry_client.document_generation.DocumentGenerationClient),
            ("document_generation", registry_client.document_generation.DocumentGenerationClientError),
        )
    # Messaging joins published wheels in v0.38.0; historical wheels retain
    # their original namespaces. Assembly separately validates the roster.
    if hasattr(registry_client, "messaging"):
        public_types += (
            ("messaging", registry_client.messaging.MessagingClient),
            ("messaging", registry_client.messaging.MessagingClientError),
        )
    # Scheduling joins published wheels in v0.40.0, under the same rule.
    if hasattr(registry_client, "scheduling"):
        public_types += (
            ("scheduling", registry_client.scheduling.SchedulingClient),
            ("scheduling", registry_client.scheduling.SchedulingClientError),
        )
    if hasattr(registry_client, "coordinator"):
        public_types += (
            ("coordinator", registry_client.coordinator.CoordinatorClient),
            ("coordinator", registry_client.coordinator.CoordinatorClientError),
        )
    # Held Render is exercised when explicitly assembled into a local candidate.
    if hasattr(registry_client, "render"):
        public_types += (
            ("render", registry_client.render.RenderClient),
            ("render", registry_client.render.RenderClientError),
        )
    for product, value in public_types:
        expected_module = f"registry_client.{product}"
        if value.__module__ != expected_module:
            raise SystemExit(
                f"{value.__name__} reports {value.__module__}, expected {expected_module}"
            )
        module = getattr(registry_client, product)
        if getattr(module, value.__name__, None) is not value:
            raise SystemExit(
                f"{expected_module}.{value.__name__} cannot be resolved by public identity"
            )
        if value.__qualname__ != value.__name__:
            raise SystemExit(
                f"{expected_module}.{value.__name__} has an unstable qualname"
            )
    client = registry_client.breg.BaseRegistryClient(
        base_url="https://registry.invalid",
        authorization={"static": "placeholder-token"},
    )
    if client is None:
        raise SystemExit("Base Registry client construction returned no client")
    casework_client = registry_client.casework.CaseworkClient(
        base_url="https://casework.invalid",
    )
    if casework_client is None:
        raise SystemExit("Casework client construction returned no client")
    if hasattr(registry_client, "notifications"):
        if registry_client.notifications.NotificationsClient(base_url="https://notifications.invalid") is None:
            raise SystemExit("Notifications client construction returned no client")
    if hasattr(registry_client, "booking"):
        if registry_client.booking.BookingClient(base_url="https://booking.invalid") is None:
            raise SystemExit("Booking client construction returned no client")
    if hasattr(registry_client, "document_generation"):
        client = registry_client.document_generation.DocumentGenerationClient(
            {"baseUrl": "https://document-generation.invalid"}
        )
        if client is None:
            raise SystemExit("Document Generation client construction returned no client")
    if hasattr(registry_client, "messaging"):
        messaging_client = registry_client.messaging.MessagingClient(
            base_url="https://messaging.invalid",
        )
        if messaging_client is None:
            raise SystemExit("Messaging client construction returned no client")
    if hasattr(registry_client, "scheduling"):
        scheduling_client = registry_client.scheduling.SchedulingClient(
            base_url="https://scheduling.invalid",
        )
        if scheduling_client is None:
            raise SystemExit("Scheduling client construction returned no client")
    if hasattr(registry_client, "coordinator"):
        coordinator_client = registry_client.coordinator.CoordinatorClient(base_url="https://coordinator.invalid")
        if coordinator_client is None:
            raise SystemExit("Coordinator client construction returned no client")
    if hasattr(registry_client, "render"):
        render_client = registry_client.render.RenderClient({"baseUrl": "https://render.invalid"})
        if render_client is None:
            raise SystemExit("Render client construction returned no client")
    print("Unified Python Registry client package smoke passed")


if __name__ == "__main__":
    main()
