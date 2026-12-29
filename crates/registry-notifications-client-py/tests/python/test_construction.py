from __future__ import annotations

import unittest

from bootstrap import ensure_built

ensure_built()

from registry_notifications_client import NotificationsClient, NotificationsClientError  # noqa: E402

SUBMISSION = {
    "senderProfile": "reminders-sms",
    "to": {"phone": "+15550100"},
    "template": {"id": "appointment-reminder", "version": "1"},
    "locale": "en",
    "data": {"time": "10:00"},
}


class ConstructionTests(unittest.TestCase):
    def test_development_peer_refusal_is_an_explicit_option(self) -> None:
        for refuse in (False, True):
            with self.subTest(refuse=refuse):
                self.assertIsInstance(
                    NotificationsClient(
                        "https://notifications.example.invalid/",
                        refuse_development_peer=refuse,
                    ),
                    NotificationsClient,
                )

    def test_constructs_without_retaining_credentials(self) -> None:
        client = NotificationsClient("https://notifications.example.invalid/tenant")
        self.assertIsInstance(client, NotificationsClient)
        self.assertNotIn("token", repr(client).lower())

    def test_invalid_configuration_has_a_stable_kind(self) -> None:
        with self.assertRaises(NotificationsClientError) as raised:
            NotificationsClient("not a URL")
        self.assertEqual(raised.exception.kind, "configuration")

    def test_negative_timeout_is_a_configuration_error(self) -> None:
        with self.assertRaises(NotificationsClientError) as raised:
            NotificationsClient("https://notifications.example.invalid/", attempt_timeout_seconds=-1.0)
        self.assertEqual(raised.exception.kind, "configuration")

    def test_timeouts_and_response_bound_accept_numbers_in_range(self) -> None:
        for keyword, value in (
            ("attempt_timeout_seconds", 2),
            ("attempt_timeout_seconds", 1.5),
            ("attempt_timeout_seconds", 2**64 - 1),
            ("connect_timeout_seconds", 2),
            ("connect_timeout_seconds", 1.5),
            ("connect_timeout_seconds", 2**64 - 1),
            ("maximum_response_bytes", 1500),
        ):
            with self.subTest(keyword=keyword, value=value):
                NotificationsClient("https://notifications.example.invalid/", **{keyword: value})

    def test_bool_or_out_of_range_bound_is_a_configuration_error(self) -> None:
        for keyword, value in (
            ("attempt_timeout_seconds", True),
            ("attempt_timeout_seconds", False),
            ("attempt_timeout_seconds", -1),
            ("attempt_timeout_seconds", 2**64),
            ("attempt_timeout_seconds", float("nan")),
            ("attempt_timeout_seconds", float("inf")),
            ("attempt_timeout_seconds", "2"),
            ("connect_timeout_seconds", True),
            ("connect_timeout_seconds", -1),
            ("connect_timeout_seconds", 2**64),
            ("maximum_response_bytes", True),
            ("maximum_response_bytes", False),
            ("maximum_response_bytes", -1),
            ("maximum_response_bytes", 2**64),
            ("maximum_response_bytes", 1.5),
            ("maximum_response_bytes", "1500"),
        ):
            with self.subTest(keyword=keyword, value=value):
                with self.assertRaises(NotificationsClientError) as raised:
                    NotificationsClient("https://notifications.example.invalid/", **{keyword: value})
                self.assertEqual(raised.exception.kind, "configuration")
                self.assertIs(raised.exception.outcome_unknown, False)

    def test_none_means_omission_for_optional_configuration(self) -> None:
        client = NotificationsClient(
            "https://notifications.example.invalid/",
            attempt_timeout_seconds=None,
            connect_timeout_seconds=None,
            maximum_response_bytes=None,
            user_agent=None,
            trusted_root_certificates=None,
            maximum_mutation_retries=None,
        )
        self.assertIsInstance(client, NotificationsClient)

    def test_token_error_does_not_repeat_credential(self) -> None:
        malformed = "bad token with spaces canary"
        client = NotificationsClient("https://notifications.example.invalid/")
        for call in (
            lambda: client.message(malformed, "0f8c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d"),
            lambda: client.submit(malformed, "key-1", SUBMISSION),
        ):
            with self.assertRaises(NotificationsClientError) as raised:
                call()
            self.assertEqual(raised.exception.kind, "invalid-request")
            self.assertNotIn("canary", str(raised.exception))
            self.assertNotIn("canary", repr(raised.exception))
            self.assertNotIn("canary", repr(vars(raised.exception)))

    def test_cyclic_submission_is_rejected_before_io(self) -> None:
        data: dict[str, object] = {}
        data["cycle"] = data
        client = NotificationsClient("https://notifications.example.invalid/")
        with self.assertRaises(NotificationsClientError) as raised:
            client.submit("valid-token", "key-1", {**SUBMISSION, "data": data})
        self.assertEqual(raised.exception.kind, "invalid-request")

    def test_unknown_submission_member_is_rejected_before_io(self) -> None:
        client = NotificationsClient("https://notifications.example.invalid/")
        with self.assertRaises(NotificationsClientError) as raised:
            client.submit("valid-token", "key-1", {**SUBMISSION, "priority": "high"})
        self.assertEqual(raised.exception.kind, "invalid-request")


if __name__ == "__main__":
    unittest.main()
