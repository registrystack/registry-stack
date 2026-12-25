import ast
import unittest
from pathlib import Path


STUB = Path(__file__).parents[2] / "python" / "registry_coordinator_client" / "__init__.pyi"


class TypingContractTests(unittest.TestCase):
    def test_office_and_unknown_reminders_follow_outcome_and_default_to_none(self) -> None:
        stub = ast.parse(STUB.read_text(encoding="utf-8"))
        args = next(node.args for node in ast.walk(stub) if isinstance(node, ast.FunctionDef) and node.name == "list")
        names = [arg.arg for arg in args.args]
        after = args.args[names.index("outcome"):]
        self.assertEqual(
            [(arg.arg, ast.unparse(arg.annotation)) for arg in after],
            [
                ("outcome", "str | None"),
                ("office", "str | None"),
                ("unknown_reminders", "bool | None"),
                ("workflow", "str | None"),
                ("workflow_revision", "str | None"),
                ("step", "str | None"),
                ("failure_code", "str | None"),
                ("uncertain", "bool | None"),
                ("current", "bool | None"),
                ("waiting", "bool | None"),
                ("deadline_before", "str | None"),
                ("wait_ends_before", "str | None"),
                ("open_work", "bool | None"),
                ("order", "RunListOrder | None"),
                ("ran_out", "Literal['wait', 'case'] | None"),
                ("ran_out_step", "str | None"),
                ("ran_out_after", "str | None"),
                ("ran_out_before", "str | None"),
                ("rejected_reminders", "bool | None"),
                ("retry_reminders", "bool | None"),
                ("case_reference", "str | None"),
            ],
        )
        self.assertEqual({ast.unparse(default) for default in args.defaults[-len(after):]}, {"None"})

    def test_recovery_actions_declare_their_selectors_and_typed_answers(self) -> None:
        stub = ast.parse(STUB.read_text(encoding="utf-8"))
        declared = {
            node.name: (
                [(arg.arg, arg.annotation and ast.unparse(arg.annotation)) for arg in node.args.args],
                len(node.args.defaults),
                node.returns and ast.unparse(node.returns),
            )
            for node in ast.walk(stub) if isinstance(node, ast.FunctionDef)
        }
        caller = [("self", None), ("token", "str"), ("run_id", "RunId")]
        for name, selectors, answer in (
            ("reconcile_reminder", [("step", "str"), ("visit", "int"), ("reason", "OperatorReason")], "RunInspection"),
            ("settle_reminder", [("step", "str"), ("visit", "int"), ("operator_reference", "str")], "RunInspection"),
            ("resolve_follow_up", [("operator_reference", "str")], "RunInspection"),
            ("confirm_follow_up", [("reason_code", "SourceConfirmationReason")], "RunInspection"),
            ("accept_late_decision", [("operator_reference", "str")], "RunStatus"),
            ("resolve_late_decision", [("outcome_reference", "str"), ("notice_reference", "str")], "RunInspection"),
        ):
            with self.subTest(method=name):
                self.assertEqual(declared.get(name), (caller + selectors, 0, f"Complete[{answer}]"))

    def test_inspection_types_distinguish_missing_handover_from_open_work(self) -> None:
        stub = ast.parse(STUB.read_text(encoding="utf-8"))
        fields = {
            node.name: {
                field.target.id: ast.unparse(field.annotation)
                for field in node.body
                if isinstance(field, ast.AnnAssign) and isinstance(field.target, ast.Name)
            }
            for node in stub.body if isinstance(node, ast.ClassDef)
        }
        self.assertEqual(fields["RunInspection"].get("followUp"), "NotRequired[FollowUpStatus]")
        self.assertEqual(fields["RunInspection"].get("reminders"), "NotRequired[list[ReminderStatus]]")
        self.assertEqual(fields["_RecoveryStatusOptional"].get("nextAction"), "Literal['reconcile']")
        self.assertEqual(fields["FollowUpStatus"], {
            "office": "str", "work": "str", "resolution": "WorkResolution",
            "recordedAt": "Instant", "resolvedAt": "Instant | None", "resolvedBy": "NotRequired[ResolvedBy]", "requestLink": "NotRequired[str]",
            "continuation": "NotRequired[RunId]", "noticeRequired": "NotRequired[bool]",
            "requestMayBeOpen": "NotRequired[bool]",
        })
        self.assertEqual(fields["ReminderStatus"], {
            "step": "str", "visit": "int", "state": "ReminderState", "recordedAt": "Instant",
            "resolvedAt": "NotRequired[Instant]", "resolvedBy": "NotRequired[Literal['person']]",
        })
        aliases = {
            node.target.id: ast.unparse(node.value) for node in stub.body
            if isinstance(node, ast.AnnAssign) and node.value is not None
        }
        self.assertEqual(aliases["ReminderState"], "Literal['unknown', 'retry', 'accepted', 'rejected']")
        self.assertEqual(aliases["WorkResolution"], "Literal['source-confirmation-required', 'recorded-reference']")
        self.assertEqual(aliases["ResolvedBy"], "Literal['service', 'person']")
