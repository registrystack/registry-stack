import ast
import unittest
from collections.abc import Callable
from pathlib import Path


STUB = (
    Path(__file__).parents[2]
    / "python"
    / "registry_casework_client"
    / "__init__.pyi"
)


def typed_fields(module: ast.Module) -> Callable[[str], dict[str, str]]:
    classes = {node.name: node for node in module.body if isinstance(node, ast.ClassDef)}

    def fields(name: str) -> dict[str, str]:
        return {
            node.target.id: ast.unparse(node.annotation)
            for node in classes[name].body
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
        }

    return fields


class TypingContractTests(unittest.TestCase):
    def test_ask_timing_and_resubmission_types_match_the_wire(self) -> None:
        module = ast.parse(STUB.read_text(encoding="utf-8"))
        fields = typed_fields(module)
        aliases = {node.target.id: ast.unparse(node.value) for node in module.body if isinstance(node, ast.AnnAssign) and node.value is not None}
        self.assertEqual(aliases["ReviewTaskMarker"], "Literal['waiting', 'answered', 'expired']")
        self.assertEqual(fields("ReviewClockOccurrence")["state"], "Literal['running', 'paused', 'completed', 'cancelled', 'source-facts-missing']")
        self.assertEqual(fields("ReviewStagePolicy")["asks"], "NotRequired[ReviewStageAsksPolicy]")
        self.assertEqual(fields("ReviewStageAsksPolicy"), {
            "answerWithin": "ElapsedDuration",
            "onDue": "Literal['return-to-reviewer']",
            "pauseClocks": "bool",
            "requireAnswerBeforeApproval": "bool",
        })
        self.assertEqual(fields("_ReviewPolicyOptional")["resubmission"], "Literal['first-stage', 'resume-at-returning-stage']")
        self.assertEqual(fields("_ReviewPolicyOptional")["correctable"], "list[str]")
        self.assertEqual(fields("_ReviewCreateRequestOptional")["firstSubmittedAt"], "str")
        self.assertEqual(fields("_ReviewCreateRequestOptional")["changedInputs"], "list[str]")
        self.assertEqual(fields("_ReviewCreateRequestOptional")["comparedSubmissionDigest"], "ContentDigest")
        self.assertEqual(fields("_ReviewCreateRequestOptional")["work"], "ReviewWork")
        self.assertEqual(fields("ReviewWork"), {"procedure": "str", "step": "str"})
        self.assertEqual(fields("_ReviewWorkOptional"), {"round": "int"})
        self.assertEqual(fields("_ReviewContextAskOptional")["dueAt"], "str")
        self.assertEqual(fields("_ReviewContextAskOptional")["answer"], "ReviewContextAnswer")
        self.assertEqual(fields("ReviewContextAnswer")["documents"], "list[ReviewAnswerDocument]")

    def test_client_configuration_uses_the_canonical_authored_names(self) -> None:
        module = ast.parse(STUB.read_text(encoding="utf-8"))
        client = next(
            node
            for node in module.body
            if isinstance(node, ast.ClassDef) and node.name == "CaseworkClient"
        )
        constructor = next(
            node
            for node in client.body
            if isinstance(node, ast.FunctionDef) and node.name == "__init__"
        )
        self.assertEqual(
            [argument.arg for argument in constructor.args.args],
            [
                "self",
                "base_url",
                "attempt_timeout_seconds",
                "connect_timeout_seconds",
                "maximum_response_bytes",
                "user_agent",
                "trusted_root_certificates",
                "maximum_mutation_retries",
                "refuse_development_peer",
            ],
        )

    def test_admission_selects_a_policy_and_acceptance_keeps_the_exact_binding(self) -> None:
        module = ast.parse(STUB.read_text(encoding="utf-8"))
        classes = {node.name: node for node in module.body if isinstance(node, ast.ClassDef)}
        for name, expected in (("ReviewCreateRequest", "PolicySelection"), ("ReviewRequestAccepted", "PolicyBinding")):
            policy = next(node.annotation for node in classes[name].body if isinstance(node, ast.AnnAssign) and node.target.id == "policy")
            self.assertEqual(ast.unparse(policy), expected)
        self.assertIn("ReviewRequestAccepted", [ast.unparse(base) for base in classes["ReviewResult"].bases])
        selector = next(node.value for node in module.body if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "PolicySelection")
        self.assertEqual(ast.unparse(selector), "PolicyIdSelection | PolicyBinding")
        fields = {node.target.id: ast.unparse(node.annotation) for node in classes["PolicyIdSelection"].body if isinstance(node, ast.AnnAssign)}
        self.assertEqual(fields, {"id": "str", "version": "NotRequired[Never]", "digest": "NotRequired[Never]"})

    def test_staffing_notices_use_the_same_optional_closed_type(self) -> None:
        module = ast.parse(STUB.read_text(encoding="utf-8"))
        classes = {node.name: node for node in module.body if isinstance(node, ast.ClassDef)}
        self.assertNotIn("AssignmentContext", classes)
        alias = next(node.value for node in module.body if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "StaffingDiagnostic")
        self.assertEqual(ast.unparse(alias), "Literal['no-cover-available', 'insufficient-distinct-approvers']")
        for name in ("_ReviewTaskOptional", "_SupervisoryReviewTaskOptional"):
            fields = {node.target.id: ast.unparse(node.annotation) for node in classes[name].body if isinstance(node, ast.AnnAssign)}
            self.assertEqual(fields["staffingDiagnostic"], "StaffingDiagnostic")

    def test_task_grant_reads_name_the_optional_source_profile(self) -> None:
        module = ast.parse(STUB.read_text(encoding="utf-8"))
        client = next(node for node in module.body if isinstance(node, ast.ClassDef) and node.name == "CaseworkClient")
        methods = {node.name: node for node in client.body if isinstance(node, ast.FunctionDef)}
        for name in ("preview_review_task_templates", "list_review_task_grants"):
            with self.subTest(method=name):
                arguments = methods[name].args
                self.assertEqual([arg.arg for arg in arguments.args], ["self", "token", "profile", "task_id"])
                self.assertEqual([arg.arg for arg in arguments.kwonlyargs], ["source_profile", "source_credential"])
                self.assertEqual(ast.unparse(arguments.kwonlyargs[1].annotation), "HumanSourceCredential | None")
                self.assertEqual(ast.unparse(arguments.kw_defaults[1]), "None")
                self.assertEqual(ast.unparse(arguments.kwonlyargs[0].annotation), "str | None")
                self.assertEqual(ast.unparse(arguments.kw_defaults[0]), "None")

    def test_submission_digest_has_the_canonical_typed_signature(self) -> None:
        module = ast.parse(STUB.read_text(encoding="utf-8"))
        helper = next(node for node in module.body if isinstance(node, ast.FunctionDef) and node.name == "submission_digest")
        self.assertEqual([(arg.arg, ast.unparse(arg.annotation)) for arg in helper.args.args], [
            ("producer", "str"), ("source_namespace", "str"), ("request", "ReviewCreateRequest"),
        ])
        self.assertEqual(ast.unparse(helper.returns), "ContentDigest")

    def test_review_parity_inventory_is_closed_and_bounded(self) -> None:
        module = ast.parse(STUB.read_text(encoding="utf-8"))
        classes = {
            node.name: node
            for node in module.body
            if isinstance(node, ast.ClassDef)
        }
        aliases = {
            node.target.id: node
            for node in module.body
            if isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
        }

        create_optional = classes["_ReviewCreateRequestOptional"]
        constraints = next(
            node.annotation
            for node in create_optional.body
            if isinstance(node, ast.AnnAssign)
            and node.target.id == "resultConstraints"
        )
        self.assertEqual(ast.unparse(constraints), "JsonObject | None")
        context_optional = classes["_ReviewTaskContextOptional"]
        context_constraints = next(
            node.annotation
            for node in context_optional.body
            if isinstance(node, ast.AnnAssign)
            and node.target.id == "resultConstraints"
        )
        self.assertEqual(ast.unparse(context_constraints), "JsonObject")
        context_title = next(
            node.annotation
            for node in context_optional.body
            if isinstance(node, ast.AnnAssign) and node.target.id == "title"
        )
        self.assertEqual(ast.unparse(context_title), "str")
        result_optional = classes["_ReviewResultOptional"]
        result_payload = next(
            node.annotation
            for node in result_optional.body
            if isinstance(node, ast.AnnAssign) and node.target.id == "result"
        )
        self.assertEqual(ast.unparse(result_payload), "JsonObject")

        self.assertEqual(
            ast.unparse(aliases["ReviewResultOutcome"].value),
            "ReviewResultAvailable | ReviewResultPending | ReviewResultConcealedOrUnknown | ReviewResultExpired",
        )
        for name, kind, value_type in (
            ("ReviewResultAvailable", "available", "ReviewResult"),
            ("ReviewResultPending", "pending", "None"),
            ("ReviewResultConcealedOrUnknown", "concealed_or_unknown", "None"),
            ("ReviewResultExpired", "expired", "None"),
        ):
            fields = {
                node.target.id: ast.unparse(node.annotation)
                for node in classes[name].body
                if isinstance(node, ast.AnnAssign)
            }
            self.assertEqual(fields["kind"], f"Literal['{kind}']")
            self.assertEqual(fields["value"], value_type)
            self.assertEqual(fields["trace_id"], "str")

        self.assertEqual(
            ast.unparse(aliases["ReviewTaskState"].value),
            "Literal['open', 'decided'] | ReviewHeldTaskState",
        )
        reviewer_task_fields = {
            node.target.id: ast.unparse(node.annotation)
            for node in classes["ReviewTask"].body
            if isinstance(node, ast.AnnAssign)
        }
        self.assertEqual(reviewer_task_fields["state"], "ReviewTaskState")
        self.assertEqual(reviewer_task_fields["heldByCaller"], "bool")
        self.assertEqual(reviewer_task_fields["stageIndex"], "SafeInteger")
        self.assertEqual(reviewer_task_fields["revision"], "SafeInteger")
        self.assertEqual(
            [ast.unparse(base) for base in classes["ReviewTask"].bases],
            ["_ReviewTaskOptional"],
        )
        optional_task_fields = {
            node.target.id: ast.unparse(node.annotation)
            for node in classes["_ReviewTaskOptional"].body
            if isinstance(node, ast.AnnAssign)
        }
        self.assertEqual(
            optional_task_fields,
            {"decidedByCaller": "bool", "decisionReceipt": "ReviewDecisionReceipt", "deadlineAt": "str | None", "displayReference": "str", "firstSubmittedAt": "str", "marker": "ReviewTaskMarker", "staffingDiagnostic": "StaffingDiagnostic", "title": "str", "unreadMessages": "SafeInteger"},
        )
        self.assertEqual(
            ast.unparse(aliases["ReviewTaskOwnership"].value),
            "Literal['assigned-to-me', 'unclaimed']",
        )
        self.assertEqual(
            ast.unparse(aliases["ReviewDecisionType"].value),
            "Literal['approve', 'reject', 'changes-requested', 'answer']",
        )
        self.assertEqual(
            ast.unparse(aliases["SupervisoryReviewTaskState"].value),
            "Literal['open', 'held', 'decided']",
        )
        receipt_fields = {
            node.target.id: ast.unparse(node.annotation)
            for node in classes["ReviewDecisionReceipt"].body
            if isinstance(node, ast.AnnAssign)
        }
        self.assertEqual(
            receipt_fields,
            {
                "policy": "PolicyBinding",
                "decision": "ReviewDecisionType",
                "outcome": "str",
                "decidedAt": "str",
            },
        )
        self.assertEqual(
            {node.target.id for node in classes["_ReviewDecisionReceiptOptional"].body if isinstance(node, ast.AnnAssign)},
            {"outcomeLabel"},
        )
        own_decision_fields = {
            node.target.id: ast.unparse(node.annotation)
            for node in classes["OwnReviewDecision"].body
            if isinstance(node, ast.AnnAssign)
        }
        self.assertEqual(
            own_decision_fields,
            {"taskId": "Uuid", "requestId": "Uuid", "queue": "str", "requesterReference": "str",
             "title": "NotRequired[str]", "decisionReceipt": "ReviewDecisionReceipt"},
        )
        self.assertEqual(
            {node.target.id for node in classes["_ReviewAccountabilityRecordOptional"].body if isinstance(node, ast.AnnAssign)},
            {"decisionReceipt", "privateReason", "resultDigest"},
        )
        draft_fields = {
            node.target.id: ast.unparse(node.annotation)
            for node in classes["ReviewTaskDraft"].body
            if isinstance(node, ast.AnnAssign)
        }
        self.assertEqual(draft_fields["taskId"], "Uuid")
        self.assertEqual(draft_fields["revision"], "SafeInteger")

        for name in (
            "ReviewPageQuery",
            "_ReviewResultFeedPageOptional",
            "_ReviewTaskPageOptional",
            "_SupervisoryReviewTaskPageOptional",
            "_ReviewHistoryPageOptional",
        ):
            cursor = next(
                node.annotation
                for node in classes[name].body
                if isinstance(node, ast.AnnAssign)
                and node.target.id in {"cursor", "nextCursor"}
            )
            self.assertEqual(ast.unparse(cursor), "Uuid")

        methods = {
            node.name: node
            for node in classes["CaseworkClient"].body
            if isinstance(node, ast.FunctionDef)
        }
        cancellation = methods["cancel_review_request"]
        arguments = {
            argument.arg: ast.unparse(argument.annotation)
            for argument in cancellation.args.args
            if argument.annotation is not None
        }
        self.assertEqual(arguments["accepted"], "ReviewRequestAccepted")
        self.assertNotIn("request_id", arguments)
        for method_name in (
            "approve_review_task_grant",
            "claim_review_task",
            "release_review_task",
            "assign_review_task",
            "delegate_review_task",
            "save_review_task_draft",
            "delete_review_task_draft",
            "decide_review_task",
            "ask_applicant",
        ):
            method_arguments = {
                argument.arg: ast.unparse(argument.annotation)
                for argument in methods[method_name].args.args
                if argument.annotation is not None
            }
            self.assertEqual(method_arguments["task_id"], "Uuid")
            self.assertEqual(method_arguments["expected_revision"], "SafeInteger")

    def test_review_create_request_requires_wire_mandatory_fields(self) -> None:
        module = ast.parse(STUB.read_text(encoding="utf-8"))
        classes = {
            node.name: node
            for node in module.body
            if isinstance(node, ast.ClassDef)
        }
        optional = classes["_ReviewCreateRequestOptional"]
        request = classes["ReviewCreateRequest"]
        identity = classes["HumanIdentity"]

        self.assertEqual(
            {node.target.id for node in identity.body if isinstance(node, ast.AnnAssign)},
            {"issuer", "principalClaim", "subject"},
        )

        self.assertEqual(
            {node.target.id for node in optional.body if isinstance(node, ast.AnnAssign)},
            {"changedInputs", "comparedSubmissionDigest", "firstSubmittedAt", "initiator", "resultConstraints", "title", "work"},
        )
        self.assertTrue(
            any(
                keyword.arg == "total" and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is False
                for keyword in optional.keywords
            )
        )
        self.assertEqual(
            {node.target.id for node in request.body if isinstance(node, ast.AnnAssign)},
            {"policy", "subject", "requesterReference", "context"},
        )
        self.assertEqual(
            [base.id for base in request.bases if isinstance(base, ast.Name)],
            ["_ReviewCreateRequestOptional"],
        )
        self.assertFalse(any(keyword.arg == "total" for keyword in request.keywords))

        context_alias = next(
            node
            for node in module.body
            if isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "ReviewContext"
        )
        self.assertEqual(
            ast.unparse(context_alias.value),
            "ReviewSubmittedCreateContext | ReviewSourceCreateContext",
        )
        context = next(
            node.annotation
            for node in request.body
            if isinstance(node, ast.AnnAssign) and node.target.id == "context"
        )
        self.assertEqual(ast.unparse(context), "ReviewContext")
        self.assertEqual(
            {
                node.target.id
                for node in classes["ReviewSubmittedCreateContext"].body
                if isinstance(node, ast.AnnAssign)
            },
            {"mode", "snapshot"},
        )
        self.assertEqual(
            {
                node.target.id
                for node in classes["ReviewSourceCreateContext"].body
                if isinstance(node, ast.AnnAssign)
            },
            {"mode", "binding"},
        )

    def test_review_request_view_keeps_only_active_stage_optional(self) -> None:
        module = ast.parse(STUB.read_text(encoding="utf-8"))
        classes = {
            node.name: node
            for node in module.body
            if isinstance(node, ast.ClassDef)
        }
        optional = classes["_ReviewRequestViewOptional"]
        view = classes["ReviewRequestView"]

        self.assertEqual(
            {node.target.id for node in optional.body if isinstance(node, ast.AnnAssign)},
            {"activeStage"},
        )
        self.assertTrue(
            any(
                keyword.arg == "total" and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is False
                for keyword in optional.keywords
            )
        )
        self.assertEqual(
            {node.target.id for node in view.body if isinstance(node, ast.AnnAssign)},
            {"requesterReference", "lifecycle", "createdAt", "updatedAt"},
        )
        self.assertEqual(
            [base.id for base in view.bases if isinstance(base, ast.Name)],
            ["ReviewRequestAccepted", "_ReviewRequestViewOptional"],
        )
        self.assertFalse(any(keyword.arg == "total" for keyword in view.keywords))

    def test_review_result_keeps_only_payload_fields_optional(self) -> None:
        module = ast.parse(STUB.read_text(encoding="utf-8"))
        classes = {
            node.name: node
            for node in module.body
            if isinstance(node, ast.ClassDef)
        }
        optional = classes["_ReviewResultOptional"]
        result = classes["ReviewResult"]

        self.assertEqual(
            {node.target.id for node in optional.body if isinstance(node, ast.AnnAssign)},
            {"outcome", "publicReason", "result"},
        )
        self.assertTrue(
            any(
                keyword.arg == "total" and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is False
                for keyword in optional.keywords
            )
        )
        self.assertEqual(
            {node.target.id for node in result.body if isinstance(node, ast.AnnAssign)},
            {"resultId", "status", "completedAt", "availableUntil"},
        )
        self.assertEqual(
            [base.id for base in result.bases if isinstance(base, ast.Name)],
            ["ReviewRequestAccepted", "_ReviewResultOptional"],
        )
        self.assertFalse(any(keyword.arg == "total" for keyword in result.keywords))

    def test_review_cancel_response_is_a_closed_tagged_union(self) -> None:
        module = ast.parse(STUB.read_text(encoding="utf-8"))
        classes = {
            node.name: node
            for node in module.body
            if isinstance(node, ast.ClassDef)
        }
        alias = next(
            node
            for node in module.body
            if isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "ReviewCancelResponse"
        )
        self.assertEqual(
            ast.unparse(alias.value),
            "ReviewCancelledResponse | ReviewAlreadyTerminalResponse",
        )
        for name in ("ReviewCancelledResponse", "ReviewAlreadyTerminalResponse"):
            self.assertEqual(
                {
                    node.target.id
                    for node in classes[name].body
                    if isinstance(node, ast.AnnAssign)
                },
                {"outcome", "result"},
            )

    def test_review_pages_history_and_decisions_match_required_wire_fields(self) -> None:
        module = ast.parse(STUB.read_text(encoding="utf-8"))
        classes = {
            node.name: node
            for node in module.body
            if isinstance(node, ast.ClassDef)
        }

        for page_name, optional_name, required in (
            ("ReviewResultFeedPage", "_ReviewResultFeedPageOptional", {"items"}),
            ("ReviewTaskPage", "_ReviewTaskPageOptional", {"items", "status"}),
            ("OwnReviewDecisionPage", "_OwnReviewDecisionPageOptional", {"items", "status"}),
            (
                "SupervisoryReviewTaskPage",
                "_SupervisoryReviewTaskPageOptional",
                {"items", "status"},
            ),
            ("ReviewHistoryPage", "_ReviewHistoryPageOptional", {"items"}),
        ):
            with self.subTest(page=page_name):
                page = classes[page_name]
                optional = classes[optional_name]
                self.assertEqual(
                    {node.target.id for node in page.body if isinstance(node, ast.AnnAssign)},
                    required,
                )
                self.assertEqual(
                    {node.target.id for node in optional.body if isinstance(node, ast.AnnAssign)},
                    {"nextCursor"},
                )
                self.assertFalse(any(keyword.arg == "total" for keyword in page.keywords))
        task_page_status = next(
            node.annotation
            for node in classes["ReviewTaskPage"].body
            if isinstance(node, ast.AnnAssign) and node.target.id == "status"
        )
        self.assertEqual(ast.unparse(task_page_status), "PageStatus")
        query = classes["SupervisoryReviewTaskQuery"]
        self.assertIn("total=False", [ast.unparse(keyword) for keyword in query.keywords])
        self.assertEqual(
            {
                node.target.id: ast.unparse(node.annotation)
                for node in query.body
                if isinstance(node, ast.AnnAssign)
            },
            {"queue": "str", "requestId": "Uuid", "state": "SupervisoryReviewTaskState"},
        )
        supervisory_fields = {
            node.target.id: ast.unparse(node.annotation)
            for node in classes["SupervisoryReviewTask"].body
            if isinstance(node, ast.AnnAssign)
        }
        self.assertEqual(
            supervisory_fields,
            {
                "taskId": "Uuid",
                "requestId": "Uuid",
                "queue": "str",
                "revision": "SafeInteger",
                "state": "SupervisoryReviewTaskState",
            },
        )

        history = classes["ReviewHistoryEntry"]
        history_optional = classes["_ReviewHistoryEntryOptional"]
        self.assertEqual(
            {node.target.id for node in history.body if isinstance(node, ast.AnnAssign)},
            {"eventId", "requestId", "kind", "detail", "occurredAt"},
        )
        self.assertEqual(
            {node.target.id for node in history_optional.body if isinstance(node, ast.AnnAssign)},
            {"taskId", "actorRef"},
        )

        request = classes["ReviewTaskDecisionRequest"]
        self.assertEqual(
            {node.target.id for node in request.body if isinstance(node, ast.AnnAssign)},
            {"decision"},
        )
        for decision_name in (
            "ReviewApproveDecision",
            "ReviewRejectDecision",
            "ReviewChangesRequestedDecision",
            "ReviewAnswerDecision",
        ):
            self.assertIn(decision_name, classes)

    def test_review_model_has_no_parallel_source_action_lifecycle(self) -> None:
        module = ast.parse(STUB.read_text(encoding="utf-8"))
        classes = {node.name: node for node in module.body if isinstance(node, ast.ClassDef)}
        for name in ("ReviewPolicy", "ReviewCreateRequest", "ReviewTask", "Decision", "ReviewResult"):
            self.assertIn(name, classes)
        stage = classes["ReviewStagePolicy"]
        annotations = {
            node.target.id: ast.unparse(node.annotation)
            for node in stage.body
            if isinstance(node, ast.AnnAssign)
        }
        self.assertEqual(
            annotations["negativeDecisions"],
            "NotRequired[Literal['settle', 'advise']]",
        )
        self.assertEqual(annotations["outcomes"], "NotRequired[list[str]]")
        self.assertEqual(annotations["label"], "NotRequired[str]")
        self.assertEqual(annotations["publicProgressCode"], "NotRequired[str]")
        routing = classes["RoutingRule"]
        routing_annotations = {
            node.target.id: ast.unparse(node.annotation)
            for node in routing.body
            if isinstance(node, ast.AnnAssign)
        }
        self.assertEqual(routing_annotations["label"], "NotRequired[str]")
        optional_policy = classes["_ReviewPolicyOptional"]
        optional_annotations = {
            node.target.id: ast.unparse(node.annotation)
            for node in optional_policy.body
            if isinstance(node, ast.AnnAssign)
        }
        self.assertEqual(optional_annotations["label"], "str")
        for name in ("WorkItem", "Draft", "RecoverAttemptRequest", "MutationResponse"):
            self.assertNotIn(name, classes)
        request = classes["ReviewTaskDecisionRequest"]
        self.assertEqual({n.target.id:ast.unparse(n.annotation) for n in request.body if isinstance(n,ast.AnnAssign)}, {"decision":"DecisionKind"})

    def test_operator_methods_return_minimal_views_without_source_credentials(self) -> None:
        module = ast.parse(STUB.read_text(encoding="utf-8"))
        fields = typed_fields(module)
        self.assertEqual(fields("OperatorReviewRequest"), {
            "requestId": "Uuid", "state": "OperatorReviewState", "createdAt": "str",
        })
        self.assertEqual(fields("CompletionDelivery"), {
            "eventId": "Uuid", "requestId": "Uuid", "state": "CompletionDeliveryState",
            "attempts": "SafeInteger", "lastFailureClass": "NotRequired[CompletionFailureClass]",
            "redeliveryGeneration": "NotRequired[int]",
            "completedAt": "str", "updatedAt": "str",
        })
        self.assertEqual(fields("CompletionRedeliveryRequest"), {
            "reasonCode": "CompletionRedeliveryReason",
        })
        client = next(
            node for node in module.body
            if isinstance(node, ast.ClassDef) and node.name == "CaseworkClient"
        )
        methods = {node.name: node for node in client.body if isinstance(node, ast.FunctionDef)}
        for method, argument, result in (
            ("operator_review_requests", "query", "OperatorReviewRequestPage"),
            ("operator_review_request", "request_id", "OperatorReviewRequest"),
            ("completion_deliveries", "query", "CompletionDeliveryPage"),
            ("completion_delivery", "event_id", "CompletionDelivery"),
        ):
            signature = methods[method]
            self.assertEqual([arg.arg for arg in signature.args.args], ["self", "token", "profile", argument])
            self.assertEqual(ast.unparse(signature.returns), f"Complete[{result}]")


if __name__ == "__main__":
    unittest.main()
