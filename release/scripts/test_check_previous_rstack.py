#!/usr/bin/env python3
"""Tests for the questions to the new and the previous rstack.

GitHub, cosign and both releases are stand-ins. The stand-in for `gh` serves
files from a folder, so every test decides what GitHub answers.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().with_name("check-previous-rstack.sh")
REPOSITORY = "registrystack/registry-stack"
TAG = "v0.65.0"
PREVIOUS = "v0.64.0"
REASON = "The signing job moves to another workflow."
COSIGN_VERSION = "v3.0.4"
EXIT_OUTSIDE = 75

COSIGN_URL = (
    "https://github.com/sigstore/cosign/releases/download/"
    f"{COSIGN_VERSION}/cosign-linux-amd64"
)

# Stands in for gh and curl. It fails as often as the folder says, and then
# serves the release list, the files of one release, or cosign.
GITHUB = """#!/usr/bin/env bash
set -euo pipefail
case "${0##*/} $1 $2" in
"gh api --paginate") key=list ;;
"gh release download") key="$3" ;;
"curl -sSfL ${COSIGN_URL}") key=cosign ;;
*) exit 64 ;;
esac
printf '%s\\n' "${key}" >>"${FIXTURE}/github.log"
left="${FIXTURE}/failures/${key}"
if [[ -f "${left}" ]]; then
	count="$(<"${left}")"
	if [[ "${count}" -gt 0 ]]; then
		printf '%s\\n' "$((count - 1))" >"${left}"
		printf 'half an answer'
		printf 'HTTP 503\\n' >&2
		exit 1
	fi
fi
case "${key}" in
list | cosign)
	cat "${FIXTURE}/${key}"
	exit 0
	;;
esac
shift 3
patterns=()
while [[ "$#" -gt 0 ]]; do
	case "$1" in
	--dir) directory="$2"; shift 2 ;;
	--pattern) patterns+=("$2"); shift 2 ;;
	--repo) shift 2 ;;
	--clobber) shift ;;
	*) exit 64 ;;
	esac
done
for name in "${patterns[@]}"; do
	cp "${FIXTURE}/published/${key}/${name}" "${directory}/${name}"
done
"""

COSIGN = """#!/usr/bin/env bash
printf '%s\\n' "$*" >>"${FIXTURE}/cosign.log"
if [[ "$2" == */release/SHA256SUMS && -f "${FIXTURE}/refuse-previous" ]]; then
	exit 1
fi
exit "$(<"${FIXTURE}/cosign-exit")"
"""

INSTALLER = """#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "@TAG@ $*" >>"${FIXTURE}/installer.log"
while [[ "$#" -gt 0 ]]; do
	case "$1" in
	--asset-dir) assets="$2" ;;
	--bin-dir) bin_dir="$2" ;;
	esac
	shift 2
done
if [[ -f "${FIXTURE}/stopped-@TAG@" ]]; then
	cat "${FIXTURE}/stopped-@TAG@" >&2
	exit 3
fi
mkdir -p "${bin_dir}"
install -m 0755 "${assets}/rstack-@TAG@-linux-amd64" "${bin_dir}/rstack"
"""

RSTACK = """#!/usr/bin/env bash
printf '%s\\n' "@TAG@ $*" >>"${FIXTURE}/rstack.log"
question=answer
if [[ "${!#}" == doctor ]]; then
	question=doctor
	[[ " $* " == *" --format json "* ]] || exit 64
	cat "${FIXTURE}/${question}"
else
	cat "${FIXTURE}/${question}" >&2
fi
exit "$(<"${FIXTURE}/${question}-exit")"
"""


def unconfirmed(tag: str) -> str:
    return f"rstack: rstack cannot confirm who published {tag}. Nothing was changed."


def other_job(tag: str) -> str:
    return (
        f"rstack: {tag} is signed, but not by the job that signs our releases. "
        "Nothing was changed."
    )


def release(tag: str, *, draft: bool = False, prerelease: bool = False) -> dict:
    return {"tag_name": tag, "draft": draft, "prerelease": prerelease}


class CheckPreviousRstackTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.bin = self.root / "bin"
        self.signed = self.root / "signed"
        self.failures = self.root / "failures"
        for directory in (self.bin, self.signed, self.failures, self.root / "tmp"):
            directory.mkdir()
        for name in ("gh", "curl"):
            self.executable(self.bin / name, GITHUB)
        self.executable(self.bin / "sleep", "#!/usr/bin/env bash\n")
        self.doctor(TAG)
        self.answer("the words of rstack", 0)
        self.cosign(0)
        (self.root / "cosign").write_text(COSIGN, encoding="utf-8")
        self.write_release(self.signed, TAG)
        self.publish_release(PREVIOUS)
        self.releases([release(TAG, draft=True), release(PREVIOUS), release("v0.61.0")])
        self.output = self.root / "output"

    def executable(self, path: Path, text: str) -> None:
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)

    def says(self, name: str, text: str, code: int) -> None:
        (self.root / name).write_text(f"{text}\n", encoding="utf-8")
        (self.root / f"{name}-exit").write_text(f"{code}\n", encoding="utf-8")

    def doctor(self, release: str, publisher: str | None = "checked", code: int = 0) -> None:
        report = {"publisher": publisher, "release": release, "status": "ok"}
        if publisher is None:
            del report["publisher"]
        self.says("doctor", json.dumps(report), code)

    def answer(self, text: str, code: int) -> None:
        self.says("answer", text, code)

    def cosign(self, code: int) -> None:
        (self.root / "cosign-exit").write_text(f"{code}\n", encoding="utf-8")

    def stop_installer(self, tag: str) -> None:
        (self.root / f"stopped-{tag}").write_text(f"{unconfirmed(tag)}\n", encoding="utf-8")

    def publish_release(self, tag: str) -> Path:
        directory = self.root / "published" / tag
        directory.mkdir(parents=True)
        self.write_release(directory, tag)
        return directory

    def write_release(self, directory: Path, tag: str) -> None:
        for name, text in {
            f"rstack-{tag}-install.sh": INSTALLER.replace("@TAG@", tag),
            f"rstack-{tag}-linux-amd64": RSTACK.replace("@TAG@", tag),
            f"registry-stack-{tag}-release-manifest.json": json.dumps(
                {"components": {"oldest_release_to_update_from": "v0.63.0" if tag.startswith("v0.63.") else "v0.64.0"}}
                if not tag.startswith("v0.62.") else {}
            ),
        }.items():
            (directory / name).write_text(text, encoding="utf-8")
        self.write_list(directory)
        (directory / f"registry-stack-{tag}-SHA256SUMS.sigstore.json").write_text("{}")

    def write_list(self, directory: Path, without: str = "") -> None:
        (directory / "SHA256SUMS").write_text(
            "".join(
                f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
                for path in sorted(directory.iterdir())
                if path.name != without and "SHA256SUMS" not in path.name
            ),
            encoding="utf-8",
        )

    def releases(self, entries: list[dict]) -> None:
        # GitHub answers in pages, and gh prints one list after the other.
        (self.root / "list").write_text(
            json.dumps(entries[:2]) + json.dumps(entries[2:]), encoding="utf-8"
        )

    def break_github(self, key: str, times: int) -> None:
        (self.failures / key).write_text(f"{times}\n", encoding="utf-8")

    def log(self, name: str) -> list[str]:
        path = self.root / f"{name}.log"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def run_script(
        self, tag: str = TAG, reason: str = "", **environment: str
    ) -> subprocess.CompletedProcess[str]:
        self.output.unlink(missing_ok=True)
        return subprocess.run(
            ["bash", str(SCRIPT), tag, str(self.signed)],
            env={
                **os.environ,
                "PATH": f"{self.bin}:{os.environ['PATH']}",
                "FIXTURE": str(self.root),
                "TMPDIR": str(self.root / "tmp"),
                "GITHUB_OUTPUT": str(self.output),
                "GITHUB_RUN_ID": "4711",
                "BREAK_REASON": reason,
                "COSIGN_VERSION": COSIGN_VERSION,
                "COSIGN_LINUX_AMD64_SHA256": hashlib.sha256(COSIGN.encode()).hexdigest(),
                "COSIGN_URL": COSIGN_URL,
                **environment,
            },
            capture_output=True,
            text=True,
            check=False,
        )

    def assert_result(
        self, code: int, answer: str, result: subprocess.CompletedProcess[str]
    ) -> None:
        self.assertEqual(code, result.returncode, result.stdout + result.stderr)
        written = self.output.read_text(encoding="utf-8") if self.output.exists() else ""
        self.assertEqual(f"answer={answer}\n" if answer else "", written)
        self.assertEqual([], list((self.root / "tmp").iterdir()))

    def assert_outside(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assert_result(EXIT_OUTSIDE, "", result)
        self.assertIn(f"This says nothing about {TAG}", result.stdout)
        self.assertIn(f"gh run rerun 4711 --repo {REPOSITORY} --failed", result.stdout)
        self.assertIn("Re-run failed jobs", result.stdout)
        self.assert_not_started(PREVIOUS)

    def assert_not_started(self, tag: str) -> None:
        for name in ("installer", "rstack"):
            self.assertEqual([], [line for line in self.log(name) if line.startswith(tag)])

    def test_only_the_expected_manifest_refusal_allows_a_fresh_installation(self) -> None:
        self.doctor("v0.63.0")
        self.write_release(self.signed, "v0.63.0")
        self.publish_release("v0.62.0")
        self.releases([release("v0.62.0")])
        refusal = (
            "rstack: cannot parse release manifest: unknown field `oldest_release_to_update_from`, "
            "expected one of `schema_version`, `release`, `launcher`, `components`"
        )
        self.answer(refusal, 3)
        self.assert_result(0, "new-installation", self.run_script(tag="v0.63.0"))
        self.doctor("v0.63.1")
        self.write_release(self.signed, "v0.63.1")
        self.assert_result(0, "new-installation", self.run_script(tag="v0.63.1"))
        self.doctor("v0.63.0")
        for text, code in (("accepted", 0), (refusal, 1), (refusal.replace("oldest", "other"), 3),
                           ("cannot confirm who published v0.63.0", 3)):
            with self.subTest(text=text, code=code):
                self.answer(text, code)
                result = self.run_script(tag="v0.63.0", reason=REASON)
                self.assert_result(1, "", result)
                self.assertNotIn("This says nothing about", result.stdout)
                self.assertIn("oldest_release_to_update_from", result.stdout)
        self.stop_installer("v0.62.0")
        self.assert_result(1, "", self.run_script(tag="v0.63.0", reason=REASON))

    def test_v064_requires_the_complete_separate_installation_refusal(self) -> None:
        for previous, tag in (("v0.63.0", "v0.64.0"), ("v0.63.2", "v0.64.1")):
            with self.subTest(previous=previous, tag=tag):
                self.publish_release(previous)
                self.releases([release(previous)])
                self.doctor(tag)
                self.write_release(self.signed, tag)
                refusal = (
                    f"rstack: {tag} cannot replace the installed {previous}. The oldest release you can update "
                    f"from is v0.64.0. Nothing was changed. Keep {previous} for its data. For a new "
                    "installation, use new databases and run the installer with separate directories. "
                    f"Use bash rstack-{tag}-install.sh --install-root DIR --bin-dir DIR."
                )
                self.answer(refusal, 1)
                self.assert_result(0, "new-installation", self.run_script(tag=tag))
                for text, code in (("accepted", 0), (refusal, 3), (refusal.split(" Keep")[0], 1),
                                   (refusal.replace(previous, "v0.62.0"), 1), (unconfirmed(tag), 3)):
                    self.answer(text, code)
                    self.assert_result(1, "", self.run_script(tag=tag, reason=REASON))
                self.answer(refusal, 1)
                manifest = self.signed / f"registry-stack-{tag}-release-manifest.json"
                manifest.write_text(json.dumps({"components": {"oldest_release_to_update_from": "v0.63.0"}}))
                self.write_list(self.signed)
                self.assert_result(1, "", self.run_script(tag=tag))
                self.write_release(self.signed, tag)
                self.stop_installer(previous)
                self.assert_result(1, "", self.run_script(tag=tag, reason=REASON))

    def test_a_patch_on_either_side_requires_acceptance(self) -> None:
        self.publish_release("v0.62.0")
        self.publish_release("v0.63.0")
        for previous, tag in (("v0.62.0", "v0.62.1"), ("v0.63.0", "v0.63.1"), ("v0.64.0", "v0.64.1")):
            with self.subTest(previous=previous, tag=tag):
                self.doctor(tag)
                self.write_release(self.signed, tag)
                self.releases([release(previous)])
                self.assert_result(0, "accepted", self.run_script(tag=tag))

    def test_an_accepted_release_passes(self) -> None:
        result = self.run_script()
        self.assert_result(0, "accepted", result)
        self.assertIn(f"rstack {PREVIOUS} accepts {TAG}", result.stdout)
        doctor, update = self.log("rstack")
        self.assertTrue(doctor.startswith(TAG) and doctor.endswith(" doctor"), doctor)
        self.assertTrue(update.startswith(PREVIOUS), update)
        self.assertIn(f"--asset-dir {self.signed}", update)
        self.assertTrue(update.endswith(f"update --dry-run --release {TAG}"), update)
        [new, previous] = self.log("installer")
        self.assertTrue(new.startswith(f"{TAG} --asset-dir {self.signed} "), new)
        self.assertTrue(previous.startswith(f"{PREVIOUS} "), previous)

    def assert_refused_by_itself(self, result: subprocess.CompletedProcess[str]) -> None:
        self.assert_result(1, "", result)
        self.assertIn(f"::error title=rstack {TAG} cannot install {TAG}::", result.stdout)
        self.assertIn("no reason", result.stdout)
        self.assertIn("release/OPERATIONS.md", result.stdout)
        self.assertNotIn("--failed", result.stdout)
        # Nobody asks for the previous release then.
        self.assertEqual([], [key for key in self.log("github") if key != "cosign"])

    def test_an_unconfirmed_candidate_is_never_executed(self) -> None:
        self.cosign(1)
        result = self.run_script(reason=REASON)
        self.assert_result(1, "", result)
        self.assert_not_started(TAG)
        self.assert_not_started(PREVIOUS)
        self.assert_refused_by_itself(result)
        self.assertIn(f"cosign does not confirm the signature of {TAG}", result.stdout)

    def test_a_release_that_its_own_rstack_refuses_has_no_way_around(self) -> None:
        self.stop_installer(TAG)
        for reason in ("", REASON):
            with self.subTest(reason=reason):
                result = self.run_script(reason=reason)
                self.assert_refused_by_itself(result)
                self.assertIn(unconfirmed(TAG), result.stderr)
                self.assertIn("Its installer stopped", result.stdout)

    def test_the_new_rstack_must_say_that_it_checked_the_publisher(self) -> None:
        for report in (
            {"release": TAG, "publisher": "not-checked"},
            {"release": TAG, "publisher": None},
            {"release": PREVIOUS},
            {"release": TAG, "code": 1},
        ):
            with self.subTest(report=report):
                self.doctor(**report)
                self.assert_refused_by_itself(self.run_script(reason=REASON))
        checked = json.dumps({"release": TAG, "publisher": "checked"})
        unchecked = json.dumps({"release": TAG, "publisher": "not-checked"})
        for text in ("", "Publisher: checked, signed on 2027-01-20", f"{unchecked}\n{checked}"):
            with self.subTest(text=text):
                self.says("doctor", text, 0)
                self.assert_refused_by_itself(self.run_script(reason=REASON))

    def test_a_missing_or_empty_signature_has_no_way_around(self) -> None:
        bundle = self.signed / f"registry-stack-{TAG}-SHA256SUMS.sigstore.json"
        for spoil in (lambda: bundle.write_text(""), bundle.unlink):
            spoil()
            result = self.run_script(reason=REASON)
            self.assert_refused_by_itself(result)
            self.assertIn(bundle.name, result.stdout)
            self.assert_not_started(TAG)

    def test_a_changed_new_file_has_no_way_around(self) -> None:
        for path in sorted(self.signed.iterdir()):
            if "SHA256SUMS" in path.name:
                continue
            with self.subTest(name=path.name):
                good = path.read_bytes()
                path.write_bytes(good + b"#")
                self.assert_refused_by_itself(self.run_script(reason=REASON))
                path.unlink()
                self.assert_refused_by_itself(self.run_script(reason=REASON))
                path.write_bytes(good)
                self.write_list(self.signed, without=path.name)
                self.assert_refused_by_itself(self.run_script(reason=REASON))
                self.write_list(self.signed)
                self.assert_not_started(TAG)

    def test_both_releases_require_the_protected_workflow_identity(self) -> None:
        self.run_script()
        candidate, previous = self.log("cosign")
        for arguments, directory, tag in (
            (candidate, "signed", TAG),
            (previous, "release", PREVIOUS),
        ):
            self.assertTrue(arguments.startswith("verify-blob "), arguments)
            checksums = Path(arguments.split()[1])
            self.assertEqual(directory, checksums.parent.name)
            self.assertEqual("SHA256SUMS", checksums.name)
            for expected in (
                f"--bundle {checksums.parent}/registry-stack-{tag}-SHA256SUMS.sigstore.json",
                "--trusted-root ",
                "crates/registry-rstack/sigstore/trusted_root.json",
                f"--certificate-identity https://github.com/{REPOSITORY}/.github/workflows/"
                "release.yml@refs/heads/main",
                "--certificate-oidc-issuer https://token.actions.githubusercontent.com",
            ):
                self.assertIn(expected, arguments)

    def test_the_previous_release_is_the_highest_stable_one_below_the_tag(self) -> None:
        self.releases(
            [
                release("v0.9.0"),
                release("v0.65.1"),
                release(TAG, draft=True),
                release("v0.64.1", draft=True),
                release("v0.64.2", prerelease=True),
                release("v0.64.3-nightly.20261218.0"),
                release("discovery/v0.64.9"),
                release("v0.63.0"),
                release(PREVIOUS),
                release("v1.0.0"),
            ]
        )
        result = self.run_script()
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn(f"rstack {PREVIOUS} accepts {TAG}", result.stdout)

    def test_a_refused_release_stops(self) -> None:
        for code in (1, 3, 101):
            with self.subTest(code=code):
                self.answer(unconfirmed(TAG), code)
                result = self.run_script()
                self.assert_result(1, "", result)
                self.assertIn(f"rstack {PREVIOUS} refuses {TAG}", result.stdout)
                self.assertIn(unconfirmed(TAG), result.stdout)
                self.assertIn("release/OPERATIONS.md", result.stdout)
                self.assertNotIn("--failed", result.stdout)

    def test_a_reason_excuses_only_the_publisher_check(self) -> None:
        for text in (unconfirmed(TAG), other_job(TAG)):
            with self.subTest(text=text):
                self.answer(text, 3)
                result = self.run_script(reason=REASON)
                self.assert_result(0, "refused", result)
                self.assertIn(f"::warning title=rstack {PREVIOUS} refuses {TAG}", result.stdout)
                self.assertIn(REASON, result.stdout)
        for text, code in (
            ("rstack: release asset checksum mismatch: a file", 3),
            ("rstack: This server's clock says 2026-01-01", 3),
            (unconfirmed(PREVIOUS), 3),
            (unconfirmed(TAG), 1),
            (unconfirmed(TAG), 101),
        ):
            with self.subTest(text=text, code=code):
                self.answer(text, code)
                result = self.run_script(reason=REASON)
                self.assert_result(1, "", result)
                self.assertIn("The announced reason does not excuse this", result.stdout)

    def test_the_words_of_a_refusal_are_the_ones_of_rstack(self) -> None:
        source = SCRIPT.parents[2] / "crates/registry-rstack/src/publisher.rs"
        words = source.read_text(encoding="utf-8")
        script = SCRIPT.read_text(encoding="utf-8")
        for text in ("cannot confirm who published ", " is signed, but not by the job"):
            self.assertIn(text, words)
            self.assertIn(text, script)

    def test_an_announcement_that_does_not_happen_is_named(self) -> None:
        result = self.run_script(reason=REASON)
        self.assert_result(0, "accepted", result)
        self.assertIn(f"rstack {PREVIOUS} accepts {TAG}", result.stdout)
        self.assertIn("::warning", result.stdout)
        self.assertIn("publisher_check_break", result.stdout)

    def test_a_stopped_installer_of_the_previous_release_is_a_refusal(self) -> None:
        self.stop_installer(PREVIOUS)
        result = self.run_script()
        self.assert_result(1, "", result)
        self.assertIn(f"::error title=The installer of {PREVIOUS} stops::", result.stdout)
        self.assertIn("release/OPERATIONS.md", result.stdout)
        result = self.run_script(reason=REASON)
        self.assert_result(0, "refused", result)
        self.assertIn(f"::warning title=The installer of {PREVIOUS} stops::", result.stdout)

    def test_a_repair_can_follow_a_release_that_refuses_everything(self) -> None:
        repair = "v0.63.1"
        for path in self.signed.iterdir():
            path.unlink()
        self.write_release(self.signed, repair)
        self.releases([release(repair, draft=True), release("v0.63.0"), release("v0.62.0")])
        self.publish_release("v0.62.0")
        self.publish_release("v0.63.0")
        self.stop_installer("v0.63.0")
        self.doctor(repair)
        self.answer(unconfirmed(repair), 3)
        self.assert_result(1, "", self.run_script(tag=repair))
        result = self.run_script(tag=repair, reason="v0.63.0 refuses every release.")
        self.assert_result(0, "refused", result)
        self.assertEqual([], [line for line in self.log("installer") if "v0.62.0" in line])

    def test_a_short_failure_of_github_is_tried_again(self) -> None:
        for key in ("list", PREVIOUS, "cosign"):
            self.break_github(key, 2)
        result = self.run_script()
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

    def test_a_failure_of_github_is_no_refusal(self) -> None:
        for key in ("list", PREVIOUS, "cosign"):
            with self.subTest(key=key):
                self.break_github(key, 3)
                # A reason excuses nothing here, because nobody has asked yet.
                self.assert_outside(self.run_script(reason=REASON))

    def test_an_empty_release_list_is_a_failure_of_github(self) -> None:
        self.releases([release(TAG, draft=True)])
        self.assert_outside(self.run_script())

    def test_an_unconfirmed_previous_release_is_not_started(self) -> None:
        (self.root / "refuse-previous").touch()
        result = self.run_script(reason=REASON)
        self.assert_result(1, "", result)
        self.assert_not_started(PREVIOUS)
        self.assertIn(f"cosign does not confirm the signature of {PREVIOUS}", result.stdout)
        # The text names both causes, and the file to renew.
        self.assertIn("published files changed", result.stdout)
        self.assertIn("crates/registry-rstack/sigstore/ is too old", result.stdout)
        self.assertNotIn("--failed", result.stdout)

    def test_a_changed_previous_file_is_not_started(self) -> None:
        directory = self.root / "published" / PREVIOUS
        for name in sorted(path.name for path in directory.iterdir()):
            if "SHA256SUMS" in name:
                continue
            with self.subTest(name=name):
                good = (directory / name).read_bytes()
                (directory / name).write_bytes(good + b"#")
                self.assert_result(1, "", self.run_script(reason=REASON))
                (directory / name).write_bytes(good)
                self.write_list(directory, without=name)
                self.assert_result(1, "", self.run_script(reason=REASON))
                self.write_list(directory)
                self.assert_not_started(PREVIOUS)

    def test_another_cosign_is_not_started(self) -> None:
        result = self.run_script(COSIGN_LINUX_AMD64_SHA256="0" * 64)
        self.assert_result(1, "", result)
        self.assert_not_started(TAG)
        self.assert_not_started(PREVIOUS)
        self.assertEqual([], self.log("cosign"))

    def test_the_text_names_a_heading_that_exists(self) -> None:
        operations = (SCRIPT.parents[1] / "OPERATIONS.md").read_text(encoding="utf-8")
        heading = "The check of the previous rstack fails"
        self.assertIn(f'"{heading}"', SCRIPT.read_text(encoding="utf-8"))
        self.assertIn(f"\n### {heading}\n", operations)


if __name__ == "__main__":
    unittest.main()
