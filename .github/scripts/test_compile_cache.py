#!/usr/bin/env python3
"""Tests of the compile cache: its actions, its fill script and its place in CI."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest

import yaml

import compile_cache


REPOSITORY = Path(__file__).resolve().parents[2]
ACTIONS = REPOSITORY / ".github/actions"
WORKFLOWS = REPOSITORY / ".github/workflows"
START = "./.github/actions/compile-cache"
FINISH = "./.github/actions/compile-cache-finish"


def name_of(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


def put(root: Path, label: str, content: bytes = b"x") -> str:
    name = name_of(label)
    path = compile_cache.object_path(root, name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return name


class Fill(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.objects = self.root / "objects"

    def test_a_job_hands_over_what_it_used_and_the_bytes_of_what_it_wrote(self) -> None:
        old, hit = put(self.objects, "unused"), put(self.objects, "hit")
        for name in (old, hit):
            os.utime(compile_cache.object_path(self.objects, name), (1_000, 1_000))
        started = self.root / "started"
        started.touch()
        time.sleep(0.02)
        os.utime(compile_cache.object_path(self.objects, hit))
        new = put(self.objects, "new", b"fresh")
        (self.objects / "a").mkdir(exist_ok=True)
        (self.objects / "a/.sccachetmpXYZ").write_bytes(b"partial")

        used, written = compile_cache.export(self.objects, started, [old, hit], self.root / "out")

        self.assertEqual((2, 1), (used, written))
        self.assertEqual({hit, new}, {
            line.split()[0] for line in (self.root / "out/uses.txt").read_text().splitlines()
        })
        with tarfile.open(self.root / "out/objects.tar") as archive:
            self.assertEqual([new], archive.getnames())

    def merge(self, jobs: dict[str, dict[str, bytes]], budget: int, complete: bool = True) -> tuple[bool, list[str]]:
        """Merge jobs given as label: content. Each job's archive holds everything it used."""
        uses = {job: {name_of(k): len(v) for k, v in held.items()} for job, held in jobs.items()}

        def download(job: str, directory: Path) -> Path:
            self.downloads.append(job)
            archive = directory / "objects.tar"
            with tarfile.open(archive, "w") as tar:
                for label, content in jobs[job].items():
                    source = directory / name_of(label)
                    source.write_bytes(content)
                    tar.add(source, arcname=source.name)
            return archive

        self.downloads: list[str] = []
        summary: list[str] = []
        return compile_cache.merge(uses, self.objects, budget, complete, download, summary), summary

    def held(self) -> set[str]:
        return set(compile_cache.objects_in(self.objects))

    def test_the_first_full_run_builds_the_cache_from_nothing(self) -> None:
        save, _ = self.merge({"a": {"x": b"11", "y": b"22"}, "b": {"x": b"11"}}, budget=100)
        self.assertTrue(save)
        self.assertEqual({name_of("x"), name_of("y")}, self.held())
        self.assertEqual(["a"], self.downloads)

    def test_the_budget_keeps_the_crates_most_jobs_use(self) -> None:
        jobs = {"a": {"common": b"1111", "rare": b"2222"}, "b": {"common": b"1111"}}
        self.assertTrue(self.merge(jobs, budget=5)[0])
        self.assertEqual({name_of("common")}, self.held())

    def test_an_unchanged_main_downloads_and_saves_nothing(self) -> None:
        jobs = {"a": {"x": b"11", "y": b"22"}, "b": {"x": b"11", "z": b"33"}}
        self.merge(jobs, budget=4)
        before = self.held()
        save, _ = self.merge(jobs, budget=4)
        self.assertFalse(save)
        self.assertEqual([], self.downloads)
        self.assertEqual(before, self.held())

    def test_an_unused_crate_leaves_only_after_a_complete_run(self) -> None:
        put(self.objects, "stale")
        self.merge({"a": {"x": b"1"}}, budget=100, complete=False)
        self.assertEqual({name_of("stale"), name_of("x")}, self.held())
        self.merge({"a": {"x": b"1"}}, budget=100, complete=True)
        self.assertEqual({name_of("x")}, self.held())

    def test_a_blob_that_lacks_its_objects_is_not_published(self) -> None:
        # The merge job got no cache although the other jobs did.
        uses = {"a": {name_of(str(i)): 1 for i in range(10)}}
        self.assertFalse(compile_cache.merge(uses, self.objects, 100, True, lambda *_: None, []))

    def test_no_reports_keep_the_published_cache(self) -> None:
        put(self.objects, "kept")
        self.assertFalse(self.merge({}, budget=100)[0])
        self.assertEqual({name_of("kept")}, self.held())

    def test_an_archive_writes_only_the_objects_asked_for(self) -> None:
        archive = self.root / "objects.tar"
        (self.root / "evil").write_bytes(b"evil")
        with tarfile.open(archive, "w") as tar:
            tar.add(self.root / "evil", arcname="../escaped")
            tar.add(self.root / "evil", arcname=name_of("x"))
        missing = {name_of("x")}
        compile_cache.take(archive, missing, self.objects)
        self.assertEqual({name_of("x")}, self.held())
        self.assertFalse((self.root / "escaped").exists())
        with self.assertRaises(ValueError):
            compile_cache.object_path(self.objects, "../../x")


class Start(unittest.TestCase):
    """start.sh and the wrapper it writes, with a stand-in for the pinned binary."""

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.home = self.root / "home"
        self.binary = self.home / ".cache/registry-compile-cache/bin/sccache"
        self.wrapper = self.root / "temp/compile-cache/sccache"
        self.log = self.root / "log"
        (self.root / "temp").mkdir()
        (self.root / "env").touch()
        self.compiler = self.root / "rustc"
        self.compiler.write_text(f'#!/bin/sh\necho "direct $*" >> {self.log}\nexit "${{RUSTC_EXIT:-0}}"\n')
        self.compiler.chmod(0o755)
        self.action = self.root / "action"
        self.action.mkdir()

    def start(self, binary: str | None, fill: str = "false") -> str:
        script = (ACTIONS / "compile-cache/start.sh").read_text(encoding="utf-8")
        if binary is not None:
            self.binary.parent.mkdir(parents=True)
            self.binary.write_text(binary)
            self.binary.chmod(0o755)
            digest = hashlib.sha256(binary.encode()).hexdigest()
            script = re.sub(r"(?m)^binary_sha256=.*$", f"binary_sha256={digest}", script)
        (self.action / "start.sh").write_text(script)
        for name in ("rustc-wrapper.sh", "build-script.sh"):
            (self.action / name).write_text((ACTIONS / "compile-cache" / name).read_text())
        result = subprocess.run(
            ["bash", str(self.action / "start.sh")],
            env={
                "PATH": os.environ["PATH"], "HOME": str(self.home), "RUNNER_TEMP": str(self.root / "temp"),
                "GITHUB_ENV": str(self.root / "env"), "GITHUB_ACTION_PATH": str(self.action),
                "COMPILE_CACHE_FILL": fill,
            },
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        return result.stdout

    def fake(self, exit_code: int = 0) -> str:
        return (
            "#!/bin/sh\ncase $1 in --*) exit 0 ;; esac\n"
            f'echo "cached $* target=${{CARGO_TARGET_DIR-unset}} name=$CARGO_PKG_NAME dir=$SCCACHE_DIR" >> {self.log}\n'
            f"exit {exit_code}\n"
        )

    def compile(self, directory: str, **env: str) -> tuple[int, list[str]]:
        cwd = self.root / directory
        cwd.mkdir(parents=True)
        self.log.unlink(missing_ok=True)
        result = subprocess.run(
            [str(self.wrapper), str(self.compiler), "--crate-name", "x"], cwd=cwd,
            env={"PATH": os.environ["PATH"], "CARGO_TARGET_DIR": "/t", "CARGO_PKG_NAME": "x", **env}, check=False,
        )
        return result.returncode, self.log.read_text().splitlines()

    CRATE = "cargo/registry/src/index.crates.io-1949cf8c6b5b557f/serde-1.0.0"

    def test_without_a_published_cache_the_job_is_a_plain_build(self) -> None:
        self.assertIn("compiles every crate itself", self.start(None))
        self.assertEqual("", (self.root / "env").read_text())

    def test_a_binary_that_is_not_the_pinned_one_never_runs(self) -> None:
        self.binary.parent.mkdir(parents=True)
        self.binary.write_text(f"#!/bin/sh\ntouch {self.log}\n")
        self.binary.chmod(0o755)
        self.assertIn("compiles every crate itself", self.start(None))
        self.assertEqual("", (self.root / "env").read_text())
        self.assertFalse(self.log.exists())

    def test_a_server_that_does_not_start_leaves_a_plain_build(self) -> None:
        self.assertIn("did not start", self.start("#!/bin/sh\nexit 2\n"))
        self.assertEqual("", (self.root / "env").read_text())

    def test_only_downloaded_crates_use_the_cache(self) -> None:
        self.start(self.fake())
        self.assertIn(f"RUSTC_WRAPPER={self.wrapper}\n", (self.root / "env").read_text())
        for own in ("work/registry-stack", "work/registry-stack/crates/registry-evidence"):
            self.assertEqual((0, ["direct --crate-name x"]), self.compile(own))
        code, lines = self.compile(self.CRATE)
        self.assertEqual(0, code)
        self.assertEqual(1, len(lines))
        self.assertTrue(lines[0].startswith(f"cached {self.compiler} --crate-name x"), lines)
        # A step's own target directory would split the key; the crate's identity must stay in it.
        self.assertIn("target=unset name=x", lines[0])
        self.assertIn(f"dir={self.binary.parents[1] / 'objects'}", lines[0])

    def test_the_compiler_and_a_build_script_get_every_variable_cargo_sets(self) -> None:
        # Cargo names the binaries of a package in variables with hyphens. dash,
        # the sh of the runners, drops those, so no stand-in here may use it.
        name = "CARGO_BIN_EXE_breg-mcp"
        report = (
            f"#!{sys.executable}\nimport os, sys\n"
            "if sys.argv[1:2] not in (['--start-server'], ['--show-stats']):\n"
            f"    open({str(self.log)!r}, 'a').write(os.environ.get({name!r}, 'dropped') + '\\n')\n"
        )
        self.start(report)
        self.compiler.write_text(report)
        for directory in ("work/registry-stack", self.CRATE):
            with self.subTest(directory=directory):
                self.assertEqual((0, ["/bin"]), self.compile(directory, **{name: "/bin"}))
        script = self.build_script("pg_query", "")
        self.assertIn("compile-cache-printed", script.read_text())
        script.with_name(f"{script.name}.real").write_text(report)
        self.log.unlink()
        self.assertEqual(0, self.run_build_script(script, **{name: "/bin"})[0])
        self.assertEqual("/bin\n", self.log.read_text())

    def build_script(self, crate: str, body: str) -> Path:
        """Have the wrapper compile the build script of a crate, and return the program Cargo would run."""
        out = Path(tempfile.mkdtemp(dir=self.root))
        source = self.root / "build.sh"
        source.write_text(f"#!/bin/sh\n{body}\n")
        self.compiler.write_text(
            f'#!/bin/sh\necho compiled >> {self.log}\ncp {source} "{out}/build_script_main-1"\n'
            f'chmod 755 "{out}/build_script_main-1"\n'
        )
        cwd = self.root / self.CRATE
        cwd.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [str(self.wrapper), str(self.compiler), "--crate-name", "build_script_main", "--crate-type", "bin",
             "-C", "extra-filename=-1", "--out-dir", str(out)],
            cwd=cwd, env={"PATH": os.environ["PATH"], "CARGO_PKG_NAME": crate}, check=True,
        )
        return out / "build_script_main-1"

    def run_build_script(self, script: Path, **env: str) -> tuple[int, str, list[str]]:
        """Run it into an empty OUT_DIR. Return its exit, its output and the files it left."""
        out = self.root / "out"
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir()
        result = subprocess.run(
            [str(script)], env={"PATH": os.environ["PATH"], "OUT_DIR": str(out), "OPT_LEVEL": "0", **env},
            capture_output=True, text=True, check=False,
        )
        return result.returncode, result.stdout, sorted(p.name for p in out.iterdir() if not p.name.startswith("."))

    BUILD = 'echo ran >> "$LOG"\necho cargo:rustc-link-lib=static=c\necho "$CFLAGS" > "$OUT_DIR/libc.a"\ntouch "$OUT_DIR/x.o"'

    def runs(self) -> int:
        return self.log.read_text().count("ran")

    def test_a_large_c_library_is_built_once_for_the_same_inputs(self) -> None:
        self.start(self.fake())
        script = self.build_script("aws-lc-fips-sys", self.BUILD)
        env = {"LOG": str(self.log)}
        first = self.run_build_script(script, **env)
        self.assertEqual((0, "cargo:rustc-link-lib=static=c\n", ["libc.a", "x.o"]), first)
        # Object files are only on the way to the library, so they are not stored.
        self.assertEqual((0, first[1], ["libc.a"]), self.run_build_script(script, **env))
        self.assertEqual(1, self.runs())
        # The entry travels to other jobs like any other object.
        self.assertEqual(1, len(compile_cache.objects_in(self.binary.parents[1] / "objects")))
        for change in ({"CFLAGS": "-O3"}, {"OPT_LEVEL": "3"}, {"CARGO_FEATURE_FIPS": "1"}, {"AWS_LC_FIPS_SYS_CC": "clang"}):
            before = self.runs()
            self.run_build_script(script, **env, **change)
            self.assertEqual(before + 1, self.runs(), change)
        # A job's own identity is not an input.
        before = self.runs()
        self.run_build_script(script, **env, GITHUB_RUN_ID="2", CARGO_MAKEFLAGS="--jobserver-auth=3,4", HOSTNAME="b")
        self.assertEqual(before, self.runs())

    def test_a_failing_c_build_fails_and_is_not_stored(self) -> None:
        self.start(self.fake())
        script = self.build_script("aws-lc-sys", 'echo ran >> "$LOG"; echo why; exit 7')
        for expected in (1, 2):
            code, output, _ = self.run_build_script(script, LOG=str(self.log))
            self.assertEqual((7, "why\n", expected), (code, output, self.runs()))

    def test_a_damaged_entry_is_built_again(self) -> None:
        self.start(self.fake())
        script = self.build_script("pg_query", self.BUILD)
        self.run_build_script(script, LOG=str(self.log))
        (entry,) = compile_cache.objects_in(self.binary.parents[1] / "objects").values()
        entry.write_bytes(entry.read_bytes()[:20])
        self.assertEqual(0, self.run_build_script(script, LOG=str(self.log))[0])
        self.assertEqual(2, self.runs())

    def test_every_other_build_script_stays_what_rustc_wrote(self) -> None:
        self.start("#!/bin/sh\ncase $1 in --*) exit 0 ;; esac\nexec \"$@\"\n")
        script = self.build_script("libc", self.BUILD)
        self.assertEqual(f"#!/bin/sh\n{self.BUILD}\n", script.read_text())

    def test_the_cache_failing_compiles_and_a_compiler_failing_fails(self) -> None:
        self.start(self.fake(exit_code=2))
        code, lines = self.compile(self.CRATE)
        self.assertEqual((0, 2), (code, len(lines)))
        self.assertEqual("direct --crate-name x", lines[1])

    def test_a_compiler_error_is_reported_once(self) -> None:
        self.start(self.fake(exit_code=1))
        code, lines = self.compile(self.CRATE)
        self.assertEqual((1, 1), (code, len(lines)))


class Workflow(unittest.TestCase):
    # These restore the Cargo registry and compile next to nothing.
    WITHOUT = {"platform-hygiene", "rust-policy", "messaging-contracts"}
    # These build in their own way: coverage flags, fuzz sanitizers, release recipes,
    # or a cached target directory.
    NEVER = {
        "platform-quality", "platform-coverage", "platform-fuzz", "evidence-fuzz", "release-linux-node-clients",
    }

    @classmethod
    def setUpClass(cls) -> None:
        cls.jobs = yaml.safe_load((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))["jobs"]
        cls.merge_job = cls.jobs["compile-cache"]
        cls.users = {
            name for name, job in cls.jobs.items()
            if name != "compile-cache" and any(step.get("uses") == START for step in job.get("steps", ()))
        }

    def test_every_job_that_shares_the_cargo_registry_also_shares_its_crates(self) -> None:
        shared = {
            name for name, job in self.jobs.items()
            if any(step.get("with", {}).get("shared-key") == "workspace-registry" for step in job.get("steps", ()))
        }
        self.assertEqual(shared - self.WITHOUT, self.users - {"typescript-clients"})
        self.assertFalse(self.users & self.NEVER)

    def test_each_job_starts_the_cache_before_cargo_and_reports_last(self) -> None:
        for name in sorted(self.users):
            with self.subTest(job=name):
                steps = self.jobs[name]["steps"]
                uses = [step.get("uses", "") for step in steps]
                self.assertEqual(1, uses.count(START))
                start = uses.index(START)
                self.assertNotIn("if", steps[start])
                self.assertFalse([
                    step["name"] for step in steps[:start] if re.search(r"\bcargo (build|test|check|clippy|run)", step.get("run", ""))
                ])
                cargo = [i for i, use in enumerate(uses) if use.startswith("Swatinem/rust-cache@")]
                self.assertTrue(all(i < start for i in cargo))
                self.assertEqual({"name": "Compile cache report", "if": "always()", "uses": FINISH,
                                  "with": {"index": "${{ strategy.job-index }}"}}, steps[-1])

    def test_one_job_on_main_fills_the_cache_from_every_user(self) -> None:
        self.assertEqual(self.users, set(self.merge_job["needs"]))
        condition = " ".join(self.merge_job["if"].split())
        self.assertEqual(
            "always() && github.ref == 'refs/heads/main' && (github.event_name == 'schedule' ||"
            " (github.event_name == 'workflow_dispatch' && github.event.inputs.full == 'true'))",
            condition,
        )
        action = yaml.safe_load((ACTIONS / "compile-cache/action.yml").read_text(encoding="utf-8"))
        fill = " ".join(action["runs"]["steps"][1]["env"]["COMPILE_CACHE_FILL"].split())
        self.assertEqual("${{ " + condition.removeprefix("always() && ") + " }}", fill)
        self.assertEqual({"actions": "read", "contents": "read"}, self.merge_job["permissions"])
        for verdict in ("ci-result", "rust-result"):
            self.assertNotIn("compile-cache", self.jobs[verdict]["needs"])

    def test_the_reader_finds_what_the_writer_saves(self) -> None:
        action = yaml.safe_load((ACTIONS / "compile-cache/action.yml").read_text(encoding="utf-8"))
        restore, save = action["runs"]["steps"][0], self.merge_job["steps"][-1]
        self.assertEqual("steps.merge.outputs.save == 'true'", save["if"])
        self.assertEqual(restore["with"]["path"], save["with"]["path"])
        self.assertTrue(save["with"]["key"].startswith(restore["with"]["restore-keys"]))
        self.assertEqual(restore["with"]["key"], restore["with"]["restore-keys"])
        self.assertIn("rust-toolchain.toml", restore["with"]["key"])
        pin = lambda use: use.split("@")[1]
        self.assertEqual(pin(restore["uses"]), pin(save["uses"]))

    def test_nothing_else_writes_or_reads_the_cache(self) -> None:
        for path in sorted(WORKFLOWS.glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            if path.name != "ci.yml":
                self.assertNotIn("compile-cache", text, path.name)
        writers = [
            (name, step["uses"]) for name, job in self.jobs.items() for step in job.get("steps", ())
            if step.get("uses", "").startswith("actions/cache")
        ]
        self.assertEqual(["compile-cache"], [name for name, _ in writers])
        for path in ACTIONS.glob("compile-cache*/action.yml"):
            uses = re.findall(r"uses: (\S+)", path.read_text(encoding="utf-8"))
            self.assertFalse([use for use in uses if use.startswith("actions/cache") and "/restore@" not in use])

    def test_a_problem_with_the_cache_never_fails_the_job(self) -> None:
        for name in ("compile-cache", "compile-cache-finish"):
            for step in yaml.safe_load((ACTIONS / name / "action.yml").read_text(encoding="utf-8"))["runs"]["steps"]:
                self.assertIs(True, step["continue-on-error"], step["name"])


if __name__ == "__main__":
    unittest.main()
