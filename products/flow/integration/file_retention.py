# SPDX-License-Identifier: Apache-2.0
"""Exercise expiry and removal using native local owners and a disposable S3 bucket."""
import argparse
import importlib.util
import os
from pathlib import Path
import tempfile
from xml.etree import ElementTree as ET

from permit_expiry import shift
from projects import PRODUCTS


def object_count(body):
    root = ET.fromstring(body)
    rows = root.findall("{*}Contents")
    if (root.tag.rsplit("}", 1)[-1] != "ListBucketResult"
            or root.findtext("{*}IsTruncated") != "false"
            or root.findtext("{*}KeyCount") != str(len(rows))):
        raise ValueError("Incomplete object listing")
    return len(rows)


def require_versions(actual, expected):
    if actual != expected:
        raise ValueError("The custodian has not confirmed the exact expected versions")


def exercise(binaries, clock):
    spec = importlib.util.spec_from_file_location("signed", PRODUCTS / "casework/scripts/signed-file-journey.py")
    signed = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(signed)
    base = signed.base

    class Retention(signed.SignedJourney):
        def bucket(self):
            body = base.run("curl", "--fail", "--silent", "--show-error", "--config",
                            self.work / "curl.config", "--aws-sigv4", "aws:amz:us-east-1:s3",
                            f"{self.objects}/reports?list-type=2")
            return object_count(body)

        def after_settlement(self, outcome, obsolete, retained, status, direct):
            selected = [obsolete, *retained]

            def expected(old, current):
                return {item["versionId"]: old if item == obsolete else current for item in selected}

            def actual():
                return {item["versionId"]: status(item) for item in selected}

            require_versions(actual(), expected("erasure-pending", "ready"))
            assert self.bucket() == 4
            base.step("found the replaced draft and three signed versions in the private test bucket")
            shift(self.database_time, 2 * 86400)
            base.eventually("draft erasure", lambda: status(obsolete) == "erased", 105)
            require_versions(actual(), expected("erased", "ready"))
            assert self.bucket() == 3
            direct(obsolete).expect(409)
            base.step("confirmed removal of just the draft after grace")
            # Stop the custodian during the accelerated maintenance pass.
            # All user-facing interactions use ordinary service clocks.
            self.documents.kill()
            self.casework.kill()
            self.casework.start(env=dict(os.environ, LD_PRELOAD=str(clock), FAKETIME="+91d",
                                         FAKETIME_DONT_FAKE_MONOTONIC="1", FAKETIME_DONT_FAKE_STAT="1"))
            base.eventually("all three retained versions queued for removal",
                            lambda: self.waiting_removals() == 3, 110)
            self.casework.kill()
            self.documents.start()
            self.casework.start()
            assert self.as_("requester", "GET", outcome).expect(410).body == b""
            for item in retained:
                self.as_("requester", "GET", outcome + "/file",
                         headers={"registry-review-file-version": item["versionId"]}).expect(410)
            base.eventually("three retained versions released", lambda: self.waiting_removals() == 0, 100)
            require_versions(actual(), expected("erased", "erasure-pending"))
            for item in retained:
                direct(item).expect(409)
            assert self.bucket() == 3
            base.step("retention expired, Casework refused all versions and Documents stopped release")
            shift(self.database_time, 4 * 86400)
            base.eventually("retained version erasure", lambda: actual() == expected("erased", "erased"), 105)
            assert self.bucket() == 0
            base.step("all four versions erased and the complete object listing is empty")

    with tempfile.TemporaryDirectory(prefix="signed-retention-") as directory:
        journey = Retention(Path(directory).resolve())
        journey.database_time = journey.work / "database-time"
        shift(journey.database_time, 0)
        if not journey.native:
            raise ValueError("Select native PostgreSQL for this disposable test")
        try:
            journey.infrastructure(postgres_env=dict(
                os.environ, LD_PRELOAD=str(clock), FAKETIME_TIMESTAMP_FILE=str(journey.database_time),
                FAKETIME_NO_CACHE="1", FAKETIME_DONT_FAKE_MONOTONIC="1", FAKETIME_DONT_FAKE_STAT="1"))
            journey.configure()
            journey.install(binaries)
            journey.staff()
            journey.walk()
        finally:
            journey.close()


def main():
    if not __debug__:
        raise RuntimeError("Enable test assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--postgres-bin-dir", required=True, type=Path)
    parser.add_argument("--expiry-clock", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["CASEWORK_JOURNEY_POSTGRES_BIN"] = str(args.postgres_bin_dir.resolve(strict=True))
    binaries = {name: (args.bin_dir / name).resolve(strict=True)
                for name in ("caseworkctl", "casework", "documentsctl", "documents")}
    exercise(binaries, args.expiry_clock.resolve(strict=True))


if __name__ == "__main__":
    main()
