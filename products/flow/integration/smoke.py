# SPDX-License-Identifier: Apache-2.0
"""Start a real service group and read each live owner endpoint with an explicit role."""

import argparse
import os
from pathlib import Path

from services import STACK, launch


def smoke(variant, args):
    with launch(variant, args.bin_dir, args.postgres_bin_dir) as service:
        expected = {
            "move": {"breg"},
            "submission": {"breg"},
            "certificate": {"casework"},
            "documents": {"casework", "documents", "notifications", "document-generation"},
            "permits": {"casework", "breg"},
            "offices": {"breg", "casework", "documents", "notifications", "document-generation"},
        }
        assert set(service.origins) == expected[variant]
        for name in sorted(service.origins):
            service.request(name, "/ready")
            print(f"{name} ready", flush=True)
        if "casework" in service.origins:
            service.request("casework", "/v1/review-policies", "staff")
            service.request("casework", "/v1/review-policies", expected=(401,))
            if args.reviews or variant == "certificate":
                from reviews import exercise as review
                review(service)
        if "documents" in service.origins:
            service.request("documents", "/v1/document-policies", "documents-reader")
            service.request("document-generation", "/v1/document-types", "document-generation-reader")
            service.request("notifications", "/v1/messages", method="POST", body={}, expected=(401,))
            service.request("documents", "/v1/document-policies", "document-generation-reader", expected=(401,))
            if args.delivery:
                from delivery import exercise
                exercise(service)
        if "breg" in service.origins:
            if variant == "submission":
                from submission import exercise
                exercise(service)
            elif variant == "move":
                from move import exercise
                exercise(service)
            else:
                service.request("breg", "/v1/records/permits?accessProfile=inspector", "inspector")
                from permits import exercise
                exercise(service, cross_office=variant == "offices")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("variant", choices=["certificate", "submission", "move", "documents", "permits", "offices"])
    parser.add_argument("--bin-dir", type=Path, default=STACK / "target/debug")
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    parser.add_argument("--delivery", action="store_true", help="Probe delivery owner APIs and SMS inbox")
    parser.add_argument("--reviews", action="store_true", help="Probe certificate decisions in Casework")
    args = parser.parse_args()
    if args.reviews and args.variant != "documents":
        parser.error("--reviews requires documents")
    if args.delivery and args.variant != "documents":
        parser.error("--delivery uses the certificate fixture and requires documents")
    smoke(args.variant, args)
    print("Owner startup, access and teardown passed")
