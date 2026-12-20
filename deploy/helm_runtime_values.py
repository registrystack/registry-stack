#!/usr/bin/env python3
"""Emit the optional serving-image selection for an API-only Helm installation."""

import argparse
import json
from pathlib import Path

from helm_service_bundle import BundleError, runtime_selection, service_plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service", type=Path, required=True, help="Authored service.yaml.")
    parser.add_argument("--service-runtime-image", required=True, help="Verified registry/repository@sha256:...")
    parser.add_argument("--workspace-root", type=Path, help="Allow sibling projects inside this directory.")
    parser.add_argument("--rstack-bin", default="rstack")
    args = parser.parse_args()
    try:
        plan = service_plan(args)
        if plan.get("functions") or plan.get("ui") or plan.get("session"):
            raise BundleError("Use helm_service_bundle.py to check the application, Functions and Session together.")
        selection = runtime_selection(plan, args.service_runtime_image)
    except (BundleError, OSError, KeyError, AttributeError, TypeError, UnicodeError) as error:
        parser.exit(1, f"Helm service runtime: {error}\n")
    # Never turn on serving or change operation flags while selecting an image.
    values = {product: {"enabled": True} for product in selection["products"]}
    print(json.dumps({"serviceRuntime": selection, **values}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
