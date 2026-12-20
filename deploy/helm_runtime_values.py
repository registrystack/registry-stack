#!/usr/bin/env python3
"""Enable the products in service.yaml for an API-only Helm installation."""

import argparse
import json
from pathlib import Path

from helm_service_bundle import BundleError, RUNTIME_PRODUCTS, declared_products, runtime_selection, service_plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service", type=Path, required=True, help="Authored service.yaml.")
    parser.add_argument("--service-runtime-image", help="Verified registry/repository@sha256:... (default: native images).")
    parser.add_argument("--workspace-root", type=Path, help="Allow sibling projects inside this directory.")
    parser.add_argument("--rstack-bin", default="rstack")
    args = parser.parse_args()
    try:
        plan = service_plan(args)
        if plan.get("functions") or plan.get("ui") or plan.get("session"):
            raise BundleError("Use helm_service_bundle.py to check the application, Functions and Session together.")
        products = declared_products(plan)
        if unsupported := products - RUNTIME_PRODUCTS:
            raise BundleError(f"The service runtime cannot serve {min(unsupported)}.")
        # Keep the same workloads on rollback. The base values own serving and operations.
        values = {product: {"enabled": True} for product in products}
        if args.service_runtime_image is not None:
            values["serviceRuntime"] = runtime_selection(
                products, plan["deploymentDeclarationDigest"], args.service_runtime_image,
            )
    except (BundleError, OSError, KeyError, AttributeError, TypeError, UnicodeError) as error:
        parser.exit(1, f"Helm service runtime: {error}\n")
    print(json.dumps(values, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
