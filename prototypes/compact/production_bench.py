# SPDX-License-Identifier: Apache-2.0
"""Run the benchmark on five products in production posture.

The products use verified TLS to PostgreSQL, and Evidence reads a synthetic
HTTPS register and signs through a test Transit service. Run it only in an
isolated test network, because the register listens on the address you name.
"""

import argparse
import tempfile
from contextlib import contextmanager
from pathlib import Path

import production_probe as evidence
from bench import PRODUCTS, arguments, launches, run, servers
from production_compact import fixtures


@contextmanager
def environment(bins, products, *, source_ip, seed_layout="standalone"):
    if set(products) != set(PRODUCTS):
        raise ValueError("The production benchmark runs all five products")
    limits = {"requestsPerPrincipalPerMinute": 60000, "burstPerPrincipal": 5000}
    with (
        evidence.activated(
            bins, Path(tempfile.gettempdir()), source_ip, rate_limits=limits
        ) as inputs,
        evidence.transit(inputs[0]),
        fixtures(*inputs) as (prepared, database),
    ):
        # Seed the durable state once, as the development benchmark does.
        with servers(launches(bins, prepared, seed_layout), prepared):
            for fixture in prepared.values():
                fixture.verify()
        yield prepared, database


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--isolated-source-ip", required=True)
    options = arguments(parser)
    run(
        options,
        lambda *inputs, **settings: environment(
            *inputs, source_ip=options.isolated_source_ip, **settings
        ),
    )
