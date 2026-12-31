# SPDX-License-Identifier: Apache-2.0
"""Polling and JSON checks shared by the disposable local services."""
import time


def wait_for(predicate, seconds=10):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        result = predicate()
        if result:
            return result
        time.sleep(0.05)
    raise TimeoutError("expected fixture state did not arrive")


def unique_fields(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate field")
    return dict(pairs)
