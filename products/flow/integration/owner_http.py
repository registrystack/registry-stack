# SPDX-License-Identifier: Apache-2.0
"""Loopback owner request paths and content digests shared by probes and relays."""

import hashlib
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit


def loopback(origin):
    address = urlsplit(origin)
    if (address.scheme != "http" or address.hostname != "127.0.0.1" or not address.port
            or address.username or address.password or address.fragment):
        raise ValueError("expected a disposable loopback HTTP listener")
    return address


def request_target(target):
    """Build an origin-form target for the fixture's separately selected loopback listener."""
    route, separator, query = target.partition("?")
    if not route.startswith("/") or "#" in target or any(ord(char) < 32 for char in target):
        raise ValueError("unexpected path")
    segments = [] if route == "/" else route[1:].split("/")
    encoded = []
    for segment in segments:
        part = unquote(segment, errors="strict")
        if part in ("", ".", "..") or "/" in part or "\\" in part:
            raise ValueError("unexpected path segment")
        # A colon is part of the batch route, e.g. /v1/records/slots:get.
        encoded.append(quote(part, safe=":"))
    local = "/" + "/".join(encoded)
    if separator:
        pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=True, errors="strict")
        local += "?" + urlencode(pairs)
    return local


def owner_route(target):
    """Relays match and forward the same local owner route, including the query."""
    try:
        local = request_target(target)
    except ValueError:
        return None
    return urlsplit(local) if local.startswith("/v1/") else None


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()
