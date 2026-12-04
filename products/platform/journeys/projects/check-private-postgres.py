"""Check both BReg child URL references without reporting credential values."""

import json
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import yaml


def check(config_path, address):
    config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    database = config["database"]
    if database["transport"] != "private-network-plaintext":
        raise ValueError("unexpected PostgreSQL transport")
    root = Path(config["secretProviders"]["file"]["root"]).resolve(strict=True)
    for role in ("runtime", "migration"):
        prefix, name = database[role + "UrlRef"].rsplit("/", 1)
        if prefix != "secret:file" or not name:
            raise ValueError("expected a local file reference for each database role")
        secret = (root / name).resolve(strict=True)
        if secret.parent != root:
            raise ValueError("database URL file must be inside the run's secret directory")
        url = urlsplit(secret.read_text(encoding="utf-8").strip())
        if url.hostname != address or url.port != 5432 or parse_qs(url.query) != {"sslmode": ["disable"]}:
            raise ValueError("database role did not pin the expected private endpoint and transport")


if __name__ == "__main__":
    try:
        check(Path(sys.argv[1]), sys.argv[2])
    except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError):
        raise SystemExit("BReg's generated PostgreSQL roles did not use the checked private Compose transport") from None
    print(json.dumps({"transport": "private-network-plaintext", "rolesPinned": ["runtime", "migration"]}))
