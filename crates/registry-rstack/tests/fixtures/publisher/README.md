# Signed release fixtures

Unchanged public files, downloaded on 2026-12-24. They hold no program.

| Folder | Source |
|---|---|
| `vX.Y.Z` | `https://github.com/registrystack/registry-stack/releases/download/vX.Y.Z/` |
| `other-project` | `https://github.com/aquasecurity/trivy/releases/download/v0.77.0/` |

`digests.sha256` records the digest of each file. Check them from this folder:

```sh
sha256sum --check --strict digests.sha256
```

The release folders hold the checksum list and its Sigstore bundle. `v0.60.0`
and `v0.61.0` also hold the release manifest. `other-project` is a good
signature that the check must refuse, because another project made it.
