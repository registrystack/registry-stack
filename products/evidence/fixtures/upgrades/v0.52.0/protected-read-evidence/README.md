`SHA256SUMS` and `codelists/residence-regions.yaml` are byte-for-byte copies
from the `v0.52.0` tag's protected-read Evidence reference bundle. The retained
bundle test overlays these files on the maintained reference before verifying
the original package pin. The manifest covers every companion file, so an
edited companion will fail verification. Preserve the tagged bytes if that
reference changes. The test then reseals the current codelist and checks the
new package and requirement digests against the predecessor.
