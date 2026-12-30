# SPDX-License-Identifier: Apache-2.0
"""Focused contracts for supporting-service release images."""

from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SUPPORTING_IMAGES = {
    "registry-session": {
        "base": "base-nossl-debian13",
        "workdir": "/var/lib/registry-session",
        "command": 'CMD ["--runtime-config", "/etc/registry-session/runtime.yaml"]',
    },
    "breg-mcp": {
        "workdir": "/var/lib/breg-mcp",
        "command": 'CMD ["--runtime-config", "/etc/breg-mcp/runtime.yaml", "serve"]',
    },
    "breg-review": {
        "workdir": "/var/lib/breg-review",
        "command": 'CMD ["--runtime-config", "/etc/breg-review/runtime.yaml", "serve"]',
    },
    "evidence-oid4vci": {
        "workdir": "/var/lib/registry-evidence-oid4vci",
        "command": 'CMD ["serve", "--runtime-config", "/etc/registry-evidence-oid4vci/runtime.yaml"]',
    },
    "evidence-oid4vp": {
        "base": "base-nossl-debian13",
        "workdir": "/var/lib/registry-evidence-oid4vp",
        "command": 'CMD ["serve", "--runtime-config", "/etc/registry-evidence-oid4vp/runtime.yaml"]',
    },
    "notifications": {
        "workdir": "/var/lib/registry-notifications",
        "command": 'CMD ["--runtime-config", "/etc/registry-notifications/runtime.yaml", "serve"]',
    },
    "registry-document-generation": {
        "workdir": "/var/lib/registry-document-generation",
        "command": 'CMD ["serve", "--runtime-config", "/etc/registry-document-generation/runtime.yaml"]',
    },
}


class SupportingReleaseImageTests(unittest.TestCase):
    def dockerfile(self, name: str) -> str:
        return (ROOT / f"release/docker/Dockerfile.{name}").read_text(
            encoding="utf-8"
        )

    def test_registry_document_generation_image_keeps_packages_external_and_audit_writable(self) -> None:
        dockerfile = self.dockerfile("registry-document-generation")
        self.assertIn(
            "install -m 0755 /workspace/image-bin/registry-document-generation "
            "/workspace/runtime-root/usr/local/bin/registry-document-generation",
            dockerfile,
        )
        self.assertIn("WORKDIR /var/lib/registry-document-generation", dockerfile)
        self.assertIn(
            "chmod 0700 /workspace/runtime-root/var/lib/registry-document-generation/audit",
            dockerfile,
        )
        self.assertIn(
            'CMD ["serve", "--runtime-config", '
            '"/etc/registry-document-generation/runtime.yaml"]',
            dockerfile,
        )
        self.assertNotIn("apt-get", dockerfile)
        self.assertNotIn("fontconfig", dockerfile)
        self.assertNotIn("/workspace/runtime-root/srv", dockerfile)

    def test_oid4vci_image_keeps_only_process_local_delivery_state(self) -> None:
        dockerfile = self.dockerfile("evidence-oid4vci")
        self.assertIn(
            "install -m 0755 /workspace/image-bin/evidence-oid4vci "
            "/workspace/runtime-root/usr/local/bin/evidence-oid4vci",
            dockerfile,
        )
        self.assertIn("WORKDIR /var/lib/registry-evidence-oid4vci", dockerfile)
        self.assertIn(
            "chmod 0700 /workspace/runtime-root/var/lib/registry-evidence-oid4vci",
            dockerfile,
        )
        self.assertNotIn("/var/lib/registry-evidence-oid4vci/audit", dockerfile)
        self.assertNotIn("/var/lib/registry-evidence-oid4vci/state", dockerfile)
        self.assertIn(
            'CMD ["serve", "--runtime-config", '
            '"/etc/registry-evidence-oid4vci/runtime.yaml"]',
            dockerfile,
        )

    def test_supporting_images_share_the_release_runtime_contract(self) -> None:
        for name, contract in SUPPORTING_IMAGES.items():
            with self.subTest(name=name):
                dockerfile = self.dockerfile(name)
                base = contract.get("base", "cc-debian13")
                self.assertIn(
                    f"gcr.io/distroless/{base}:nonroot@sha256:", dockerfile
                )
                self.assertIn('org.registrystack.runtime.uid="65532"', dockerfile)
                self.assertIn('org.registrystack.runtime.gid="65532"', dockerfile)
                self.assertIn(f"/licenses/{name}/LICENSE", dockerfile)
                self.assertIn(f"/licenses/{name}/THIRD_PARTY_NOTICES", dockerfile)
                self.assertIn(f"WORKDIR {contract['workdir']}", dockerfile)
                self.assertIn(contract["command"], dockerfile)
                self.assertIn(f'ENTRYPOINT ["/usr/local/bin/{name}"]', dockerfile)

    def test_notifications_image_requires_its_operator_tool(self) -> None:
        dockerfile = self.dockerfile("notifications")
        self.assertIn(
            "install -m 0755 /workspace/image-bin/notificationsctl "
            "/workspace/runtime-root/usr/local/bin/notificationsctl",
            dockerfile,
        )
        self.assertNotIn("if [ -e /workspace/image-bin/notificationsctl ]", dockerfile)

    def test_retired_coordinator_has_no_build_inputs(self) -> None:
        self.assertFalse((ROOT / "release/docker/Dockerfile.coordinator").exists())
        self.assertFalse((ROOT / "release/security/coordinator-advisory-baseline.json").exists())

    def test_local_image_recipes_and_publication_rosters(self) -> None:
        builder = (ROOT / "release/scripts/build-release-image.sh").read_text(
            encoding="utf-8"
        )
        supported = next(
            line.strip()
            for line in builder.splitlines()
            if line.replace(" ", "").startswith("discovery|evidence|")
        )
        collector = (ROOT / "release/scripts/collect-rehearsal-advisory-evidence.py").read_text(
            encoding="utf-8"
        )
        smoke = (ROOT / "release/scripts/smoke-release-image-oci-labels.sh").read_text(
            encoding="utf-8"
        )
        cleanup = (ROOT / "release/scripts/cleanup-release-candidates.py").read_text(
            encoding="utf-8"
        )
        for name in SUPPORTING_IMAGES:
            with self.subTest(name=name):
                self.assertIn(name, supported)
                self.assertIn(name, smoke.split("images=(", 1)[1].split(")", 1)[0])
                self.assertIn(f'"{name}",', cleanup)
                if name in {"notifications", "registry-document-generation"}:
                    self.assertNotIn(f'"{name}"', collector)
                    self.assertNotIn(f'"{name}-candidate",', cleanup)
                else:
                    self.assertIn(f'"{name}"', collector)
                    if name != "registry-session":
                        self.assertIn(f'"{name}-candidate",', cleanup)


if __name__ == "__main__":
    unittest.main()
