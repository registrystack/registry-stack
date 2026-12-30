# Inspect the actual workloads after installation. The deliberately refused
# database-ID probe also left a plan Job, so require a successful completion.
def selected($image; $args):
  any(.spec.template.spec.containers[];
      .image == $image and .command == null and .args == $args);

def completed($operation; $args):
  any(.items[];
      .kind == "Job" and .metadata.labels["registry.stack/operation"] == $operation
      and any(.status.conditions[]?; .type == "Complete" and .status == "True")
      and selected($tools; $args));

def serving($args):
  any(.items[]; .kind == "Deployment" and selected($runtime; $args));

["--runtime-config", "/etc/breg-runtime/runtime.yaml"] as $breg |
["--runtime-config", "/etc/registry-casework/runtime.yaml"] as $casework |
["bregctl", "--format", "json"] as $cli |
["--package", "/var/lib/breg/package", "--expected-digest", $package,
 "--expected-database-id", "business-registration"] as $target |

serving(["breg"] + $breg + ["--posture", "production"]) and
serving(["casework"] + $casework + ["--posture", "production", "serve"]) and
completed("plan"; ["caseworkctl", "--format", "json", "plan"] + $casework) and
completed("plan"; $cli + ["plan"] + $breg + $target) and
completed("apply-initial"; $cli + ["apply", "--initial"] + $breg + $target +
          ["--operator-reference", "chart-cluster-run"]) and
completed("status"; $cli + ["status"] + $breg) and
completed("doctor"; $cli + ["doctor"] + $breg) and
completed("provision"; ["bregctl", "rstack-dev", "hosted-service-provision",
          "--manifest", "/run/provision/manifest.json", "--provided", "journal",
          "--admin-url-file", "/run/provision/secrets/admin-database-url",
          "--ca-file", "/run/provision/secrets/ca.pem",
          "--credential-directory", "/run/provision/secrets/credentials", "--format", "json"])
