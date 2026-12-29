"""Exercise the delivery check with scripted responses from the dev session."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("test-dev.sh")
SESSION = r"""dev_prepare() { dev_project=fixture; }
dev_start() {
  dev_api=http://api
  dev_mailpit=http://mailpit
  dev_metrics=http://metrics
}
dev_stop() { :; }
dev_log() { printf '%s\n' "$1"; }
dev_header() { printf 'header-file\n'; }
dev_member() { cat; }
sleep() { SECONDS=$((SECONDS + 10)); }
curl() {
  case " $* " in
    *" Idempotency-Key: dev-e2e-sms "*) printf 'sms\n' ;;
    *" Idempotency-Key: dev-e2e-email "*) printf 'email\n' ;;
    *" http://api/v1/messages/sms "*) printf 'delivered\n' ;;
    *" http://api/v1/messages/email "*) printf 'submitted\n' ;;
    *" http://mailpit/api/v1/messages "*) printf '1\n' ;;
    *" http://metrics "*)
      local value=$FIRST_COUNT
      if [[ -f "$TEST_READ" ]]; then value=$NEXT_COUNT; fi
      : >"$TEST_READ"
      printf 'notifications_provider_callbacks_total{outcome="applied"} %s\n' "$value"
      ;;
    *) printf 'Unexpected request\n' >&2; return 2 ;;
  esac
}
"""


class CallbackMetricWait(unittest.TestCase):
    def run_delivery_check(self, first, subsequent):
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            shutil.copyfile(SCRIPT, scratch / SCRIPT.name)
            (scratch / "dev-session.sh").write_text(SESSION)
            return subprocess.run(
                ["bash", str(scratch / SCRIPT.name)],
                env=dict(os.environ, FIRST_COUNT=first, NEXT_COUNT=subsequent, TEST_READ=str(scratch / "read")),
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )

    def test_waits_when_delivered_precedes_the_applied_counter(self):
        result = self.run_delivery_check("0", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 signed delivery callback applied", result.stdout)

    def test_times_out_with_the_last_observed_count(self):
        result = self.run_delivery_check("0", "0")
        self.assertEqual(result.returncode, 1)
        self.assertIn("after 30 seconds, observed 0 applied signed callbacks, expected exactly 1", result.stderr)

    def test_refuses_a_count_above_one(self):
        result = self.run_delivery_check("0", "2")
        self.assertEqual(result.returncode, 1)
        self.assertIn("after 30 seconds, observed 2 applied signed callbacks, expected exactly 1", result.stderr)


if __name__ == "__main__":
    unittest.main()
