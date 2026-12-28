#!/usr/bin/env bash
set -euo pipefail

loadtest_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
run_dir="$loadtest_dir/.run"
action="${1:-snapshot}"
interval="${2:-1}"

case "$action" in
  snapshot|sample|analyze) ;;
  *)
    printf '%s\n' 'usage: products/breg/loadtest/dbstats.sh snapshot|sample [interval-seconds]|analyze' >&2
    exit 2
    ;;
esac
if [[ "$action" == sample && ! "$interval" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
  printf '%s\n' 'sample interval must be a positive number of seconds' >&2
  exit 2
fi

if [[ ! -f "$run_dir/env.json" ]]; then
  printf '%s\n' "no load-test environment at $run_dir/env.json; run up.sh first" >&2
  exit 2
fi

read -r container database < <(python3 - "$run_dir/env.json" <<'PY'
import json
import sys
from pathlib import Path

environment = json.load(open(sys.argv[1], encoding="utf-8"))
root=Path(sys.argv[1]).resolve().parent
if (root/'.launcher-owned').read_text().strip()!='registry-stack-breg-loadtest-v2': raise SystemExit(2)
project=(root/'project').resolve()
if Path(environment['project']).resolve()!=project: raise SystemExit(2)
run_id=environment['run_id']
container=environment["database"]["container"]
if len(run_id)!=32 or len(container)!=64 or any(c not in '0123456789abcdefABCDEF' for c in container): raise SystemExit(2)
sys.path.insert(0, str(root.parent / "support"))
import loadenv
report = loadenv._read_json_object(root / "dev-report.json")
if report.get("run_id") != run_id or loadenv.database_container(run_id) != container:
    raise SystemExit(2)
database = loadenv.retained_database(root, report)
if environment["database"]["database"] != database:
    raise SystemExit(2)
print(container, database)
PY
)

psql_exec() {
  docker exec -i "$container" psql -v ON_ERROR_STOP=1 -q -U postgres -d "$database" "$@"
}

if [[ "$action" == analyze ]]; then
  psql_exec -c 'ANALYZE;' >/dev/null
  exit 0
fi

if [[ "$action" == snapshot ]]; then
  psql_exec -At <<'SQL'
WITH table_sizes AS (
  SELECT relname AS name,
         pg_total_relation_size(relid) AS "totalBytes",
         n_live_tup AS "liveRows",
         n_dead_tup AS "deadRows"
  FROM pg_stat_user_tables
  WHERE strpos(relname, 'breg_e_') = 1
  ORDER BY pg_total_relation_size(relid) DESC
  LIMIT 20
), current_waits AS (
  SELECT wait_event_type AS "type", wait_event AS event, count(*) AS waiters
  FROM pg_stat_activity
  WHERE datname = current_database() AND pid <> pg_backend_pid() AND wait_event IS NOT NULL
  GROUP BY wait_event_type, wait_event
  ORDER BY waiters DESC
)
SELECT json_build_object(
  'timestamp', clock_timestamp(),
  'currentWaits', COALESCE((SELECT json_agg(current_waits) FROM current_waits), '[]'::json),
  'tableSizes', COALESCE((SELECT json_agg(table_sizes) FROM table_sizes), '[]'::json)
)::jsonb::text;
SQL
  exit 0
fi

while true; do
  psql_exec -At <<'SQL'
WITH activity AS (
  SELECT wait_event_type,
         wait_event,
         state,
         cardinality(pg_blocking_pids(pid)) > 0 AS blocked
  FROM pg_stat_activity
  WHERE datname = current_database() AND pid <> pg_backend_pid()
), waits AS (
  SELECT wait_event_type AS "type", wait_event AS event, count(*) AS waiters
  FROM activity
  WHERE wait_event IS NOT NULL
  GROUP BY wait_event_type, wait_event
  ORDER BY waiters DESC
)
SELECT json_build_object(
  'timestamp', clock_timestamp(),
  'lockWaiters', (SELECT count(*) FROM activity WHERE state = 'active' AND wait_event_type = 'Lock'),
  'blockedBackends', (SELECT count(*) FROM activity WHERE state = 'active' AND blocked),
  'waitEvents', COALESCE((SELECT json_agg(waits) FROM waits), '[]'::json)
)::jsonb::text;
SQL
  sleep "$interval"
done
