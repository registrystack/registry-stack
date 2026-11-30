def valid($unit):
  if type != "number" then false
  elif (isfinite | not) or . < 0 then false
  elif $unit == "minutes" then true
  else . == floor and ($unit != "of-three" or . <= 3)
  end;

# Decode only the input as data. Errors in the comparison itself must propagate.
(try fromjson catch null) as $cell
| (if ($cell | type) == "object" then $cell.outcome else null end) as $outcome
| (["pass", "fail", "unreached", "assisted"] | index($outcome) != null) as $known
| (if $known then $cell.passRule else null end) as $measurements
| ($known and ($measurements == null or ($measurements | type) == "object")) as $readable
| ($limits | map(
    . as $rule
    | (if $readable then $measurements[$rule.name] else null end) as $actual
    | ($actual | valid($rule.unit)) as $valid
    | {key: $rule.name, value: {
        actual: (if $valid then $actual else null end),
        threshold, direction,
        status: (if $readable | not then "invalid"
                 elif $actual == null then "missing"
                 elif $valid | not then "invalid"
                 elif (if .direction == "at-least" then $actual < .threshold
                       else $actual > .threshold end) then "outside-threshold"
                 else "within-threshold" end)
      }}
  ) | from_entries) as $counters
| {
    outcome: (if $known then $outcome else "unknown" end),
    verdict: (if all($counters[]; .status == "within-threshold") then "MET" else "NOT MET" end),
    counters: $counters
  }
