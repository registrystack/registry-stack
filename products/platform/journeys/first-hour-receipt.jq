def valid($unit):
  if type != "number" then false
  elif (isfinite | not) or . < 0 then false
  elif $unit == "minutes" then true
  else . == floor and ($unit != "of-three" or . <= 3)
  end;

def hard_conditions($cell; $inapplicable):
  ($cell.total | objects // {}) as $total
  | ($cell.blockers | arrays // []) as $blockers
  | ([$cell.code] + [$blockers[] | objects | .code]) as $codes
  | ([$blockers[] | objects | .assist]) as $assists
  | (($cell.outcome == "pass" or $cell.outcome == "assisted")
     and ($cell.blockers | type) == "array"
     and all($blockers[]; type == "object" and (.assist | type) == "string")
     and ($total.assistsUsed | valid("count"))
     and $total.assistsUsed == ($blockers | length)
     and ($total.assistsUsed > 0) == ($cell.outcome == "assisted")) as $completed
  | {
      certificate: (($total.certificatesMade | valid("count") and . > 0)
                    or ($codes | index("journey.needs.certificate") != null)
                    or ($assists | index("certificate") != null)),
      "token-hook-or-mapper": (any($codes[]; . == "journey.needs.claim-mapper" or . == "journey.needs.token-hook")
                               or any($assists[]; . == "mapper" or . == "token-hook")),
      "provisioning-sql": (($codes | index("journey.needs.hand-written-sql") != null)
                          or ($assists | index("sql") != null)),
      "image-build": (($codes | index("journey.needs.image-build") != null)
                     or ($assists | index("image-build") != null)),
      "signature-verifier": (($codes | index("journey.needs.signature-verifier") != null)
                            or ($assists | index("signature-verifier") != null)),
      "no-refusal": (($total.refusalsMet | valid("count") and . > 0)
                    or any($codes[] | strings; startswith("http.") or startswith("product.")
                                               or . == "journey.needs.claim-mapper")
                    or any(([$cell] + $blockers)[] | objects;
                           .step == "start" and .code == "journey.needs.certificate"))
    } as $violations
  | $conditions | map(
      . as $id | {key: $id, value:
        (if $inapplicable then "inapplicable"
         elif ($violations | has($id) | not) then error("unknown first-hour hard condition \($id)")
         elif $violations[$id] then "violated"
         elif $completed
              and ($id != "certificate" or ($total.certificatesMade | valid("count")))
              and ($id != "no-refusal" or ($total.refusalsMet | valid("count")))
         then "held" else "unavailable" end)}
    ) | from_entries;

def diagnostic_evidence($cell; $product; $inapplicable):
  if $inapplicable then {credits: {}, liveChecks: {}, unattributedLiveCount: null}
  else
    ["wrong-audience", "missing-scope", "expired-token"] as $controls
    | ($cell.diagnosticChecks | objects // {}) as $observations
    | ($product.verifiedIsolatedDiagnostics // {} | to_entries) as $isolated
    | ($controls | map(. as $id | $observations[$id] as $status
        | select($status == "verified" or $status == "unverified")
        | {key: $id, value: $status}) | from_entries) as $live
    | ($controls | map(
        . as $id
        | ((if $live[$id] == "verified" then [{kind: "live-issuer", issuer: $issuer}] else [] end)
           + [$isolated[] | select(any(.value[]; . == $id)) | {kind: "isolated-test", check: .key}])
        | select(length > 0) | {key: $id, value: .}
      ) | from_entries) as $credits
    | {
        credits: $credits,
        liveChecks: $live,
        unattributedLiveCount: (if $cell.diagnosticChecks == null
                                    and ($cell.passRule | type) == "object"
                                then ($cell.passRule["errors-that-say-what-to-change"] | select(valid("of-three"))) // null
                                else null end)
      }
  end;

def counter($rule; $actual; $status):
  $rule | {actual: (if ($actual | valid($rule.unit)) then $actual else null end), unit, threshold, direction,
    status: (if $status != null then $status
             elif $actual == null then "missing"
             elif ($actual | valid($rule.unit) | not) then "invalid"
             elif $rule.id == 9 then "informational"
             elif (if .direction == "at-least" then $actual < .threshold
                   else $actual > .threshold end) then "outside-threshold"
             else "within-threshold" end)};

# Decode only the input as data. Errors in the comparison itself must propagate.
(try fromjson catch null | objects // {}) as $decoded
| ($decoded.outcome // null) as $outcome
| (any("pass", "fail", "unreached", "assisted"; . == $outcome)) as $known
| (if $known then $decoded else {} end) as $cell
| ($known and ($cell.passRule == null or ($cell.passRule | type) == "object")) as $readable
| (first($products.products[] | select(.id == $cell.product)) // {}) as $product
| ($product.tier == "supporting" or $product.verifiesTokens == false) as $inapplicable
| (if $product.tier == "supporting" then "inapplicable-supporting" else ($product.t2[$column] // "unknown") end) as $t2
| hard_conditions($cell; $inapplicable) as $hard
| diagnostic_evidence($cell; $product; $inapplicable) as $diagnostics
| (if ($diagnostics.credits | length) > 0 or ($diagnostics.liveChecks | length) > 0
   then $diagnostics.credits | length else null end) as $diagnostic_count
| ($limits | map(
    . as $rule
    | (if $inapplicable or ($rule.id == 8 and ($t2 | startswith("inapplicable-"))) then "inapplicable"
       elif $rule.id == 8 and $t2 == "recipe-gap" then "recipe-gap"
       elif $rule.id == 8 and $product.id != null and $t2 != "recipe" then "invalid"
       elif ($readable | not) and ($rule.id != 10 or $diagnostic_count == null) then "invalid"
       else null end) as $status
    | (if $status != null then null
       elif $rule.id == 10 then $diagnostic_count
       else $cell.passRule[$rule.name] end) as $actual
    | {key: $rule.name, value: counter($rule; $actual; $status)}
  ) | from_entries) as $counters
| ([$limits[] | select(.id <= 8) | $counters[.name].status]) as $effort
| {
    outcome: (if $known then $outcome else "unknown" end),
    verdicts: {
      effort: (if $inapplicable then "INAPPLICABLE"
               elif any($effort[]; . == "outside-threshold") or any($hard[]; . == "violated") then "NOT MET"
               elif all($effort[]; . == "within-threshold" or . == "inapplicable")
                    and all($hard[]; . == "held") and $product.id != null then "MET"
               else "UNAVAILABLE" end),
      diagnostics: ($counters["errors-that-say-what-to-change"].status
                    | if . == "within-threshold" then "MET"
                      elif . == "outside-threshold" then "NOT MET"
                      elif . == "inapplicable" then "INAPPLICABLE" else "UNAVAILABLE" end),
      machineTime: ($counters["machine-time-to-t1"].status
                    | if . == "informational" then "INFORMATIONAL"
                      elif . == "inapplicable" then "INAPPLICABLE" else "UNAVAILABLE" end)
    },
    t2Recipe: $t2,
    hardConditions: $hard,
    diagnosticEvidence: $diagnostics,
    counters: $counters
  }
