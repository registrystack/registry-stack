# Registry Platform Calendar

`registry-platform-calendar` is the shared Registry Stack implementation of
timezone-correct calendar evaluation. It takes calendar identifiers, named IANA
timezones, pinned holiday content, and bounded arithmetic, and returns exact
instants or intervals. It performs no input or output and holds no product
semantics, so the same evaluator serves any runtime that must derive a
commitment-bearing time from authored calendar content.

Three evaluators live here. The working-day evaluator shifts a date across
working weekdays and holidays to a local due time, as used by Registry
Casework clocks. The weekly-opening evaluator expands a bounded weekly pattern
into concrete half-open UTC intervals, with exception layering where a blocking
closure wins over an ordinary opening and an exceptional reopening requires
explicit authority, names the closure it reopens, and stays inside it. The
calendar-limit evaluator ends a limit in days, months or years.

`CalendarLimit` holds 1 to 3650 calendar days, 1 to 120 months or 1 to 10
years. `end(anchor, timezone)` returns the last local date and the first instant
after it. The anchor's own local date is not counted, and a month too short for
the anchor's day ends the limit on its last day: one month from January 31 is
the last day of February. The product owns what happens at that instant,
including whether something recorded exactly then is still in time.

Limits in different units have no fixed order: 30 days can end before or after
one month. `least_seconds` and `most_seconds` bound the time from an anchor to
the end, over every date and every timezone. When the most of one limit is below
the least of another, it ends earlier for every shared anchor, also when it
opens a little later. Elapsed seconds compare the same way, and the bounds of
limits that follow each other add up. The rule is careful: it accepts 24 days
inside one month and refuses 25.

`Zone` is a timezone by its exact IANA name, for use wherever `chrono` takes a
timezone. Its rules come from the `jiff-tzdb` data compiled into the binary,
never from the operating system, so one release gives one answer everywhere.
`ZONE_DATA_VERSION` names that data. Later clock changes arrive with a new
version of `jiff-tzdb`. Run `cargo update -p jiff-tzdb` at the root, and once
more with `--manifest-path crates/registry-flow/Cargo.toml`, because Flow has
its own lock file. A test in each workspace names the version and fails until
you change it there. Read the IANA news first.

`local_date(now, timezone)` returns the calendar date at an instant in a named
IANA timezone. A product that answers "today" uses it so that one deployment
has one today, which changes at local midnight.

`resolve_local_instant(date, time, timezone)` applies the shared calculated-
instant rule to a product-selected local date and time. The product still owns
why that wall time was selected and whether it is a deadline, trigger, or other
commitment.

Daylight-saving transitions follow one rule per evaluator, with no knob. A
working-day deadline or the end of a calendar limit is a single calculated
instant: a due time inside a gap moves to the first instant after the gap, and a
due time inside a fold takes the earlier of its two instants, so a deadline
authored once evaluates on every date. An interval endpoint inside a gap or fold
is an explicit error, never a silent shift, so no caller can derive an invisible
duplicate or shifted capacity commitment. An interval that spans a transition
keeps its real elapsed length.

Interval ends may use `24:00` for the following local midnight. Starts remain
`00:00` through `23:59`. A `00:00` to `24:00` opening covers the actual local
date, including a 23-hour or 25-hour daylight-saving day. Consecutive full-day
openings join without a gap. Overnight hours can be expressed as an opening
ending at `24:00` and another on the following date starting at `00:00`;
holidays and dated closures retain their own local-date boundaries. Midnight
endpoints still reject a daylight-saving gap or fold instead of shifting it.

Refusals are neutral: they name the value, its limit, and the fix, and never a
caller's configuration keys. Each product attaches its own configuration
pointer to the refusal it reports. Authored spans are bounded to ten years so
expansion cannot run away on mistyped effective dates.
