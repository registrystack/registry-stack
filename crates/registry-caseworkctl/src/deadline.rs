// SPDX-License-Identifier: Apache-2.0
//! A working-day deadline that the author asks for when a project is created.
//!
//! The number of days, the working week and the time zone have no default,
//! because a wrong one gives a wrong legal deadline.

use anyhow::{bail, Context, Result};
use clap::Args;
use registry_casework_core::{
    clock_policy_findings, CalendarPolicy, CaseworkHolidaySet, ClockPolicy, StageClockAnchor,
    StageClockAnchorType, WorkingDays, WorkingWeekday, MAXIMUM_WORKING_DAY_OFFSET,
};
use registry_platform_yaml::{NodeValue, Reader};
use std::{collections::BTreeSet, fs, path::Path};

const CALENDAR: &str = "working-days";
const CLOCK: &str = "review-deadline";
const HOLIDAY_SET: &str = "holidays";
const HOLIDAY_FILE: &str = "holiday-sets/holidays-1.yaml";
/// The last minute of the due day.
const END_OF_DAY: &str = "23:59";

/// What a creating command says about a deadline it wrote.
pub(crate) const NEXT: &str = "The deadline marks a review stage as due and does nothing else: it decides nothing, reassigns nothing and reminds nobody. Fill holiday-sets/holidays-1.yaml with the days that are not worked. An administrator publishes it to the running service, and until then no due time is calculated.";

#[derive(Debug, Args)]
pub(crate) struct DeadlineArgs {
    /// Mark every review stage as due this many working days after it starts, and do nothing else: no decision, no reassignment, no reminder. There is no default, and --working-week and --timezone are required with it.
    #[arg(long, value_name = "DAYS", requires_all = ["working_week", "timezone"], value_parser = clap::value_parser!(u32).range(1..=i64::from(MAXIMUM_WORKING_DAY_OFFSET)))]
    deadline_working_days: Option<u32>,
    /// Weekdays that are worked, separated by commas, such as sunday,monday,tuesday.
    #[arg(long, value_name = "WEEKDAYS", requires = "deadline_working_days", value_parser = parse_working_week)]
    working_week: Option<WorkingWeek>,
    /// IANA name of the time zone that the deadline is counted in, such as Africa/Lome.
    #[arg(long, value_name = "ZONE", requires = "deadline_working_days", value_parser = parse_timezone)]
    timezone: Option<String>,
    /// Local time on the last day at which a stage becomes due; without it, the end of that day.
    #[arg(long, value_name = "HH:MM", requires = "deadline_working_days", value_parser = parse_due_time)]
    due_time: Option<String>,
}

#[derive(Clone, Debug)]
struct WorkingWeek(Vec<WorkingWeekday>);

#[derive(Debug)]
pub(crate) struct Deadline {
    working_days: u32,
    working_week: Vec<WorkingWeekday>,
    timezone: String,
    due_time: String,
}

impl DeadlineArgs {
    /// `None` when the author asked for no deadline. Clap refuses a partial one.
    pub(crate) fn deadline(self) -> Option<Deadline> {
        Some(Deadline {
            working_days: self.deadline_working_days?,
            working_week: self.working_week?.0,
            timezone: self.timezone?,
            due_time: self.due_time.unwrap_or_else(|| END_OF_DAY.to_owned()),
        })
    }
}

fn parse_working_week(value: &str) -> Result<WorkingWeek, String> {
    let refused = || {
        "write each worked weekday once, as monday, tuesday, wednesday, thursday, friday, saturday or sunday, separated by commas".to_owned()
    };
    let days = value
        .split(',')
        .map(|day| serde_json::from_value::<WorkingWeekday>(day.trim().into()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| refused())?;
    if days.iter().collect::<BTreeSet<_>>().len() == days.len() {
        Ok(WorkingWeek(days))
    } else {
        Err(refused())
    }
}

fn parse_timezone(value: &str) -> Result<String, String> {
    refuse_findings(Deadline {
        timezone: value.to_owned(),
        ..Deadline::plausible()
    })
    .map(|deadline| deadline.timezone)
}

fn parse_due_time(value: &str) -> Result<String, String> {
    refuse_findings(Deadline {
        due_time: value.to_owned(),
        ..Deadline::plausible()
    })
    .map(|deadline| deadline.due_time)
}

/// Ask the policy rules, so that an option and `caseworkctl check` accept the
/// same values.
fn refuse_findings(deadline: Deadline) -> Result<Deadline, String> {
    match clock_policy_findings(
        &[deadline.calendar()],
        &[deadline.clock()],
        &BTreeSet::new(),
    )
    .first()
    {
        None => Ok(deadline),
        Some(finding) => Err(finding.message.clone()),
    }
}

impl Deadline {
    /// A valid deadline that only stands in for the options not under test.
    fn plausible() -> Self {
        Self {
            working_days: 1,
            working_week: vec![WorkingWeekday::Monday],
            timezone: "UTC".to_owned(),
            due_time: END_OF_DAY.to_owned(),
        }
    }

    fn calendar(&self) -> CalendarPolicy {
        CalendarPolicy {
            id: CALENDAR.to_owned(),
            timezone: self.timezone.clone(),
            working_weekdays: self.working_week.clone(),
            holiday_set: HOLIDAY_SET.to_owned(),
        }
    }

    fn clock(&self) -> ClockPolicy {
        ClockPolicy::Stage {
            id: CLOCK.to_owned(),
            anchor: StageClockAnchor {
                kind: StageClockAnchorType::StageEntered,
            },
            calendar: CALENDAR.to_owned(),
            after: WorkingDays {
                working_days: self.working_days,
            },
            due_time: self.due_time.clone(),
            at_risk: None,
            reminders: Vec::new(),
            steps: Vec::new(),
        }
    }

    /// Add the deadline to every review policy of a freshly created project.
    pub(crate) fn write(&self, project: &Path) -> Result<()> {
        let policy = project.join(registry_casework::POLICY_FILE);
        let text = self.add_to(&fs::read_to_string(&policy)?)?;
        fs::write(policy, text)?;
        let holidays = project.join(HOLIDAY_FILE);
        let text = holiday_file();
        CaseworkHolidaySet::read(HOLIDAY_FILE, text.as_bytes())?;
        fs::create_dir_all(holidays.parent().context("the holiday file has a folder")?)?;
        fs::write(holidays, text)?;
        Ok(())
    }

    fn add_to(&self, text: &str) -> Result<String> {
        let root = Reader::new(registry_casework::POLICY_FILE)
            .scan(text.as_bytes())?
            .context("a created project has a policy file")?;
        let Some(NodeValue::Mapping(policies)) =
            root.get("reviewPolicies").map(|entry| &entry.value.value)
        else {
            bail!("a created project has review policies");
        };
        // The clock goes on its own line above each policy's retention.
        let mut places = policies
            .iter()
            .map(|policy| {
                let retention = policy.value.get("retention")?;
                Some(retention.key_span.start)
            })
            .collect::<Option<Vec<_>>>()
            .context("a created review policy has a retention")?;
        places.sort_unstable();
        let mut lines = text
            .split_inclusive('\n')
            .map(str::to_owned)
            .collect::<Vec<_>>();
        for place in places.into_iter().rev() {
            let indent = " ".repeat(place.column - 1);
            lines.insert(place.line - 1, format!("{indent}clocks: [{CLOCK}]\n"));
        }
        let week = self
            .working_week
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<Vec<_>, _>>()?;
        let week = week
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        Ok(format!(
            r#"{}calendars:
  {CALENDAR}:
    timezone: {}
    workingWeekdays: [{week}]
    holidaySet: {HOLIDAY_SET}
clocks:
  # Marks a review stage as due. It decides, reassigns and reminds nothing.
  {CLOCK}:
    type: stage
    anchor:
      type: stage-entered
    calendar: {CALENDAR}
    after:
      workingDays: {}
    dueTime: "{}"
"#,
            lines.concat(),
            self.timezone,
            self.working_days,
            self.due_time,
        ))
    }
}

fn holiday_file() -> String {
    format!(
        r#"# TO BE FILLED: list every day that is not worked, as dates: [YYYY-MM-DD, YYYY-MM-DD].
# While the list is empty, public holidays count as working days.
# This file is checked with the project but not packaged. An administrator
# publishes it to the running service. Until then, no due time is calculated.
apiVersion: {}
kind: {}
id: {HOLIDAY_SET}
revision: 1
dates: []
"#,
        registry_casework_core::CASEWORK_HOLIDAY_SET_API_VERSION,
        registry_casework_core::CASEWORK_HOLIDAY_SET_KIND,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn options(arguments: &[&str]) -> Result<Option<Deadline>, clap::Error> {
        let mut all = vec!["caseworkctl", "init", "review"];
        all.extend(arguments);
        crate::command()
            .try_get_matches_from(all)
            .and_then(|matches| <crate::Cli as clap::FromArgMatches>::from_arg_matches(&matches))
            .map(|cli| match cli.command {
                crate::Command::Init { deadline, .. } => deadline.deadline(),
                _ => unreachable!("the arguments select init"),
            })
    }

    const CHOSEN: [&str; 6] = [
        "--deadline-working-days",
        "12",
        "--working-week",
        "sunday,monday,tuesday,wednesday,thursday",
        "--timezone",
        "Africa/Cairo",
    ];

    #[test]
    fn every_template_accepts_a_chosen_deadline() {
        for template in crate::templates::TEMPLATE_NAMES {
            for due_time in [None, Some("15:30")] {
                let mut arguments = CHOSEN.to_vec();
                arguments.extend(
                    due_time
                        .map(|time| ["--due-time", time])
                        .into_iter()
                        .flatten(),
                );
                let deadline = options(&arguments).unwrap().unwrap();
                let root = crate::canonical_tempdir();
                let project = root.path().join("review");
                let report =
                    crate::project::init_with_deadline(&project, template, Some(&deadline))
                        .unwrap();
                assert!(report["next"].as_str().unwrap().ends_with(NEXT));
                assert_eq!(
                    crate::project::check(&project, false, true).unwrap()["ok"],
                    true,
                    "{template}"
                );
                assert_eq!(
                    crate::project::test(&project, true).unwrap()["ok"],
                    true,
                    "{template}"
                );
                let authored = crate::project::read_project(&project)
                    .unwrap()
                    .document
                    .to_json_value();
                assert_eq!(
                    authored["calendars"],
                    json!({CALENDAR: {"timezone":"Africa/Cairo","holidaySet":HOLIDAY_SET,
                        "workingWeekdays":["sunday","monday","tuesday","wednesday","thursday"]}})
                );
                // No step, no reminder and no warning belongs to the clock.
                assert_eq!(
                    authored["clocks"],
                    json!({CLOCK: {"type":"stage","anchor":{"type":"stage-entered"},
                        "calendar":CALENDAR,"after":{"workingDays":12},
                        "dueTime":due_time.unwrap_or("23:59")}})
                );
                for (id, policy) in authored["reviewPolicies"].as_object().unwrap() {
                    assert_eq!(policy["clocks"], json!([CLOCK]), "{template} {id}");
                }
                let holidays = fs::read_to_string(project.join(HOLIDAY_FILE)).unwrap();
                assert!(holidays.starts_with("# TO BE FILLED"), "{holidays}");
                assert!(holidays.contains("\ndates: []\n"), "{holidays}");
            }
        }
    }

    #[test]
    fn a_deadline_only_adds_lines_to_the_template() {
        let deadline = options(&CHOSEN).unwrap().unwrap();
        for template in crate::templates::TEMPLATE_NAMES {
            let root = crate::canonical_tempdir();
            let plain = root.path().join("plain");
            crate::project::init(&plain, template).unwrap();
            assert!(!plain.join("holiday-sets").exists());
            let plain = fs::read_to_string(plain.join("casework.yaml")).unwrap();
            let with = deadline.add_to(&plain).unwrap();
            let kept = with
                .split_once("calendars:\n")
                .unwrap()
                .0
                .replace("    clocks: [review-deadline]\n", "");
            assert_eq!(kept, plain, "{template}");
        }
    }

    #[test]
    fn a_partial_or_impossible_deadline_is_refused() {
        assert!(options(&[]).unwrap().is_none());
        for missing in ["--deadline-working-days", "--working-week", "--timezone"] {
            let partial = CHOSEN
                .chunks(2)
                .filter(|option| option[0] != missing)
                .flatten()
                .copied()
                .collect::<Vec<_>>();
            let error = options(&partial).unwrap_err();
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::MissingRequiredArgument,
                "{missing}"
            );
        }
        for (option, value) in [
            ("--deadline-working-days", "0"),
            ("--deadline-working-days", "3651"),
            ("--working-week", ""),
            ("--working-week", "monday,monday"),
            ("--working-week", "monday,weekend"),
            ("--timezone", "Africa/Nowhere"),
            ("--due-time", "24:00"),
            ("--due-time", "5pm"),
        ] {
            let mut arguments = CHOSEN.to_vec();
            match arguments.iter().position(|argument| *argument == option) {
                Some(at) => arguments[at + 1] = value,
                None => arguments.extend([option, value]),
            }
            let error = options(&arguments).unwrap_err();
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{option} {value}"
            );
        }
    }
}
