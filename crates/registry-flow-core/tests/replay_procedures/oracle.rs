// SPDX-License-Identifier: Apache-2.0
//! Expected observations for the generated shapes. No walk of the plan or
//! feedback from the returned due times, selected edges or completed scopes.
use super::fixture::{Case, Timer, START};
use registry_flow_core::{Change, Frame, Project};
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Point {
    Waiting(usize),
    Quantum,
    Stopped(usize),
    Done,
}

#[derive(Debug, Clone, Copy)]
pub struct Tick {
    pub now: i64,
    pub stop: bool,
    pub point: Point,
}

impl Case {
    fn due(&self, i: usize) -> i64 {
        match self.timer {
            Timer::Relative => START + 2000 + i as i64 * (2000 + self.lag()),
            // The date has a UTC offset and one extra microsecond.
            Timer::Date => START + 2001,
            Timer::Past | Timer::Now => START,
        }
    }

    fn lag(&self) -> i64 {
        if self.late {
            317
        } else {
            0
        }
    }

    fn released(&self, i: usize) -> i64 {
        self.due(i) + self.lag()
    }

    pub fn ticks(&self) -> Vec<Tick> {
        use Point::*;
        let wake = |now, point| Tick {
            now,
            point,
            stop: false,
        };
        if matches!(self.timer, Timer::Now | Timer::Past) {
            return vec![wake(START, Done); 2];
        }
        let mut ticks = vec![wake(START, Waiting(0))];
        for i in 0..self.colours.len() {
            let due = self.due(i);
            ticks.push(wake(due - 1, Waiting(i)));
            if self.stop == Some(i) {
                // Stop competes with the timer at equality or just before.
                ticks.push(Tick {
                    now: due - i as i64,
                    stop: true,
                    point: Stopped(i),
                });
                ticks.push(wake(due, Stopped(i)));
                ticks.push(wake(due + 9999, Stopped(i)));
                return ticks;
            }
            let release = self.released(i);
            if self.stamps == 11 {
                ticks.push(wake(release, Quantum));
            }
            let next = if i + 1 == self.colours.len() {
                Done
            } else {
                Waiting(i + 1)
            };
            ticks.extend([wake(release, next); 2]);
        }
        ticks
    }

    pub fn check(&self, project: &Project, run: &str, tick: Tick, change: &Change) {
        use Point::*;
        let s = &change.state;
        assert_eq!(s.run, run);
        assert_eq!(s.version, 2);
        assert_eq!(s.root, "press");
        assert_eq!(s.admitted, START);
        assert_eq!(s.deadline, START + 86_400_000);
        assert_eq!(s.logical_time, tick.now);
        assert!(s.pending.is_empty() && s.holds.is_empty() && change.intents.is_empty());
        assert!(s.progress.calls.is_empty() && s.progress.disclosures.is_empty());
        assert_eq!(s.stopping, matches!(tick.point, Stopped(_)));
        assert_eq!(
            s.progress.end.as_deref(),
            (tick.point == Done).then(|| self.end())
        );
        assert_eq!(s.progress.output, json!({}));
        assert_eq!(change.more, tick.point == Quantum);
        assert_eq!(
            change.due,
            match tick.point {
                Waiting(i) => Some(self.due(i)),
                Quantum => Some(START + 86_400_000),
                Stopped(_) | Done => None,
            }
        );

        // Count entries independent of the assertions on individual records.
        // Each wrapper enters, calls and returns. Each stamp costs one call
        // and two child steps. A parent completes in its child's return.
        let finished = match tick.point {
            Waiting(i) | Stopped(i) => i,
            Quantum => 0,
            Done => self.colours.len(),
        };
        let ink = self.colours[..finished]
            .iter()
            .filter(|c| **c == "ink")
            .count();
        let prior = 1 + finished * (5 + 3 * self.layers) + ink * 3 * self.stamps;
        let (extra, pending) = match tick.point {
            Done => (2, 0),
            Waiting(_) | Stopped(_) => (3 + 2 * self.layers, 2 + self.layers),
            // Resuming the parked wait consumes one transition without
            // re-entering it. Then sort and ten stamps exhaust 32.
            Quantum => (3 + 2 * self.layers + 31, 1 + self.layers),
        };
        assert_eq!(s.progress.route.len(), prior + extra);
        assert_eq!(s.completed.len(), prior + extra - pending);

        let mut records = BTreeMap::new();
        for (key, c) in &s.completed {
            let occ = &c.occurrence;
            assert_eq!(occ.run, run);
            assert_eq!(&occ.key().unwrap(), key);
            assert_eq!(c.receipt, None);
            let mut source = "press";
            for (depth, frame) in occ.scope.iter().enumerate() {
                let Frame::Call {
                    site,
                    target,
                    digest,
                } = frame
                else {
                    panic!("unexpected frame")
                };
                let expected = if site.starts_with("mark") {
                    "stamp".to_owned()
                } else if depth < self.layers {
                    format!("tray{depth}")
                } else {
                    "dry".to_owned()
                };
                assert_eq!(target, &expected);
                source = target;
                assert_eq!(
                    digest,
                    &sha256_uri(&project.sources()[&format!("processes/{source}.bpmn")])
                );
            }
            assert_eq!(c.source, format!("processes/{source}.bpmn"));
            assert!(records.insert(occ.example_path(), c).is_none());
        }

        let mut route = s.progress.route.iter();
        let mut entry = |path: &str, at: Option<i64>, edge: &str, output: Value| {
            assert_eq!(route.next().map(String::as_str), Some(path));
            let record = records.remove(path);
            if let Some(t) = at {
                let r = record.unwrap_or_else(|| panic!("lost completion at {path}"));
                assert_eq!(r.at, t, "{path}");
                assert_eq!(
                    r.edge.as_deref(),
                    (!edge.is_empty()).then_some(edge),
                    "{path}"
                );
                assert_eq!(r.output, output, "{path}");
            } else {
                assert!(record.is_none(), "early completion at {path}");
            }
        };
        entry("enter", Some(START), "load0", json!({}));
        for (i, colour) in self.colours.iter().enumerate() {
            let entered = Some(if i == 0 { START } else { self.released(i - 1) });
            let returned = (i < finished).then(|| self.released(i));
            let released = returned.or_else(|| (tick.point == Quantum).then_some(self.released(i)));
            let leaf = if *colour == "ink" { "darkened" } else { "pale" };
            let data = json!({"lot":i+1,"shade":colour});
            let call = |depth| {
                json!({"lot":i+1,"shade":colour,
                                      "outcome":if depth==self.layers { leaf } else { "ready" }})
            };
            let mut path = format!("sheet{i}");
            let next = if i + 1 == self.colours.len() {
                "finish".into()
            } else {
                format!("load{}", i + 1)
            };
            entry(&path, returned, &next, call(0));
            for layer in 0..self.layers {
                entry(&format!("{path}/enter"), entered, "send", json!({}));
                path += "/turn";
                entry(&path, returned, "take", call(layer + 1));
            }
            entry(&format!("{path}/enter"), entered, "pause", json!({}));
            entry(&format!("{path}/rest"), released, "check", json!({}));
            if released.is_none() {
                break;
            }
            let dark = *colour == "ink";
            entry(
                &format!("{path}/sort"),
                released,
                if dark { "dark" } else { "light" },
                json!({}),
            );
            if dark {
                let stamps = if tick.point == Quantum {
                    10
                } else {
                    self.stamps
                };
                for n in 0..stamps {
                    let mark = format!("{path}/mark{n}");
                    entry(
                        &mark,
                        released,
                        &format!("after{n}"),
                        json!({"outcome":"ready"}),
                    );
                    entry(&format!("{mark}/enter"), released, "seal", json!({}));
                    entry(&format!("{mark}/ready"), released, "", json!({}));
                }
            }
            if tick.point == Quantum {
                break;
            }
            entry(&format!("{path}/{leaf}"), returned, "", data.clone());
            for _ in 0..self.layers {
                path.truncate(path.rfind('/').unwrap());
                entry(&format!("{path}/ready"), returned, "", data.clone());
            }
        }
        if tick.point == Done {
            let end_time = Some(self.released(finished - 1));
            entry(
                "sort",
                end_time,
                if self.end() == "stacked" {
                    "light"
                } else {
                    "dark"
                },
                json!({}),
            );
            entry(self.end(), end_time, "", json!({}));
        }
        assert!(route.next().is_none() && records.is_empty());
    }
}
