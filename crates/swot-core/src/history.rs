//! Finding state derived from retained scan snapshots, in scan order.

use crate::diff::{Snapshot, advisories_rechecked, finding_key, header_rechecked};
use crate::model::{Asset, Finding};
use serde::Serialize;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Found,
    StillPresent,
    NotRechecked,
    Resolved,
    Reappeared,
}

#[derive(Serialize)]
struct Point {
    scan: i64,
    #[serde(with = "time::serde::rfc3339")]
    at: OffsetDateTime,
    state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    finding: Option<usize>,
}

#[derive(Serialize)]
pub struct History {
    pub id: String,
    pub truncated: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    pub first_seen: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_seen: Option<OffsetDateTime>,
    points: Vec<Point>,
    #[serde(skip)]
    resolved: bool,
    #[serde(skip)]
    key: (String, String, String, String),
}

pub fn finding_id(target: &str, finding: &Finding) -> String {
    let encoded = serde_json::to_vec(&(target, finding_key(finding))).expect("strings serialize");
    hex::encode(Sha256::digest(encoded))
}

impl History {
    pub fn new(target: &str, finding: &Finding) -> Self {
        let key = finding_key(finding);
        Self {
            id: finding_id(target, finding),
            key,
            truncated: false,
            first_seen: None,
            last_seen: None,
            points: Vec::new(),
            resolved: false,
        }
    }

    pub fn observe(&mut self, scan: i64, finished: bool, snapshot: &Snapshot, finding: &Finding) {
        let index = snapshot
            .findings
            .iter()
            .position(|f| finding_key(f) == self.key);
        let at = snapshot.finished;
        let state = if index.is_some() {
            let state = if self.first_seen.is_none() {
                self.first_seen = Some(at);
                State::Found
            } else if self.resolved {
                State::Reappeared
            } else {
                State::StillPresent
            };
            self.last_seen = Some(at);
            self.resolved = false;
            state
        } else if self.first_seen.is_none() {
            return;
        } else {
            let asset = finding
                .asset
                .as_deref()
                .and_then(|id| snapshot.assets.iter().find(|asset| Asset::id(asset) == id));
            let rechecked = snapshot.module_ran(&finding.module) != Some(false)
                && match finding.module.as_str() {
                    "advisories" => advisories_rechecked(&snapshot.assets),
                    _ => header_rechecked(finding, |_| asset),
                };
            if finished && rechecked {
                self.resolved = true;
                State::Resolved
            } else {
                State::NotRechecked
            }
        };
        self.points.push(Point {
            scan,
            at,
            state,
            finding: index,
        });
    }
}
