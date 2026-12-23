//! Pure-Rust 5-field Cron schedule parser and field matcher for Waybook SOPs.

use std::collections::BTreeSet;

use crate::model::SpecError;

/// Validated standard 5-field Cron expression (`minute hour day_of_month month day_of_week`).
///
/// Supports `*`, `*/step`, single values, ranges (`a-b`), stepped ranges (`a-b/step`),
/// and comma-separated lists. Both `0` and `7` represent Sunday in `day_of_week`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronSchedule {
    raw: String,
    minutes: BTreeSet<u32>,
    hours: BTreeSet<u32>,
    days_of_month: BTreeSet<u32>,
    months: BTreeSet<u32>,
    days_of_week: BTreeSet<u32>,
}

impl CronSchedule {
    /// Parses and validates a 5-field Cron expression.
    pub fn parse(raw: &str) -> Result<Self, SpecError> {
        let trimmed = raw.trim();
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(SpecError::InvalidField {
                field: "schedule",
                detail: format!(
                    "expected 5-field cron expression (min hour dom month dow), got '{}'",
                    trimmed
                ),
            });
        }
        let minutes = parse_cron_field(fields[0], 0, 59, false)?;
        let hours = parse_cron_field(fields[1], 0, 23, false)?;
        let days_of_month = parse_cron_field(fields[2], 1, 31, false)?;
        let months = parse_cron_field(fields[3], 1, 12, false)?;
        let days_of_week = parse_cron_field(fields[4], 0, 7, true)?;

        Ok(Self {
            raw: trimmed.to_string(),
            minutes,
            hours,
            days_of_month,
            months,
            days_of_week,
        })
    }

    /// Returns the trimmed Cron expression text.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns `true` if `(minute, hour, day_of_month, month, day_of_week)` matches this schedule.
    ///
    /// `day_of_week` accepts `0` or `7` for Sunday, `1` for Monday, ..., `6` for Saturday.
    pub fn matches_fields(
        &self,
        minute: u32,
        hour: u32,
        day_of_month: u32,
        month: u32,
        day_of_week: u32,
    ) -> bool {
        let normalized_dow = if day_of_week == 7 { 0 } else { day_of_week };
        self.minutes.contains(&minute)
            && self.hours.contains(&hour)
            && self.days_of_month.contains(&day_of_month)
            && self.months.contains(&month)
            && self.days_of_week.contains(&normalized_dow)
    }
}

fn parse_cron_field(
    field: &str,
    min: u32,
    max: u32,
    map_seven_to_zero: bool,
) -> Result<BTreeSet<u32>, SpecError> {
    if field.is_empty() {
        return Err(SpecError::InvalidField {
            field: "schedule",
            detail: "empty cron field".into(),
        });
    }
    let mut values = BTreeSet::new();
    for segment in field.split(',') {
        if segment.is_empty() {
            return Err(SpecError::InvalidField {
                field: "schedule",
                detail: format!("empty item in cron field '{field}'"),
            });
        }
        let (range_part, step) = match segment.split_once('/') {
            Some((lhs, rhs)) => {
                let s = rhs.parse::<u32>().map_err(|_| SpecError::InvalidField {
                    field: "schedule",
                    detail: format!("invalid cron step '{rhs}'"),
                })?;
                if s == 0 {
                    return Err(SpecError::InvalidField {
                        field: "schedule",
                        detail: "cron step must be greater than 0".into(),
                    });
                }
                (lhs, s)
            }
            None => (segment, 1),
        };

        let (start, end) = if range_part == "*" {
            let effective_max = if map_seven_to_zero { 6 } else { max };
            (min, effective_max)
        } else if let Some((a, b)) = range_part.split_once('-') {
            let lo = parse_cron_number(a, min, max)?;
            let hi = parse_cron_number(b, min, max)?;
            if lo > hi {
                return Err(SpecError::InvalidField {
                    field: "schedule",
                    detail: format!("cron range start exceeds end in '{segment}'"),
                });
            }
            (lo, hi)
        } else {
            let single = parse_cron_number(range_part, min, max)?;
            if segment.contains('/') {
                let effective_max = if map_seven_to_zero { 6 } else { max };
                (single, effective_max)
            } else {
                (single, single)
            }
        };

        let mut cur = start;
        while cur <= end {
            let val = if map_seven_to_zero && cur == 7 {
                0
            } else {
                cur
            };
            values.insert(val);
            match cur.checked_add(step) {
                Some(next) => cur = next,
                None => break,
            }
        }
    }

    if values.is_empty() {
        return Err(SpecError::InvalidField {
            field: "schedule",
            detail: format!("cron field '{field}' matched no values"),
        });
    }
    Ok(values)
}

fn parse_cron_number(raw: &str, min: u32, max: u32) -> Result<u32, SpecError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SpecError::InvalidField {
            field: "schedule",
            detail: format!("invalid cron number '{raw}'"),
        });
    }
    let val = raw.parse::<u32>().map_err(|_| SpecError::InvalidField {
        field: "schedule",
        detail: format!("invalid cron number '{raw}'"),
    })?;
    if val < min || val > max {
        return Err(SpecError::InvalidField {
            field: "schedule",
            detail: format!("cron value {val} out of bounds {min}..={max}"),
        });
    }
    Ok(val)
}
