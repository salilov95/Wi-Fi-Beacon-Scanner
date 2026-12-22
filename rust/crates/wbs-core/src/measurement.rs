//! Reception times belong to live measurements only. Saved snapshots retain their existing format.
use crate::app::{pick, ScanError};
use crate::json::Value;
use crate::model::Bss;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Completion {
    Notified,
    TimedOut,
    Unavailable(u32),
}

#[derive(Debug)]
pub struct Measurement {
    pub completion: Completion,
    pub cached: usize,
    pub skipped_unknown: usize,
    /// Unix timestamps aligned with the accepted BSS rows. None means unavailable.
    pub received: Vec<Option<f64>>,
}

impl Measurement {
    pub fn to_value(&self) -> Value {
        let (mode, code) = match self.completion {
            Completion::Notified => ("confirmed", None),
            Completion::TimedOut => ("timeout", None),
            Completion::Unavailable(rc) => ("unavailable", Some(rc as i64)),
        };
        Value::Obj(vec![
            ("mode".into(), mode.into()),
            ("code".into(), code.into()),
            ("cached".into(), self.cached.into()),
            ("skipped_unknown".into(), self.skipped_unknown.into()),
            (
                "received".into(),
                Value::Arr(self.received.iter().copied().map(Value::from).collect()),
            ),
        ])
    }
}

fn host_time(ticks: u64, read_at: f64) -> Option<f64> {
    let unix = ticks.checked_sub(116_444_736_000_000_000)? as f64 / 10_000_000.0;
    (unix > 0.0 && unix <= read_at).then_some(unix)
}

/// Keep rows with missing timestamps only after a confirmed scan. Never count an
/// old reception twice, even if Windows reports successful scan completion.
pub fn select_rows(
    rows: Vec<(Bss, u64)>,
    started: f64,
    read_at: f64,
    completion: Completion,
) -> Result<(Vec<Bss>, Measurement), ScanError> {
    let mut accepted = Vec::with_capacity(rows.len());
    let mut info = Measurement {
        completion,
        cached: 0,
        skipped_unknown: 0,
        received: Vec::new(),
    };
    let mut unknown = 0;
    for (row, ticks) in rows {
        let received = host_time(ticks, read_at);
        if received.is_some_and(|t| t < started) {
            info.cached += 1;
            continue;
        }
        if received.is_none() && completion != Completion::Notified {
            unknown += 1;
            continue;
        }
        info.received.push(received);
        accepted.push(row);
    }
    if accepted.is_empty() && (info.cached > 0 || completion != Completion::Notified) {
        let reason = match completion {
            Completion::Notified => pick("Windows вернула только кэш", "Windows returned only cached data"),
            Completion::TimedOut => pick("Нет подтверждения скана", "Scan confirmation timed out"),
            Completion::Unavailable(code) => format!("WlanRegisterNotification ({code})"),
        };
        return Err(ScanError::new(format!(
            "{reason}. {} {}. {} {unknown}.",
            pick("Из кэша пропущено", "Cached rows skipped"),
            info.cached,
            pick("Без времени приёма", "Without reception time")
        )));
    }
    info.skipped_unknown = unknown;
    Ok((accepted, info))
}
