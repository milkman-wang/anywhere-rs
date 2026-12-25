//! Writes the tunnel's log entries to standard error, one line each.

use std::collections::HashMap;
use std::io::Write;
use std::time::{Duration, Instant, SystemTime};

use anywhere_core::utilities::log_buffer::{LogBuffer, LogEntry, LogLevel};

const INTERVAL: Duration = Duration::from_secs(1);
/// Routers keep logs in memory, and a node that is down fails every connection. Within one window,
/// print a few entries for each cause and count the rest.
const WINDOW: Duration = Duration::from_secs(60);
const PER_CAUSE: usize = 3;
const PER_WINDOW: usize = 60;
const MAX_LINE: usize = 500;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Threshold(Option<LogLevel>);

impl Default for Threshold {
    fn default() -> Self {
        Self(Some(LogLevel::Warning))
    }
}

impl Threshold {
    pub fn parse(name: &str) -> Option<Self> {
        Some(Self(match name {
            "off" => None,
            "error" => Some(LogLevel::Error),
            "warn" => Some(LogLevel::Warning),
            "info" => Some(LogLevel::Info),
            _ => return None,
        }))
    }
}

/// Prints new entries until dropped, and the remaining ones then.
pub struct Printer {
    logs: LogBuffer,
    limiter: Limiter,
    zone: Zone,
}

impl Printer {
    pub fn new(logs: LogBuffer, threshold: Threshold) -> Self {
        Self {
            logs,
            limiter: Limiter::new(threshold),
            zone: Zone::local(),
        }
    }

    pub async fn run(&mut self) {
        let mut timer = tokio::time::interval(INTERVAL);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            timer.tick().await;
            self.print(false);
        }
    }

    fn print(&mut self, last: bool) {
        let now = SystemTime::now();
        let mut text = String::new();
        for (time, line) in self
            .limiter
            .admit(self.logs.drain(), Instant::now(), now, last)
        {
            text.push_str(&self.zone.format(time));
            text.push(' ');
            // Errors can quote what a server sent.
            text.extend(
                line.chars()
                    .take(MAX_LINE)
                    .map(|c| if c.is_control() { ' ' } else { c }),
            );
            text.push('\n');
        }
        if !text.is_empty() {
            let _ = std::io::stderr().write_all(text.as_bytes());
        }
    }
}

impl Drop for Printer {
    fn drop(&mut self) {
        self.print(true);
    }
}

struct Limiter {
    threshold: Threshold,
    opened: Option<Instant>,
    printed: usize,
    /// The entries printed and hidden for each cause.
    causes: HashMap<String, (usize, usize)>,
    others: usize,
}

impl Limiter {
    fn new(threshold: Threshold) -> Self {
        Self {
            threshold,
            opened: None,
            printed: 0,
            causes: HashMap::new(),
            others: 0,
        }
    }

    fn admit(
        &mut self,
        entries: Vec<LogEntry>,
        now: Instant,
        time: SystemTime,
        last: bool,
    ) -> Vec<(SystemTime, String)> {
        let mut lines = Vec::new();
        if self
            .opened
            .is_some_and(|opened| now.duration_since(opened) >= WINDOW)
        {
            self.close(time, &mut lines);
        }
        for entry in entries {
            if self.threshold.0.is_none_or(|minimum| entry.level < minimum) {
                continue;
            }
            self.opened.get_or_insert(now);
            let key = cause(&entry);
            if !self.causes.contains_key(&key) && self.printed >= PER_WINDOW {
                self.others += entry.count;
                continue;
            }
            let (printed, hidden) = self.causes.entry(key).or_default();
            *hidden += entry.count;
            if *printed < PER_CAUSE && self.printed < PER_WINDOW {
                *printed += 1;
                *hidden -= 1;
                self.printed += 1;
                lines.push((entry.timestamp, describe(&entry)));
            }
        }
        if last {
            self.close(time, &mut lines);
        }
        lines
    }

    /// Ends the window by counting what it did not print.
    fn close(&mut self, time: SystemTime, lines: &mut Vec<(SystemTime, String)>) {
        self.opened = None;
        self.printed = 0;
        for (cause, (_, hidden)) in self.causes.drain() {
            if hidden > 0 {
                lines.push((time, format!("{hidden} more: {cause}")));
            }
        }
        let others = std::mem::take(&mut self.others);
        if others > 0 {
            lines.push((time, format!("{others} more entries of other kinds")));
        }
    }
}

fn level(entry: &LogEntry) -> &'static str {
    match entry.level {
        LogLevel::Info => "[Info]",
        LogLevel::Warning => "[Warning]",
        LogLevel::Error => "[Error]",
    }
}

fn cause(entry: &LogEntry) -> String {
    let mut text = format!("{} {}", level(entry), entry.scope);
    if !entry.message.is_empty() {
        text = format!("{text} {}", entry.message);
    }
    if let Some(cause) = &entry.cause {
        // A resolver that is down fails with a different name each time.
        let host = entry
            .subject
            .as_deref()
            .and_then(|subject| subject.split(' ').next())
            .map(|subject| subject.rsplit_once(':').map_or(subject, |(host, _)| host))
            .filter(|host| !host.is_empty());
        let cause = host.map_or_else(|| cause.clone(), |host| cause.replace(host, "host"));
        text = format!("{text}: {cause}");
    }
    text
}

fn describe(entry: &LogEntry) -> String {
    let mut text = format!("{} {}", level(entry), entry.scope);
    for part in [Some(&entry.message), entry.subject.as_ref()]
        .into_iter()
        .flatten()
        .filter(|part| !part.is_empty())
    {
        text = format!("{text} {part}");
    }
    if let Some(cause) = &entry.cause {
        text.push_str(": ");
        if let Some(layer) = entry.layer.as_ref().filter(|layer| **layer != entry.scope) {
            text = format!("{text}{layer} ");
        }
        text.push_str(cause);
    }
    for frame in &entry.trace {
        text = format!("{text} < {}", frame.description());
    }
    text
}

/// The offset from UTC in seconds. Unknown zones, and ones with daylight saving time, use UTC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Zone(Option<i64>);

impl Zone {
    /// OpenWrt keeps a POSIX zone in `/etc/TZ` and has no zone database.
    fn local() -> Self {
        std::env::var("TZ")
            .or_else(|_| std::fs::read_to_string("/etc/TZ"))
            .map_or_else(|_| Self::default(), |zone| Self::parse(zone.trim()))
    }

    /// Reads zones such as `CST-8` or `<+0530>-5:30`, whose sign is the opposite of the offset's.
    fn parse(zone: &str) -> Self {
        let offset = match zone.strip_prefix('<') {
            Some(rest) => rest.split_once('>').map(|(_, offset)| offset),
            None => zone
                .find(|c: char| !c.is_ascii_alphabetic())
                .filter(|&length| length >= 3)
                .map(|length| &zone[length..]),
        };
        Self(offset.and_then(|offset| {
            let (sign, offset) = match offset.strip_prefix('-') {
                Some(rest) => (1, rest),
                None => (-1, offset.strip_prefix('+').unwrap_or(offset)),
            };
            let (hours, minutes) = offset.split_once(':').unwrap_or((offset, "0"));
            let hours = hours.parse::<u8>().ok().filter(|hours| *hours <= 24)?;
            let minutes = minutes.parse::<u8>().ok().filter(|minutes| *minutes < 60)?;
            Some(sign * (i64::from(hours) * 3600 + i64::from(minutes) * 60))
        }))
    }

    fn format(self, time: SystemTime) -> String {
        let seconds = time
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs().cast_signed())
            + self.0.unwrap_or_default();
        let (days, second) = (seconds.div_euclid(86400), seconds.rem_euclid(86400));
        // Count from March 1 of year 0, so that leap days end each year.
        let days = days + 719_468;
        let (era, day) = (days.div_euclid(146_097), days.rem_euclid(146_097));
        let year = (day - day / 1460 + day / 36524 - day / 146_096) / 365;
        let day = day - (365 * year + year / 4 - year / 100);
        let month = (5 * day + 2) / 153;
        let day = day - (153 * month + 2) / 5 + 1;
        let month = if month < 10 { month + 3 } else { month - 9 };
        let year = era * 400 + year + i64::from(month <= 2);
        format!(
            "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}{}",
            second / 3600,
            second / 60 % 60,
            second % 60,
            if self.0.is_some() { "" } else { "Z" }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anywhere_core::LogScope;

    fn entry(level: LogLevel, message: &str, subject: usize) -> LogEntry {
        let mut entry = LogEntry::new(level, LogScope::TCP, message);
        entry.subject = Some(format!("host{subject}:443"));
        entry
    }

    fn admit(limiter: &mut Limiter, entries: Vec<LogEntry>, now: Instant) -> Vec<String> {
        limiter
            .admit(entries, now, SystemTime::UNIX_EPOCH, false)
            .into_iter()
            .map(|(_, line)| line)
            .collect()
    }

    #[test]
    fn repeated_causes_are_counted() {
        let mut limiter = Limiter::new(Threshold::default());
        let start = Instant::now();
        let failures = |count| {
            (0..count)
                .map(|i| entry(LogLevel::Error, "Connection failed", i))
                .collect()
        };
        assert_eq!(
            admit(&mut limiter, failures(200), start),
            [0, 1, 2].map(|i| format!("[Error] TCP Connection failed host{i}:443"))
        );
        assert!(admit(&mut limiter, failures(10), start + WINDOW / 2).is_empty());
        assert_eq!(
            admit(&mut limiter, vec![], start + WINDOW),
            ["207 more: [Error] TCP Connection failed"]
        );
        assert!(admit(&mut limiter, vec![], start + 2 * WINDOW).is_empty());
        assert_eq!(
            admit(&mut limiter, failures(1), start + 2 * WINDOW).len(),
            1
        );
    }

    #[test]
    fn hosts_do_not_make_causes_differ() {
        let mut limiter = Limiter::new(Threshold::default());
        for suffix in [":443", " via DoH resolver"] {
            let entries = (0..50)
                .map(|i| LogEntry {
                    subject: Some(format!("host{i}{suffix}")),
                    cause: Some(format!("resolution failed for host{i} (HTTP 503)")),
                    ..entry(LogLevel::Error, suffix, i)
                })
                .collect();
            assert_eq!(
                admit(&mut limiter, entries, Instant::now()).len(),
                PER_CAUSE
            );
        }
    }

    #[test]
    fn identical_entries_and_the_last_batch_are_counted() {
        let logs = LogBuffer::default();
        for _ in 0..100 {
            logs.append(entry(LogLevel::Error, "Connect failed", 0));
        }
        let mut limiter = Limiter::new(Threshold::default());
        let start = Instant::now();
        assert_eq!(admit(&mut limiter, logs.drain(), start).len(), 1);
        for i in 0..5 {
            logs.append(entry(LogLevel::Error, "Connect failed", i));
        }
        let lines = limiter.admit(logs.drain(), start, SystemTime::UNIX_EPOCH, true);
        let lines: Vec<_> = lines.into_iter().map(|(_, line)| line).collect();
        assert_eq!(
            lines,
            [
                "[Error] TCP Connect failed host0:443",
                "[Error] TCP Connect failed host1:443",
                "102 more: [Error] TCP Connect failed"
            ]
        );
    }

    #[test]
    fn a_window_has_a_line_limit() {
        let mut limiter = Limiter::new(Threshold::default());
        let start = Instant::now();
        let entries = (0..PER_WINDOW + 25)
            .map(|i| entry(LogLevel::Error, &format!("kind {i}"), i))
            .collect();
        assert_eq!(admit(&mut limiter, entries, start).len(), PER_WINDOW);
        assert_eq!(limiter.causes.len(), PER_WINDOW);
        assert_eq!(
            admit(&mut limiter, vec![], start + WINDOW),
            ["25 more entries of other kinds"]
        );
    }

    #[test]
    fn levels_below_the_threshold_are_skipped() {
        for (name, expected) in [("off", 0), ("error", 1), ("warn", 2), ("info", 3)] {
            let mut limiter = Limiter::new(Threshold::parse(name).unwrap());
            let entries = [LogLevel::Info, LogLevel::Warning, LogLevel::Error]
                .map(|level| entry(level, "x", 0))
                .to_vec();
            assert_eq!(
                admit(&mut limiter, entries, Instant::now()).len(),
                expected,
                "{name}"
            );
        }
        assert_eq!(Threshold::parse("debug"), None);
    }

    #[test]
    fn zones() {
        for (zone, offset) in [
            ("CST-8", Some(28800)),
            ("JST-9", Some(32400)),
            ("UTC0", Some(0)),
            ("<+0530>-5:30", Some(19800)),
            ("<-03>3", Some(-10800)),
            ("EST5EDT,M3.2.0,M11.1.0", None),
            ("Asia/Shanghai", None),
            ("UTC", None),
            ("", None),
        ] {
            assert_eq!(Zone::parse(zone), Zone(offset), "{zone}");
        }
    }

    #[test]
    fn local_time() {
        let at = |seconds| SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
        let china = Zone::parse("CST-8");
        assert_eq!(china.format(at(1_798_185_667)), "2026-12-25 16:01:07");
        assert_eq!(china.format(at(1_709_136_000)), "2024-02-29 00:00:00");
        assert_eq!(
            Zone::default().format(at(1_767_225_599)),
            "2025-12-31 23:59:59Z"
        );
        assert_eq!(
            Zone::default().format(at(951_782_400)),
            "2000-02-29 00:00:00Z"
        );
    }
}
