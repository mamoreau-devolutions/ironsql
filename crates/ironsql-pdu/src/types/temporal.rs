//! Date and time values ([MS-TDS] 2.2.5.5.1.8).

use core::fmt;

/// Days between 0001-01-01 and 1970-01-01 in the proleptic Gregorian calendar.
const UNIX_EPOCH_DAYS: i64 = 719_162;
/// Days between 0001-01-01 and 1900-01-01.
const SQL_EPOCH_DAYS: i64 = 693_595;

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = i64::from((month + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Proleptic Gregorian date for a number of days since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let month = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if month <= 2 { y + 1 } else { y }, month, day)
}

fn is_valid_ymd(year: i32, month: u32, day: u32) -> bool {
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    day <= days_in_month
}

/// A `date`: days since 0001-01-01.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Date {
    days: u32,
}

impl Date {
    /// Largest valid value (9999-12-31).
    pub const MAX_DAYS: u32 = 3_652_058;

    pub fn from_days(days: u32) -> Option<Self> {
        (days <= Self::MAX_DAYS).then_some(Self { days })
    }

    pub fn from_ymd(year: i32, month: u32, day: u32) -> Option<Self> {
        if !(1..=9999).contains(&year) || !is_valid_ymd(year, month, day) {
            return None;
        }
        let days = days_from_civil(i64::from(year), month, day) + UNIX_EPOCH_DAYS;
        Self::from_days(u32::try_from(days).ok()?)
    }

    /// Days since 0001-01-01.
    pub fn days(self) -> u32 {
        self.days
    }

    /// Returns `(year, month, day)`.
    pub fn ymd(self) -> (i32, u32, u32) {
        let (y, m, d) = civil_from_days(i64::from(self.days) - UNIX_EPOCH_DAYS);
        (i32::try_from(y).unwrap_or(1), m, d)
    }

    /// Days since 1970-01-01 (negative before).
    pub fn unix_days(self) -> i64 {
        i64::from(self.days) - UNIX_EPOCH_DAYS
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (y, m, d) = self.ymd();
        write!(f, "{y:04}-{m:02}-{d:02}")
    }
}

/// A `time(n)`: number of `10^-scale` second increments since midnight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Time {
    increments: u64,
    scale: u8,
}

impl Time {
    pub fn new(increments: u64, scale: u8) -> Option<Self> {
        if scale > 7 {
            return None;
        }
        let per_day = 86_400 * 10u64.pow(u32::from(scale));
        (increments < per_day).then_some(Self { increments, scale })
    }

    /// Builds a `time(7)` from its components.
    pub fn from_hms_nano(hour: u32, minute: u32, second: u32, nanos: u32) -> Option<Self> {
        if hour >= 24 || minute >= 60 || second >= 60 || nanos >= 1_000_000_000 {
            return None;
        }
        let secs = u64::from(hour) * 3600 + u64::from(minute) * 60 + u64::from(second);
        Self::new(secs * 10_000_000 + u64::from(nanos) / 100, 7)
    }

    pub fn increments(self) -> u64 {
        self.increments
    }

    pub fn scale(self) -> u8 {
        self.scale
    }

    /// Nanoseconds since midnight.
    pub fn nanos(self) -> u64 {
        self.increments * 10u64.pow(9 - u32::from(self.scale))
    }

    /// Converts to another scale, truncating extra precision.
    pub fn rescale(self, scale: u8) -> Self {
        let scale = scale.min(7);
        let increments = if scale >= self.scale {
            self.increments * 10u64.pow(u32::from(scale - self.scale))
        } else {
            self.increments / 10u64.pow(u32::from(self.scale - scale))
        };
        Self { increments, scale }
    }

    /// Wire size of the time part for a scale.
    pub fn wire_size(scale: u8) -> usize {
        match scale {
            0..=2 => 3,
            3..=4 => 4,
            _ => 5,
        }
    }

    /// Returns `(hour, minute, second, nanosecond)`.
    pub fn hms_nano(self) -> (u32, u32, u32, u32) {
        let nanos = self.nanos();
        let secs = nanos / 1_000_000_000;
        let sub = u32::try_from(nanos % 1_000_000_000).unwrap_or(0);
        let h = u32::try_from(secs / 3600).unwrap_or(0);
        let m = u32::try_from((secs / 60) % 60).unwrap_or(0);
        let s = u32::try_from(secs % 60).unwrap_or(0);
        (h, m, s, sub)
    }
}

impl fmt::Display for Time {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (h, m, s, nanos) = self.hms_nano();
        write!(f, "{h:02}:{m:02}:{s:02}")?;
        if self.scale > 0 {
            let digits = usize::from(self.scale);
            let fraction = format!("{:09}", nanos);
            write!(f, ".{}", fraction.get(..digits).unwrap_or(&fraction))?;
        }
        Ok(())
    }
}

/// A `datetime2(n)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DateTime2 {
    pub date: Date,
    pub time: Time,
}

impl DateTime2 {
    pub fn new(date: Date, time: Time) -> Self {
        Self { date, time }
    }

    /// Nanoseconds since 1970-01-01T00:00:00.
    pub fn unix_nanos(self) -> i128 {
        i128::from(self.date.unix_days()) * 86_400_000_000_000 + i128::from(self.time.nanos())
    }
}

impl fmt::Display for DateTime2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.date, self.time)
    }
}

/// A `datetimeoffset(n)`: a UTC `datetime2` and the offset to local time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DateTimeOffset {
    /// The UTC date and time.
    pub utc: DateTime2,
    /// Offset from UTC, in minutes (-840..=840).
    pub offset_minutes: i16,
}

impl DateTimeOffset {
    /// The local date and time (UTC + offset).
    pub fn local(&self) -> DateTime2 {
        let scale = self.utc.time.scale();
        let unit = 10i128.pow(u32::from(scale));
        let per_day = 86_400 * unit;
        let total = i128::from(self.utc.date.days()) * per_day
            + i128::from(self.utc.time.increments())
            + i128::from(self.offset_minutes) * 60 * unit;
        let days = total.div_euclid(per_day);
        let rem = total.rem_euclid(per_day);
        let date = Date::from_days(u32::try_from(days).unwrap_or(0)).unwrap_or(self.utc.date);
        let time = Time::new(u64::try_from(rem).unwrap_or(0), scale).unwrap_or(self.utc.time);
        DateTime2::new(date, time)
    }
}

impl fmt::Display for DateTimeOffset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.offset_minutes < 0 { '-' } else { '+' };
        let abs = self.offset_minutes.unsigned_abs();
        write!(f, "{} {sign}{:02}:{:02}", self.local(), abs / 60, abs % 60)
    }
}

/// A legacy `datetime`: days since 1900-01-01 and 1/300 second ticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DateTime {
    pub days: i32,
    /// Three-hundredths of a second since midnight.
    pub ticks: u32,
}

impl DateTime {
    /// Converts to a `datetime2(7)`.
    pub fn to_datetime2(self) -> DateTime2 {
        let days = i64::from(self.days) + SQL_EPOCH_DAYS;
        let date = Date::from_days(u32::try_from(days).unwrap_or(0)).unwrap_or(Date { days: 0 });
        // 1 tick = 1/300 s = 33_333.33 increments of 100ns; round to nearest.
        let increments = (u64::from(self.ticks) * 10_000_000 * 2 + 300) / 600;
        let time = Time::new(increments.min(863_999_999_999), 7).unwrap_or(Time {
            increments: 0,
            scale: 7,
        });
        DateTime2::new(date, time)
    }

    /// Converts from a date and time, rounding to the nearest tick.
    pub fn from_datetime2(value: DateTime2) -> Option<Self> {
        let days = i32::try_from(i64::from(value.date.days()) - SQL_EPOCH_DAYS).ok()?;
        let nanos = value.time.nanos();
        let ticks = u32::try_from((nanos * 300 + 500_000_000) / 1_000_000_000).ok()?;
        Some(Self { days, ticks })
    }
}

impl fmt::Display for DateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let dt = self.to_datetime2();
        let (h, m, s, nanos) = dt.time.hms_nano();
        write!(f, "{} {h:02}:{m:02}:{s:02}.{:03}", dt.date, nanos / 1_000_000)
    }
}

/// A legacy `smalldatetime`: days since 1900-01-01 and minutes since midnight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SmallDateTime {
    pub days: u16,
    pub minutes: u16,
}

impl SmallDateTime {
    pub fn to_datetime2(self) -> DateTime2 {
        let days = i64::from(self.days) + SQL_EPOCH_DAYS;
        let date = Date::from_days(u32::try_from(days).unwrap_or(0)).unwrap_or(Date { days: 0 });
        let time = Time::new(u64::from(self.minutes) * 60, 0).unwrap_or(Time {
            increments: 0,
            scale: 0,
        });
        DateTime2::new(date, time)
    }
}

impl fmt::Display for SmallDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let dt = self.to_datetime2();
        let (h, m, _, _) = dt.time.hms_nano();
        write!(f, "{} {h:02}:{m:02}:00", dt.date)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_conversions() {
        assert_eq!(Date::from_ymd(1, 1, 1).unwrap().days(), 0);
        assert_eq!(Date::from_ymd(9999, 12, 31).unwrap().days(), Date::MAX_DAYS);
        let d = Date::from_ymd(2024, 2, 29).unwrap();
        assert_eq!(d.ymd(), (2024, 2, 29));
        assert_eq!(d.to_string(), "2024-02-29");
        assert!(Date::from_ymd(2023, 2, 29).is_none());
        assert_eq!(Date::from_ymd(1900, 1, 1).unwrap().days(), 693_595);
    }

    #[test]
    fn time_display() {
        let t = Time::from_hms_nano(13, 14, 15, 123_456_700).unwrap();
        assert_eq!(t.to_string(), "13:14:15.1234567");
        assert_eq!(t.rescale(3).to_string(), "13:14:15.123");
    }

    #[test]
    fn legacy_datetime() {
        // 2000-01-01 00:00:01.000 = day 36524, 300 ticks.
        let dt = DateTime {
            days: 36_524,
            ticks: 300,
        };
        assert_eq!(dt.to_string(), "2000-01-01 00:00:01.000");
        assert_eq!(DateTime::from_datetime2(dt.to_datetime2()), Some(dt));
    }

    #[test]
    fn offset_local() {
        let utc = DateTime2::new(
            Date::from_ymd(2024, 1, 1).unwrap(),
            Time::from_hms_nano(1, 0, 0, 0).unwrap(),
        );
        let dto = DateTimeOffset {
            utc,
            offset_minutes: -300,
        };
        assert_eq!(dto.to_string(), "2023-12-31 20:00:00.0000000 -05:00");
    }
}
