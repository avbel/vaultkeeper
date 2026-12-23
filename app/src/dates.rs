//! Dates as the user's language writes them. Month names and the order of the parts come from the
//! catalog; times are always 24-hour.

use chrono::{Datelike, NaiveDate, NaiveDateTime};
use vk_i18n::{Message, msg};

/// The name as used next to a day, which many languages inflect.
fn month(date: NaiveDate) -> Message {
    msg(match date.month() {
        1 => "date-month-1",
        2 => "date-month-2",
        3 => "date-month-3",
        4 => "date-month-4",
        5 => "date-month-5",
        6 => "date-month-6",
        7 => "date-month-7",
        8 => "date-month-8",
        9 => "date-month-9",
        10 => "date-month-10",
        11 => "date-month-11",
        _ => "date-month-12",
    })
}

/// `14:05`
#[must_use]
pub fn clock(time: NaiveDateTime) -> String {
    time.format("%H:%M").to_string()
}

fn day_month_message(date: NaiveDate) -> Message {
    msg("date-day-month")
        .with("day", date.day().to_string())
        .with("month", month(date))
}

/// `3 Dec`
#[must_use]
pub fn day_month(date: NaiveDate) -> String {
    day_month_message(date).to_string()
}

fn day_month_year_message(date: NaiveDate) -> Message {
    msg("date-day-month-year")
        .with("day", date.day().to_string())
        .with("month", month(date))
        .with("year", date.year().to_string())
}

/// `3 Dec 2026`
#[must_use]
pub fn day_month_year(date: NaiveDate) -> String {
    day_month_year_message(date).to_string()
}

fn with_time(date: Message, time: NaiveDateTime) -> String {
    msg("date-with-time")
        .with("date", date)
        .with("time", clock(time))
        .to_string()
}

/// `3 Dec, 14:05`
#[must_use]
pub fn day_month_time(time: NaiveDateTime) -> String {
    with_time(day_month_message(time.date()), time)
}

/// `3 Dec 2026, 14:05`
#[must_use]
pub fn full(time: NaiveDateTime) -> String {
    with_time(day_month_year_message(time.date()), time)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn english_dates_read_day_month_year() {
        let time = NaiveDate::from_ymd_opt(2026, 12, 3)
            .and_then(|date| date.and_hms_opt(9, 5, 0))
            .expect("a valid date");
        assert_eq!(clock(time), "09:05");
        assert_eq!(day_month(time.date()), "3 Dec");
        assert_eq!(day_month_year(time.date()), "3 Dec 2026");
        assert_eq!(day_month_time(time), "3 Dec, 09:05");
        assert_eq!(full(time), "3 Dec 2026, 09:05");
    }

    #[test]
    fn every_month_has_a_name() {
        let names: Vec<String> = (1..=12)
            .filter_map(|month| NaiveDate::from_ymd_opt(2026, month, 1))
            .map(|date| month(date).to_string())
            .collect();
        assert_eq!(
            names.join(" "),
            "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec"
        );
    }
}
