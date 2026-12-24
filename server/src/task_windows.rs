use chrono::{DateTime, NaiveDateTime, Utc};
use postgres::GenericClient;
use serde::Serialize;

use crate::auth::AuthError;

const WEEK: i32 = 7 * 1440;

fn invalid(message: &str) -> AuthError {
    AuthError::InvalidInput(message.into())
}

fn clock(value: &str) -> Option<i32> {
    let bytes = value.as_bytes();
    if bytes.len() != 5
        || bytes[2] != b':'
        || !bytes[..2].iter().chain(&bytes[3..]).all(u8::is_ascii_digit)
    {
        return None;
    }
    let hour = value[..2].parse::<i32>().ok()?;
    let minute = value[3..].parse::<i32>().ok()?;
    (hour <= 24 && minute < 60).then_some(hour * 60 + minute)
}

pub(crate) fn intervals(text: &str) -> Result<Vec<(i32, i32)>, AuthError> {
    let lines = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>();
    if lines.len() > 14 {
        return Err(invalid("Укажите до 14 интервалов каждого типа."));
    }
    let mut slots = Vec::new();
    for line in lines {
        let parts = line.split_whitespace().collect::<Vec<_>>();
        if parts.len() != 2 {
            return Err(invalid(
                "Формат окна — 1-5 22:00-06:00. Дни 1–7 означают понедельник–воскресенье.",
            ));
        }
        let (days, times) = (parts[0], parts[1]);
        let day = |value: &str| {
            value
                .parse::<i32>()
                .ok()
                .filter(|day| (1..=7).contains(day))
        };
        let (start_day, end_day) = match days.split_once('-') {
            Some((first, last)) => (day(first), day(last)),
            None => (day(days), day(days)),
        };
        let Some((start_day, end_day)) = start_day.zip(end_day) else {
            return Err(invalid(
                "Формат окна — 1-5 22:00-06:00. Дни 1–7 означают понедельник–воскресенье.",
            ));
        };
        let Some((start, end)) = times
            .split_once('-')
            .and_then(|(start, end)| clock(start).zip(clock(end)))
        else {
            return Err(invalid(
                "Формат окна — 1-5 22:00-06:00. Дни 1–7 означают понедельник–воскресенье.",
            ));
        };
        if start_day > end_day || start >= 1440 || end > 1440 || start == end {
            return Err(invalid(
                "Проверьте порядок дней и время. 24:00 допустимо только в конце окна.",
            ));
        }
        for weekday in start_day - 1..end_day {
            let left = weekday * 1440 + start;
            let right = weekday * 1440 + end + if end < start { 1440 } else { 0 };
            slots.push((left, right.min(WEEK)));
            if right > WEEK {
                slots.push((0, right - WEEK));
            }
        }
    }
    slots.sort_unstable();
    slots.dedup();
    Ok(slots)
}

#[derive(Debug, Serialize)]
pub(crate) struct WindowPolicy {
    pub timezone: String,
    pub allow: Vec<(i32, i32)>,
    pub deny: Vec<(i32, i32)>,
    pub allow_text: String,
    pub deny_text: String,
}

pub(crate) fn policy(
    database: &mut impl GenericClient,
    timezone: &str,
    allow: &str,
    deny: &str,
) -> Result<WindowPolicy, AuthError> {
    if database
        .query_opt(
            "SELECT 1 FROM pg_timezone_names WHERE name = $1",
            &[&timezone],
        )?
        .is_none()
    {
        return Err(invalid(
            "Укажите часовой пояс IANA, например Asia/Irkutsk или UTC.",
        ));
    }
    let allowed = intervals(allow)?;
    let blocked = intervals(deny)?;
    let mut candidates = vec![allowed.is_empty(); WEEK as usize];
    for (start, end) in allowed {
        candidates[start as usize..end as usize].fill(true);
    }
    for (start, end) in blocked {
        candidates[start as usize..end as usize].fill(false);
    }
    if !candidates.into_iter().any(|open| open) {
        return Err(invalid(
            "Запретные интервалы закрывают все возможные запуски.",
        ));
    }
    Ok(WindowPolicy {
        timezone: timezone.into(),
        allow: intervals(allow)?,
        deny: intervals(deny)?,
        allow_text: allow.into(),
        deny_text: deny.into(),
    })
}

pub(crate) fn scheduled_start(
    database: &mut impl GenericClient,
    value: &str,
    timezone: &str,
) -> Result<Option<DateTime<Utc>>, AuthError> {
    if value.is_empty() {
        return Ok(None);
    }
    let local = NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M")
        .map_err(|_| invalid("Укажите дату и время первого запуска."))?;
    let row = database.query_one(
        "WITH requested AS (SELECT $1::timestamp AS local_time, $2::text AS zone),
         scheduled AS (SELECT *, local_time AT TIME ZONE zone AS instant FROM requested)
         SELECT instant, instant > now() AS future, instant AT TIME ZONE zone AS local,
             EXISTS (
                 SELECT 1
                 FROM (VALUES (interval '-24 hours'), (interval '24 hours')) AS probes(shift_by)
                 CROSS JOIN LATERAL (
                     SELECT ((local_time + shift_by) AT TIME ZONE zone) - shift_by AS candidate
                 ) AS alternative
                 WHERE candidate <> instant AND candidate AT TIME ZONE zone = local_time
             ) AS ambiguous
         FROM scheduled",
        &[&local, &timezone],
    )?;
    if row.get::<_, NaiveDateTime>(2) != local {
        return Err(invalid("Такого местного времени нет из-за перевода часов."));
    }
    if row.get::<_, bool>(3) {
        return Err(invalid(
            "Это местное время наступает дважды из-за перевода часов. Выберите другое время или UTC.",
        ));
    }
    if !row.get::<_, bool>(1) {
        return Err(invalid("Выберите дату и время в будущем."));
    }
    Ok(Some(row.get(0)))
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, SecondsFormat, Utc};

    #[test]
    fn weekly_window_wraps_overnight_and_across_the_week() {
        assert_eq!(
            super::intervals("1-2 22:00-06:00").unwrap(),
            [(1320, 1800), (2760, 3240)]
        );
        assert_eq!(
            super::intervals("7 22:20-01:30").unwrap(),
            [(0, 90), (9980, 10080)]
        );
        assert_eq!(super::intervals("1 00:00-24:00").unwrap(), [(0, 1440)]);
    }

    #[test]
    fn weekly_window_rejects_invalid_days_clock_and_more_than_fourteen_lines() {
        for invalid in [
            "5-1 00:00-24:00",
            "1 24:00-01:00",
            "1 00:00-24:20",
            "8 01:00-03:00",
            "1 01:00-01:00",
            "1 01:00 -03:00",
        ] {
            assert!(super::intervals(invalid).is_err(), "accepted {invalid}");
        }
        let too_many = std::iter::repeat_n("1 01:00-02:00", 15)
            .collect::<Vec<_>>()
            .join("\n");
        let error = super::intervals(&too_many).unwrap_err();
        assert!(
            matches!(error, crate::auth::AuthError::InvalidInput(message) if message.contains("14"))
        );
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn deny_windows_override_allow_windows_and_cannot_close_the_whole_week() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let policy = super::policy(
            &mut database,
            "Asia/Irkutsk",
            "1-5 08:00-20:00\n6 09:00-18:00",
            "1 12:00-13:00",
        )
        .unwrap();
        assert_eq!(policy.timezone, "Asia/Irkutsk");
        assert_eq!(policy.allow_text, "1-5 08:00-20:00\n6 09:00-18:00");
        assert_eq!(policy.deny, [(720, 780)]);
        assert!(super::policy(&mut database, "Mars/Olympus", "", "").is_err());
        assert!(super::policy(&mut database, "UTC", "", "1-7 00:00-24:00").is_err());
    }

    #[test]
    #[ignore = "requires the isolated PostgreSQL test database"]
    fn scheduled_start_rejects_nonexistent_and_ambiguous_local_time() {
        let mut database = crate::db::connect_from_environment().unwrap();
        let error = super::scheduled_start(&mut database, "2099-11-01T01:30", "America/New_York")
            .unwrap_err();
        assert!(
            matches!(error, crate::auth::AuthError::InvalidInput(message) if message.contains("дважды"))
        );
        let error = super::scheduled_start(&mut database, "2099-03-08T02:30", "America/New_York")
            .unwrap_err();
        assert!(
            matches!(error, crate::auth::AuthError::InvalidInput(message) if message.contains("нет"))
        );
        let instant = super::scheduled_start(&mut database, "2099-11-01T03:30", "America/New_York")
            .unwrap()
            .unwrap();
        assert_eq!(
            instant.to_rfc3339_opts(SecondsFormat::Secs, true),
            "2099-11-01T08:30:00Z"
        );
        assert_eq!(
            super::scheduled_start(&mut database, "", "UTC").unwrap(),
            None::<DateTime<Utc>>
        );
        assert!(super::scheduled_start(&mut database, "2020-01-01T00:00", "UTC").is_err());
    }
}
