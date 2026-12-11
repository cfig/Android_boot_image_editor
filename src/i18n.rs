/// UI language for CLI help output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    ZhCn,
}

/// Detect the default UI language from the machine's current timezone.
///
/// Returns `Lang::ZhCn` only when the local timezone is a Mainland China UTC+8
/// IANA timezone (e.g. `Asia/Shanghai`). Other UTC+8 regions such as Taiwan
/// (`Asia/Taipei`), Singapore (`Asia/Singapore`), Hong Kong, Macau, etc. keep
/// English (`Lang::En`).
pub fn detect_lang() -> Lang {
    if let Ok(tz) = std::env::var("TZ") {
        let trimmed = tz.trim();
        if !trimmed.is_empty() {
            return lang_for_timezone(trimmed);
        }
    }

    match iana_time_zone::get_timezone() {
        Ok(tz) => lang_for_timezone(&tz),
        Err(_) => Lang::En,
    }
}

/// Map an IANA timezone name to the appropriate CLI help language.
pub fn lang_for_timezone(tz: &str) -> Lang {
    let normalized = tz.trim().trim_start_matches(':').to_ascii_lowercase();
    match normalized.as_str() {
        "asia/shanghai" | "asia/chongqing" | "asia/chungking" | "asia/harbin" | "prc" => {
            Lang::ZhCn
        }
        _ => Lang::En,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainland_china_utc8_uses_zh_cn() {
        for tz in [
            "Asia/Shanghai",
            ":Asia/Shanghai",
            "asia/shanghai",
            "Asia/Chongqing",
            "Asia/Chungking",
            "Asia/Harbin",
            "PRC",
        ] {
            assert_eq!(
                lang_for_timezone(tz),
                Lang::ZhCn,
                "expected ZhCn for timezone {tz}"
            );
        }
    }

    #[test]
    fn taiwan_singapore_and_other_utc8_stay_english() {
        for tz in [
            "Asia/Taipei",
            "Asia/Singapore",
            "Asia/Hong_Kong",
            "Asia/Macau",
            "Asia/Macao",
            "Asia/Kuala_Lumpur",
            "Asia/Manila",
            "Australia/Perth",
            "Asia/Irkutsk",
            "Asia/Ulaanbaatar",
        ] {
            assert_eq!(
                lang_for_timezone(tz),
                Lang::En,
                "expected En for timezone {tz}"
            );
        }
    }

    #[test]
    fn non_utc8_and_unknown_stay_english() {
        for tz in ["UTC", "America/Los_Angeles", "Europe/London", "Asia/Tokyo", ""] {
            assert_eq!(
                lang_for_timezone(tz),
                Lang::En,
                "expected En for timezone {tz}"
            );
        }
    }
}
