//! JSON serialization helpers and timestamps.
//!
//! The consensus protocol hashes JSON text, so serialization must be exact:
//!
//! * object members follow the struct field declaration order: the `"type"`
//!   discriminator is emitted first, then the remaining members alphabetically;
//! * map members are ordered by key (`BTreeMap`);
//! * `null` members are written;
//! * view numbers are rendered as decimal strings;
//! * `time`'s `Instant` rendering uses 0, 3, 6 or 9 fractional digits depending
//!   on the nanosecond value.
//!
//! Serialization and deserialization of the data types are implemented with
//! `serde::{Serialize, Deserialize}`; this module supplies the custom field
//! codecs they share.

use std::fmt;

use serde::de::{self, Deserializer, Visitor};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::crypto::format_view_number;

// ---------------------------------------------------------------------------
// Shared serde field codecs
// ---------------------------------------------------------------------------

/// Serialize a view number as a plain decimal JSON string.
pub fn serialize_view_number<S>(view: &i64, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&format_view_number(*view))
}

/// Deserialize a view number from a decimal string or an integer.
///
/// A numeric value is accepted for compatibility with older producers; a
/// malformed string or `null` maps to `0`.
pub fn deserialize_view_number<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    struct ViewNumberVisitor;

    impl<'de> Visitor<'de> for ViewNumberVisitor {
        type Value = i64;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a view number as a decimal string or integer")
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(value)
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(value as i64)
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(value.trim().parse::<i64>().unwrap_or(0))
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(0)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(0)
        }
    }

    deserializer.deserialize_any(ViewNumberVisitor)
}

/// Deserialize a field that may be absent or `null` by using `T::default()`.
pub fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Default value for timestamp fields: the Unix epoch.
pub fn epoch_timestamp() -> Timestamp {
    Timestamp::EPOCH
}

/// Deserialize a timestamp leniently: `null`, a missing value or an
/// unparseable string fall back to the Unix epoch.
pub fn deserialize_timestamp_lenient<'de, D>(deserializer: D) -> Result<Timestamp, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(raw
        .as_deref()
        .and_then(|s| Timestamp::parse(s).ok())
        .unwrap_or(Timestamp::EPOCH))
}

// ---------------------------------------------------------------------------
// Timestamps (Instant)
// ---------------------------------------------------------------------------

/// An instant in time, stored as UTC seconds + nanoseconds since the Unix epoch.
///
/// Rendering is ISO-8601 with 0/3/6/9 fractional digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp {
    /// Seconds since 1970-01-01T00:00:00Z (may be negative).
    pub seconds: i64,
    /// Nanoseconds within the second (0..1_000_000_000).
    pub nanos: u32,
}

impl Timestamp {
    /// The Unix epoch.
    pub const EPOCH: Timestamp = Timestamp {
        seconds: 0,
        nanos: 0,
    };

    /// The current wall-clock time.
    pub fn now() -> Timestamp {
        let odt = OffsetDateTime::now_utc();
        Timestamp {
            seconds: odt.unix_timestamp(),
            nanos: odt.nanosecond(),
        }
    }

    /// Build from milliseconds since the epoch.
    pub fn from_millis(millis: i64) -> Timestamp {
        let seconds = millis.div_euclid(1000);
        let nanos = (millis.rem_euclid(1000) * 1_000_000) as u32;
        Timestamp { seconds, nanos }
    }

    /// Build from nanoseconds since the epoch.
    pub fn from_nanos(nanos: i128) -> Option<Timestamp> {
        let seconds = nanos.div_euclid(1_000_000_000) as i64;
        let sub = nanos.rem_euclid(1_000_000_000) as u32;
        Some(Timestamp {
            seconds,
            nanos: sub,
        })
    }

    /// Milliseconds since the epoch.
    pub fn to_millis(&self) -> i64 {
        self.seconds * 1000 + (self.nanos / 1_000_000) as i64
    }

    /// Render as an ISO-8601 string.
    ///
    /// Fractional digits: none when nanos == 0, three when nanos is a multiple
    /// of 1_000_000, six when a multiple of 1_000, otherwise nine.
    pub fn to_iso8601(&self) -> String {
        let odt = match OffsetDateTime::from_unix_timestamp(self.seconds) {
            Ok(t) => t,
            Err(_) => return "1970-01-01T00:00:00Z".to_string(),
        };
        let base = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            odt.year(),
            u8::from(odt.month()),
            odt.day(),
            odt.hour(),
            odt.minute(),
            odt.second()
        );
        let frac = if self.nanos == 0 {
            String::new()
        } else if self.nanos % 1_000_000 == 0 {
            format!(".{:03}", self.nanos / 1_000_000)
        } else if self.nanos % 1_000 == 0 {
            format!(".{:06}", self.nanos / 1_000)
        } else {
            format!(".{:09}", self.nanos)
        };
        format!("{}{}Z", base, frac)
    }

    /// Parse an ISO-8601 / RFC 3339 timestamp (as written by `to_iso8601`).
    pub fn parse(s: &str) -> Result<Timestamp, time::error::Parse> {
        let odt = OffsetDateTime::parse(s, &Rfc3339)?;
        Ok(Timestamp {
            seconds: odt.unix_timestamp(),
            nanos: odt.nanosecond(),
        })
    }
}

impl Serialize for Timestamp {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_iso8601())
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Timestamp::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize)]
    struct OrderedFields {
        #[serde(rename = "type")]
        type_name: &'static str,
        alpha: i64,
        bravo: i64,
    }

    #[test]
    fn derived_serialization_keeps_declaration_order() {
        let value = OrderedFields {
            type_name: "Sample",
            alpha: 1,
            bravo: 2,
        };
        assert_eq!(
            serde_json::to_string(&value).unwrap(),
            r#"{"type":"Sample","alpha":1,"bravo":2}"#
        );
    }

    #[test]
    fn view_number_serializes_as_string() {
        let mut json = Vec::new();
        let mut serializer = serde_json::Serializer::new(&mut json);
        serialize_view_number(&42, &mut serializer).unwrap();
        assert_eq!(String::from_utf8(json).unwrap(), r#""42""#);
    }

    #[test]
    fn epoch_formats_like_iso8601() {
        assert_eq!(Timestamp::EPOCH.to_iso8601(), "1970-01-01T00:00:00Z");
        let t = Timestamp {
            seconds: 1_704_067_200,
            nanos: 0,
        };
        assert_eq!(t.to_iso8601(), "2024-01-01T00:00:00Z");
    }

    #[test]
    fn fractional_digits_follow_iso8601_rules() {
        let base = Timestamp {
            seconds: 1_704_067_200,
            nanos: 0,
        };
        // .123 (millis)
        let t3 = Timestamp {
            nanos: 123_000_000,
            ..base
        };
        assert_eq!(t3.to_iso8601(), "2024-01-01T00:00:00.123Z");
        // .123456 (micros)
        let t6 = Timestamp {
            nanos: 123_456_000,
            ..base
        };
        assert_eq!(t6.to_iso8601(), "2024-01-01T00:00:00.123456Z");
        // .123456789 (nanos)
        let t9 = Timestamp {
            nanos: 123_456_789,
            ..base
        };
        assert_eq!(t9.to_iso8601(), "2024-01-01T00:00:00.123456789Z");
    }

    #[test]
    fn round_trips_timestamp() {
        let t = Timestamp {
            seconds: 1_704_067_200,
            nanos: 123_456_789,
        };
        assert_eq!(Timestamp::parse(&t.to_iso8601()).unwrap(), t);
    }

    #[test]
    fn timestamp_serde_uses_iso8601() {
        let t = Timestamp {
            seconds: 1_704_067_200,
            nanos: 123_456_789,
        };
        let json = serde_json::to_string(&t).unwrap();
        assert_eq!(json, r#""2024-01-01T00:00:00.123456789Z""#);
        let back: Timestamp = serde_json::from_str(&json).unwrap();
        assert_eq!(back, t);
    }
}
