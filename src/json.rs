//! JSON serialization helpers and timestamps.
//!
//! The consensus protocol hashes JSON text, so serialization must be exact:
//!
//! * object members follow the struct field declaration order: the `"type"`
//!   discriminator is emitted first, then the remaining members alphabetically;
//! * map members are ordered by key (`BTreeMap`);
//! * `null` members are written;
//! * view numbers are rendered as decimal strings;
//! * timestamps are UTC RFC 3339 / ISO-8601 strings with 0, 3, 6 or 9 fractional
//!   digits depending on the nanosecond value (`time::OffsetDateTime`).
//!
//! Serialization and deserialization of the data types are implemented with
//! `serde::{Serialize, Deserialize}`; this module supplies the custom field
//! codecs they share.

use std::fmt;

use serde::de::{self, Deserializer, Visitor};
use serde::ser::Serializer;
use serde::Deserialize;
use time::format_description::well_known::Rfc3339;
pub use time::OffsetDateTime;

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
pub fn epoch_timestamp() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH
}

/// Serialize a UTC timestamp in RFC 3339 form.
///
/// Any non-UTC offset is converted to UTC first so the rendering always ends
/// with `Z`.
pub fn serialize_timestamp<S>(ts: &OffsetDateTime, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let utc = ts.to_offset(time::UtcOffset::UTC);
    time::serde::rfc3339::serialize(&utc, serializer)
}

/// Parse an RFC 3339 / ISO-8601 timestamp and normalise it to UTC.
pub fn parse_timestamp(s: &str) -> Result<OffsetDateTime, time::error::Parse> {
    OffsetDateTime::parse(s, &Rfc3339).map(|ts| ts.to_offset(time::UtcOffset::UTC))
}

/// Deserialize a timestamp leniently: `null`, a missing value or an
/// unparseable string fall back to the Unix epoch.
pub fn deserialize_timestamp_lenient<'de, D>(deserializer: D) -> Result<OffsetDateTime, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    Ok(raw
        .as_deref()
        .and_then(|s| parse_timestamp(s).ok())
        .unwrap_or(OffsetDateTime::UNIX_EPOCH))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;
    use time::macros::datetime;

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
        assert_eq!(
            OffsetDateTime::UNIX_EPOCH.format(&Rfc3339).unwrap(),
            "1970-01-01T00:00:00Z"
        );
        let t = datetime!(2024-01-01 00:00:00 UTC);
        assert_eq!(t.format(&Rfc3339).unwrap(), "2024-01-01T00:00:00Z");
    }

    #[test]
    fn fractional_digits_follow_iso8601_rules() {
        // .123 (millis)
        let t3 = datetime!(2024-01-01 00:00:00.123 UTC);
        assert_eq!(t3.format(&Rfc3339).unwrap(), "2024-01-01T00:00:00.123Z");
        // .123456 (micros)
        let t6 = datetime!(2024-01-01 00:00:00.123456 UTC);
        assert_eq!(t6.format(&Rfc3339).unwrap(), "2024-01-01T00:00:00.123456Z");
        // .123456789 (nanos)
        let t9 = datetime!(2024-01-01 00:00:00.123456789 UTC);
        assert_eq!(
            t9.format(&Rfc3339).unwrap(),
            "2024-01-01T00:00:00.123456789Z"
        );
    }

    #[test]
    fn round_trips_timestamp() {
        let t = datetime!(2024-01-01 00:00:00.123456789 UTC);
        let formatted = t.format(&Rfc3339).unwrap();
        assert_eq!(OffsetDateTime::parse(&formatted, &Rfc3339).unwrap(), t);
    }

    #[test]
    fn timestamp_codec_uses_rfc3339_utc() {
        // `time::OffsetDateTime`'s default serde impl is a component array, so
        // the wire format goes through the explicit codec helpers.
        let t = datetime!(2024-01-01 00:00:00.123456789 UTC);
        let mut json = Vec::new();
        let mut serializer = serde_json::Serializer::new(&mut json);
        serialize_timestamp(&t, &mut serializer).unwrap();
        assert_eq!(
            String::from_utf8(json).unwrap(),
            r#""2024-01-01T00:00:00.123456789Z""#
        );

        let back: OffsetDateTime =
            deserialize_timestamp_lenient(&mut serde_json::Deserializer::from_str(
                r#""2024-01-01T00:00:00.123456789Z""#,
            ))
            .unwrap();
        assert_eq!(back, t);

        // A non-UTC offset is normalised to UTC before rendering.
        let plus_two = datetime!(2024-01-01 02:00:00 +02:00);
        let mut json = Vec::new();
        let mut serializer = serde_json::Serializer::new(&mut json);
        serialize_timestamp(&plus_two, &mut serializer).unwrap();
        assert_eq!(
            String::from_utf8(json).unwrap(),
            r#""2024-01-01T00:00:00Z""#
        );
    }
}
