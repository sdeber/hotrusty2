//! JSON rendering and timestamps.
//!
//! The consensus protocol hashes JSON text, so serialization must be exact:
//!
//! * object members sorted **alphabetically** by name;
//! * map members sorted by key;
//! * `"type"` discriminator emitted **first**;
//! * `null` members are written;
//! * strings use standard JSON escaping (quotes, backslash and control
//!   characters escaped; non-ASCII emitted as UTF-8).
//!
//! `time`'s `Instant` rendering uses 0, 3, 6 or 9 fractional digits depending on
//! the nanosecond value.

use std::collections::BTreeMap;

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::crypto::format_view_number;

/// A JSON value ordered for byte-compatible rendering.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    /// Raw integer (rendered without quotes).
    Integer(i64),
    String(String),
    Array(Vec<JsonValue>),
    Object(JsonObject),
}

impl JsonValue {
    /// Render this value as compact JSON text.
    pub fn render(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }

    fn write_to(&self, out: &mut String) {
        match self {
            JsonValue::Null => out.push_str("null"),
            JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            JsonValue::Integer(i) => out.push_str(&i.to_string()),
            JsonValue::String(s) => write_json_string(s, out),
            JsonValue::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_to(out);
                }
                out.push(']');
            }
            JsonValue::Object(obj) => obj.write_to(out),
        }
    }
}

impl From<bool> for JsonValue {
    fn from(v: bool) -> Self {
        JsonValue::Bool(v)
    }
}

impl From<i64> for JsonValue {
    fn from(v: i64) -> Self {
        JsonValue::Integer(v)
    }
}

impl From<i32> for JsonValue {
    fn from(v: i32) -> Self {
        JsonValue::Integer(v as i64)
    }
}

impl From<&str> for JsonValue {
    fn from(v: &str) -> Self {
        JsonValue::String(v.to_string())
    }
}

impl From<String> for JsonValue {
    fn from(v: String) -> Self {
        JsonValue::String(v)
    }
}

impl From<Option<String>> for JsonValue {
    fn from(v: Option<String>) -> Self {
        match v {
            Some(s) => JsonValue::String(s),
            None => JsonValue::Null,
        }
    }
}

/// An ordered JSON object with an optional leading `"type"` discriminator.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct JsonObject {
    /// Value of the leading `"type"` property, if any.
    type_name: Option<String>,
    /// The remaining properties, sorted alphabetically on render.
    fields: Vec<(String, JsonValue)>,
}

impl JsonObject {
    /// Create a new object with the given type discriminator.
    pub fn typed(type_name: impl Into<String>) -> Self {
        JsonObject {
            type_name: Some(type_name.into()),
            fields: Vec::new(),
        }
    }

    /// Create a new object with no type discriminator.
    pub fn new() -> Self {
        JsonObject::default()
    }

    /// Insert a property (later inserts of the same key replace earlier ones).
    pub fn set(&mut self, key: impl Into<String>, value: impl Into<JsonValue>) -> &mut Self {
        let key = key.into();
        let value = value.into();
        if let Some(slot) = self.fields.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = value;
        } else {
            self.fields.push((key, value));
        }
        self
    }

    /// Insert a property only when the value is `Some`; otherwise write `null`
    /// (nulls are preserved, so this still sets `null`).
    pub fn set_opt(&mut self, key: impl Into<String>, value: Option<impl Into<JsonValue>>) -> &mut Self {
        match value {
            Some(v) => self.set(key, v),
            None => self.set(key, JsonValue::Null),
        }
    }

    /// Render this object to compact JSON text.
    pub fn render(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }

    fn write_to(&self, out: &mut String) {
        out.push('{');
        let mut first = true;
        if let Some(t) = &self.type_name {
            out.push_str("\"type\":");
            write_json_string(t, out);
            first = false;
        }
        // Sort alphabetically by key.
        let mut ordered: Vec<&(String, JsonValue)> = self.fields.iter().collect();
        ordered.sort_by(|a, b| a.0.cmp(&b.0));
        for (key, value) in ordered {
            if !first {
                out.push(',');
            }
            first = false;
            write_json_string(key, out);
            out.push(':');
            value.write_to(out);
        }
        out.push('}');
    }
}

/// Render a map as a JSON object with keys sorted.
///
/// Keys are inserted in sorted order; callers should therefore *not* rely on
/// the `BTreeMap` ordering alone for values whose own rendering order matters
/// (the maps here are string-keyed lookups, which is fine).
pub fn json_map(entries: impl IntoIterator<Item = (String, JsonValue)>) -> JsonValue {
    let map: BTreeMap<String, JsonValue> = entries.into_iter().collect();
    let mut obj = JsonObject::new();
    for (k, v) in map {
        obj.set(k, v);
    }
    JsonValue::Object(obj)
}

/// Append a JSON string literal.
fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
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

impl JsonValue {
    /// Render a `Timestamp` as an ISO-8601 string.
    pub fn timestamp(ts: Timestamp) -> JsonValue {
        JsonValue::String(ts.to_iso8601())
    }

    /// Render a view number as a plain decimal string.
    pub fn view_number(view: i64) -> JsonValue {
        JsonValue::String(format_view_number(view))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_sorts_fields_and_puts_type_first() {
        let mut obj = JsonObject::typed("BlockHeader");
        // Insert deliberately out of alphabetical order.
        obj.set("viewNumber", JsonValue::view_number(5));
        obj.set("chainId", "hotrusty_chain");
        obj.set("payloadDigest", "p");
        assert_eq!(
            obj.render(),
            r#"{"type":"BlockHeader","chainId":"hotrusty_chain","payloadDigest":"p","viewNumber":"5"}"#
        );
    }

    #[test]
    fn sorting_is_independent_of_insertion_order() {
        // Same fields inserted in different orders must render identically,
        // proving the renderer sorts (not merely preserves insertion order).
        let mut a = JsonObject::new();
        a.set("delta", 4i64);
        a.set("alpha", 1i64);
        a.set("charlie", 3i64);
        a.set("bravo", 2i64);

        let mut b = JsonObject::new();
        b.set("alpha", 1i64);
        b.set("bravo", 2i64);
        b.set("charlie", 3i64);
        b.set("delta", 4i64);

        assert_eq!(a.render(), b.render());
        assert_eq!(a.render(), r#"{"alpha":1,"bravo":2,"charlie":3,"delta":4}"#);
    }

    #[test]
    fn null_is_preserved() {
        let mut obj = JsonObject::new();
        obj.set("a", JsonValue::Null);
        obj.set("b", 1i64);
        assert_eq!(obj.render(), r#"{"a":null,"b":1}"#);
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
}
