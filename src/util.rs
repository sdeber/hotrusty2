//! Small shared utilities.

pub use crate::crypto::{format_view_number, sha256_hex, to_hex};
pub use crate::constants::MAXIMUM_ROUTING_DISTANCE_STRING_LENGTH;

/// Render a value for trace logging.
pub fn describe_option<T>(value: &Option<T>) -> &'static str {
    if value.is_some() { "present" } else { "absent" }
}
