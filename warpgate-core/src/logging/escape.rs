//! The characters that must not reach a log line as they are.

use std::borrow::Cow;

/// Whether `c` must not reach a text log as it is: the control characters (Unicode category Cc,
/// which includes NEL U+0085), the line and paragraph separators U+2028 and U+2029 (some log
/// viewers and SIEM splitters treat them as a line break) and the bidirectional controls that
/// reorder what an operator reads ("Trojan Source"): U+061C, U+200E, U+200F, U+202A-U+202E and
/// U+2066-U+2069.
pub(super) const fn needs_escape(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}' | '\u{2029}' | '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

/// `text` with every control character (see [`needs_escape`]) written as an escape. Borrowed
/// when there is nothing to escape.
pub fn escape_control_chars(text: &str) -> Cow<'_, str> {
    if !text.chars().any(needs_escape) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if needs_escape(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::super::values::SerializedRecordValues;
    use super::*;

    #[test]
    fn values_for_the_line_sinks_have_their_controls_escaped() {
        let mut values = SerializedRecordValues::new();
        values.insert("command", "a\u{202e}b\u{85}c".to_owned());
        values.insert("plain", "nothing to do".to_owned());
        values.escape_control_chars();
        assert_eq!(values["command"], "a\\u{202e}b\\u{85}c");
        assert_eq!(values["plain"], "nothing to do");
    }

    #[test]
    fn text_without_controls_is_borrowed() {
        assert!(matches!(escape_control_chars("plain"), Cow::Borrowed(_)));
    }
}
