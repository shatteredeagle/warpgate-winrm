//! Escapes control characters in the text console log, once for every
//! protocol and every field.
//!
//! The text layer prints `Display` values (`field = %value`) and messages as
//! they are, so a user name, a command line or a file name holding `\r\n` could
//! start a line that looks like a log entry of its own, and an escape sequence
//! could rewrite the terminal. This field formatter writes every control
//! character as its Rust escape (`\n`, `\r`, `\t`, `\u{1b}`). The JSON console and the
//! socket sink escape the same set (serde_json alone leaves C1 controls, U+2028 and the
//! bidirectional controls as they are); the database keeps the text as it came, and the Log
//! viewer escapes it when it draws it.

use std::fmt::{self, Write as _};

use tracing::field::{Field, Visit};
use tracing_subscriber::field::RecordFields;
use tracing_subscriber::fmt::FormatFields;
use tracing_subscriber::fmt::format::Writer;
pub use warpgate_core::logging::escape_control_chars;

/// The field formatter of the text console layers.
#[derive(Debug, Default, Clone, Copy)]
pub struct EscapingFields;

impl<'writer> FormatFields<'writer> for EscapingFields {
    fn format_fields<R: RecordFields>(&self, writer: Writer<'writer>, fields: R) -> fmt::Result {
        let mut visitor = EscapingVisitor {
            writer,
            first: true,
            result: Ok(()),
        };
        fields.record(&mut visitor);
        visitor.result
    }
}

struct EscapingVisitor<'writer> {
    writer: Writer<'writer>,
    first: bool,
    result: fmt::Result,
}

impl Visit for EscapingVisitor<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if self.result.is_err() {
            return;
        }
        let mut text = String::new();
        let _ = write!(text, "{value:?}");
        let text = escape_control_chars(&text);
        let separator = if self.first { "" } else { " " };
        self.first = false;
        let name = field.name();
        self.result = if name == "message" {
            write!(self.writer, "{separator}{text}")
        } else {
            write!(
                self.writer,
                "{separator}{}={text}",
                name.strip_prefix("r#").unwrap_or(name)
            )
        };
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::layer::SubscriberExt;

    use super::*;

    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buffer {
        type Writer = Self;

        fn make_writer(&'a self) -> Self {
            self.clone()
        }
    }

    #[test]
    fn unicode_line_breaks_and_bidi_controls_are_escaped() {
        for c in [
            '\u{85}', '\u{2028}', '\u{2029}', '\u{61C}', '\u{200E}', '\u{200F}', '\u{202A}',
            '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}',
            '\u{2069}',
        ] {
            let text = format!("a{c}b");
            let escaped = escape_control_chars(&text);
            assert_eq!(
                escaped,
                format!("a\\u{{{:x}}}b", c as u32),
                "U+{:04X}",
                c as u32
            );
            assert!(!escaped.contains(c));
        }
        // ordinary text, emoji joiners and other scripts are not touched
        let kept = "caf\u{e9} \u{1F468}\u{200D}\u{1F469} \u{05D0}\u{05D1}";
        assert!(matches!(escape_control_chars(kept), Cow::Borrowed(_)));
    }

    #[test]
    fn control_characters_are_escaped_and_the_rest_is_kept() {
        assert_eq!(escape_control_chars("plain é ü"), "plain é ü");
        assert!(matches!(escape_control_chars("plain"), Cow::Borrowed(_)));
        assert_eq!(
            escape_control_chars("a\r\nb\tc\u{1b}[2J"),
            "a\\r\\nb\\tc\\u{1b}[2J"
        );
    }

    /// A line of the text console log per event, whatever the fields hold
    #[test]
    fn an_audit_field_cannot_forge_a_log_line() {
        let buffer = Buffer::default();
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .with_writer(buffer.clone())
                .with_ansi(false)
                .fmt_fields(EscapingFields),
        );
        tracing::subscriber::with_default(subscriber, || {
            let username = "mallory\r\n2026-01-01 INFO audit: UserAuthenticated admin";
            tracing::info!(target: "audit", username = %username, "login \x1b[31mfailed\n");
            tracing::info!("second");
        });
        let output = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        assert_eq!(output.lines().count(), 2, "{output}");
        assert!(output.contains("mallory\\r\\n2026-01-01"), "{output}");
        assert!(output.contains("failed\\n"), "{output}");
        assert!(!output.contains('\u{1b}'), "{output}");
        assert!(output.contains("second"));
    }
}
