//! Plain-text rendering of CLIXML values and sanitising of remote text for a terminal.

use crate::clixml::{Obj, RefIndex, Value};

/// Maximum nesting followed when rendering a value.
const MAX_DEPTH: usize = 4;

/// Renders a value roughly the way PowerShell converts it to a string: primitives as their text,
/// objects through their `ToString`, property bags as `@{a=1; b=2}`. Output is capped at
/// `max_chars` characters (the second field says whether it was cut). SecureStrings are never
/// shown.
pub fn value_to_text(v: &Value, max_chars: usize) -> (String, bool) {
    let mut w = Writer {
        out: String::new(),
        chars: 0,
        max: max_chars,
        cut: false,
        refs: None,
        both: false,
    };
    w.value(v, 0);
    (w.out, w.cut)
}

/// Like [`value_to_text`], for the value of a command argument, where what is shown has to say
/// what the target runs with: `<Ref>` values are followed, and an object that has both a base
/// value and a `ToString` shows both (`12 [Red]`), because which of the two the command receives
/// is not decided here.
pub fn argument_to_text(v: &Value, max_chars: usize, refs: &RefIndex<'_>) -> (String, bool) {
    let mut w = Writer {
        out: String::new(),
        chars: 0,
        max: max_chars,
        cut: false,
        refs: Some(refs),
        both: true,
    };
    w.value(v, 0);
    (w.out, w.cut)
}

struct Writer<'a, 'r> {
    out: String,
    /// Characters in `out`
    chars: usize,
    max: usize,
    cut: bool,
    refs: Option<&'a RefIndex<'r>>,
    both: bool,
}

impl<'r> Writer<'_, 'r> {
    fn push(&mut self, s: &str) {
        if self.chars >= self.max {
            if !s.is_empty() {
                self.cut = true;
            }
            return;
        }
        let room = self.max - self.chars;
        for (n, c) in s.chars().enumerate() {
            if n == room {
                self.cut = true;
                return;
            }
            self.out.push(c);
            self.chars += 1;
        }
    }

    fn value(&mut self, v: &Value, depth: usize) {
        match v {
            Value::Null => {}
            Value::Bool(b) => self.push(if *b { "True" } else { "False" }),
            Value::Str(s) => self.push(s),
            Value::Prim { text, .. } => self.push(text),
            Value::Secure => self.push("System.Security.SecureString"),
            Value::Bytes { len } => self.push(&format!("<{len} bytes>")),
            Value::Ref(id) => {
                // `refs` borrows the objects for as long as the document lives
                let target = self.refs.and_then(|refs| {
                    let found: Option<&'r Value> = refs.lookup(*id);
                    found
                });
                match target {
                    Some(t) if depth < MAX_DEPTH => self.value(t, depth + 1),
                    Some(_) => self.push("..."),
                    None => self.push(&format!("<ref {id}>")),
                }
            }
            Value::Obj(o) => self.obj(o, depth),
        }
    }

    fn obj(&mut self, o: &Obj, depth: usize) {
        if self.both
            && let (Some(base), Some(ts)) = (&o.value, &o.to_string)
        {
            self.value(base, depth + 1);
            self.push(" [");
            self.push(ts);
            self.push("]");
            return;
        }
        if let Some(ts) = &o.to_string {
            self.push(ts);
            return;
        }
        if let Some(v) = &o.value {
            self.value(v, depth + 1);
            return;
        }
        if depth >= MAX_DEPTH {
            self.push("...");
            return;
        }
        if !o.items.is_empty() {
            for (i, it) in o.items.iter().enumerate() {
                if i > 0 {
                    self.push(" ");
                }
                self.value(it, depth + 1);
                if self.cut {
                    return;
                }
            }
            return;
        }
        if !o.dict.is_empty() || !o.props.is_empty() {
            self.push("@{");
            let mut first = true;
            for (k, val) in &o.dict {
                if !first {
                    self.push("; ");
                }
                first = false;
                self.value(k, depth + 1);
                self.push("=");
                self.value(val, depth + 1);
                if self.cut {
                    return;
                }
            }
            for (k, val) in &o.props {
                if !first {
                    self.push("; ");
                }
                first = false;
                self.push(k);
                self.push("=");
                self.value(val, depth + 1);
                if self.cut {
                    return;
                }
            }
            self.push("}");
        }
    }
}

/// Makes text from the remote side safe to write into a terminal recording: control characters
/// (including ESC, so no escape sequences can be injected) are removed except tab and line
/// breaks, which are normalised to CR LF.
pub fn sanitize_for_terminal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_cr = false;
    for c in s.chars() {
        match c {
            '\r' => {
                out.push_str("\r\n");
                prev_cr = true;
                continue;
            }
            '\n' => {
                if !prev_cr {
                    out.push_str("\r\n");
                }
            }
            '\t' => out.push('\t'),
            c if c.is_control() => {}
            // Unicode line/paragraph separators and bidi overrides can disguise text.
            '\u{2028}' | '\u{2029}' => out.push_str("\r\n"),
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' => {}
            c => out.push(c),
        }
        prev_cr = false;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clixml::{Limits, parse};

    #[test]
    fn sanitizes_escapes_and_newlines() {
        assert_eq!(
            sanitize_for_terminal("a\x1b[31mb\x07c\r\nd\ne\rf"),
            "a[31mbc\r\nd\r\ne\r\nf"
        );
        assert_eq!(sanitize_for_terminal("x\u{202E}y\u{9b}z"), "xyz");
    }

    #[test]
    fn property_bag_rendering() {
        let p = parse(
            b"<Obj><MS><S N=\"A\">1</S><I32 N=\"B\">2</I32></MS></Obj>",
            &Limits::default(),
        );
        assert_eq!(value_to_text(&p.values[0], 100).0, "@{A=1; B=2}");
        let (t, cut) = value_to_text(&p.values[0], 4);
        assert!(cut);
        assert_eq!(t, "@{A=");
    }
}
