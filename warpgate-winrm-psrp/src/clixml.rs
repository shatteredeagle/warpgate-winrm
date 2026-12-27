//! Bounded, tolerant parser for PowerShell CLIXML (MS-PSRP 2.2.3, the "PowerShell Remoting
//! Protocol" serialization format).
//!
//! The document is first read into a small element tree with hard caps (depth, node count, text
//! volume), then interpreted into a [`Value`] tree. Malformed or cut input does not fail: the
//! parser returns whatever was understood together with a flag and an error text. DOCTYPE is
//! rejected, entities are never expanded beyond the five predefined ones and numeric references,
//! and nesting deeper than [`Limits::max_depth`] is skipped, so hostile input cannot exhaust the
//! stack or memory. SecureString content (`<SS>`) is dropped at parse time and never stored.

use std::collections::HashMap;

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

/// Bounds for one parse.
#[derive(Clone, Debug)]
#[allow(
    clippy::struct_field_names,
    reason = "the max_ prefix names what is limited"
)]
pub struct Limits {
    /// Elements nested deeper than this are skipped.
    pub max_depth: usize,
    /// Elements kept in total; later ones are skipped.
    pub max_nodes: usize,
    /// Characters kept per string value; longer strings are cut.
    pub max_string_chars: usize,
    /// Total characters of text kept for the whole document.
    pub max_total_text: usize,
    /// Distinct type-name tables remembered for `TNRef`.
    pub max_type_tables: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: 40,
            max_nodes: 200_000,
            max_string_chars: 1 << 20,
            max_total_text: 8 << 20,
            max_type_tables: 1024,
        }
    }
}

/// One deserialized value.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// `<S>`, `<C>` rendered as a character, `<URI>`, `<XD>`, `<SBK>`.
    Str(String),
    /// Any other primitive: the element name (`I32`, `DT`, `Version`, ...) and its text.
    Prim {
        tag: String,
        text: String,
    },
    /// `<SS>`: content is never kept.
    Secure,
    /// `<BA>`: only the approximate decoded length is kept.
    Bytes {
        len: usize,
    },
    Obj(Box<Obj>),
    /// `<Ref RefId>`: an object serialized earlier in the same document.
    Ref(u32),
}

/// A complex object (`<Obj>`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Obj {
    pub ref_id: Option<u32>,
    pub type_names: Vec<String>,
    pub to_string: Option<String>,
    /// Properties from `<MS>` (extended) and `<Props>` (adapted), in document order.
    pub props: Vec<(String, Value)>,
    /// Items of `<LST>`, `<IE>`, `<STK>` and `<QUE>`.
    pub items: Vec<Value>,
    /// Entries of `<DCT>`.
    pub dict: Vec<(Value, Value)>,
    /// A primitive carried directly in the object (enums: `<I32>` next to `<ToString>`).
    pub value: Option<Box<Value>>,
}

/// A property name that appears more than once in an object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Duplicate;

impl Obj {
    /// The first property called `name`. Names compare ASCII case-insensitively, like the
    /// members of a PowerShell object do.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.props
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    /// The property called `name` when exactly one has that name (ASCII case-insensitively).
    /// `Err(Duplicate)` when two or more do: PowerShell and this parser could pick different ones.
    pub fn get_unique(&self, name: &str) -> Result<Option<&Value>, Duplicate> {
        let mut found = None;
        for (n, v) in &self.props {
            if n.eq_ignore_ascii_case(name) {
                if found.is_some() {
                    return Err(Duplicate);
                }
                found = Some(v);
            }
        }
        Ok(found)
    }

    pub fn has_type(&self, needle: &str) -> bool {
        self.type_names.iter().any(|t| t == needle)
    }
}

impl Value {
    pub fn as_obj(&self) -> Option<&Obj> {
        match self {
            Self::Obj(o) => Some(o),
            _ => None,
        }
    }

    /// Property of an object value.
    pub fn get(&self, name: &str) -> Option<&Self> {
        self.as_obj()?.get(name)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            Self::Prim { text, .. } => Some(text),
            Self::Obj(o) => o.to_string.as_deref(),
            _ => None,
        }
    }

    pub const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Prim { text, .. } => text.trim().parse().ok(),
            Self::Obj(o) => o.value.as_ref().and_then(|v| v.as_i64()),
            _ => None,
        }
    }

    /// Items of a list-like object.
    pub fn items(&self) -> &[Self] {
        match self {
            Self::Obj(o) => &o.items,
            _ => &[],
        }
    }

    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

/// The objects of a document by `RefId`, to follow the `<Ref>` values that point at them.
pub struct RefIndex<'a> {
    objects: HashMap<u32, &'a Value>,
}

impl<'a> RefIndex<'a> {
    /// Indexes every object under `root` (first definition of an id wins).
    pub fn new(root: &'a Value) -> Self {
        let mut index = Self {
            objects: HashMap::new(),
        };
        index.add(root, 0);
        index
    }

    fn add(&mut self, v: &'a Value, depth: usize) {
        // the parser nests at most `max_depth` (a few dozen) levels
        if depth > 256 {
            return;
        }
        let Value::Obj(o) = v else { return };
        if let Some(id) = o.ref_id {
            self.objects.entry(id).or_insert(v);
        }
        for (_, p) in &o.props {
            self.add(p, depth + 1);
        }
        for i in &o.items {
            self.add(i, depth + 1);
        }
        for (k, val) in &o.dict {
            self.add(k, depth + 1);
            self.add(val, depth + 1);
        }
        if let Some(b) = &o.value {
            self.add(b, depth + 1);
        }
    }

    /// The object with `RefId` `id`.
    pub fn lookup(&self, id: u32) -> Option<&'a Value> {
        self.objects.get(&id).copied()
    }

    /// `v`, or the object it refers to when it is a `<Ref>`. `None` when the object is not in
    /// the document.
    pub fn resolve(&self, v: &'a Value) -> Option<&'a Value> {
        match v {
            Value::Ref(id) => self.objects.get(id).copied(),
            other => Some(other),
        }
    }
}

/// Result of [`parse`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Parsed {
    /// Top-level values: the children of an `<Objs>` root, or the single root value.
    pub values: Vec<Value>,
    /// A limit was hit or the input ended inside an element.
    pub truncated: bool,
    /// First XML error, if any (the values parsed before it are still returned).
    pub error: Option<String>,
}

struct Node {
    name: String,
    n: Option<String>,
    ref_id: Option<u32>,
    text: String,
    /// Characters in `text`, kept so that a text event does not count the whole string again.
    text_chars: usize,
    children: Vec<Self>,
}

struct Builder<'a> {
    limits: &'a Limits,
    stack: Vec<Node>,
    roots: Vec<Node>,
    skip: usize,
    nodes: usize,
    text_budget: usize,
    truncated: bool,
}

impl Builder<'_> {
    fn open(&mut self, e: &BytesStart<'_>) -> bool {
        if self.skip > 0 {
            self.skip += 1;
            return false;
        }
        if self.nodes >= self.limits.max_nodes || self.stack.len() >= self.limits.max_depth {
            self.skip = 1;
            self.truncated = true;
            return false;
        }
        self.nodes += 1;
        let local = e.local_name();
        let name = String::from_utf8_lossy(local.as_ref()).into_owned();
        let mut n = None;
        let mut ref_id = None;
        let mut attrs = e.attributes();
        attrs.with_checks(false);
        for a in attrs.take(16).map_while(Result::ok) {
            let key = a.key.as_ref();
            if key == b"N" && n.is_none() {
                let v = a.value.as_ref();
                let v = v.get(..v.len().min(256)).unwrap_or_default();
                n = Some(decode_escapes(&String::from_utf8_lossy(v)));
            } else if key == b"RefId" {
                ref_id = String::from_utf8_lossy(a.value.as_ref())
                    .trim()
                    .parse()
                    .ok();
            }
        }
        self.stack.push(Node {
            name,
            n,
            ref_id,
            text: String::new(),
            text_chars: 0,
            children: Vec::new(),
        });
        true
    }

    fn close(&mut self) {
        if self.skip > 0 {
            self.skip -= 1;
            return;
        }
        if let Some(node) = self.stack.pop() {
            match self.stack.last_mut() {
                Some(parent) => parent.children.push(node),
                None => self.roots.push(node),
            }
        }
    }

    fn text(&mut self, s: &str) {
        if self.skip > 0 {
            return;
        }
        let Some(top) = self.stack.last_mut() else {
            return;
        };
        let room = self
            .limits
            .max_string_chars
            .saturating_sub(top.text_chars)
            .min(self.text_budget);
        if room == 0 {
            if !s.is_empty() {
                self.truncated = true;
            }
            return;
        }
        let mut taken = 0;
        for c in s.chars().take(room) {
            top.text.push(c);
            taken += 1;
        }
        top.text_chars += taken;
        self.text_budget -= taken;
        // `taken == room` and more left over: the cut is where the cap is, which `chars().nth`
        // finds without counting the rest of the event
        if taken == room && s.chars().nth(taken).is_some() {
            self.truncated = true;
        }
    }

    fn close_all(&mut self) {
        while !self.stack.is_empty() {
            let skip = std::mem::take(&mut self.skip);
            debug_assert!(skip == 0 || self.skip == 0);
            self.close();
        }
        self.skip = 0;
    }
}

/// Parses CLIXML. A leading UTF-8 byte order mark is accepted. Never panics.
pub fn parse(bytes: &[u8], limits: &Limits) -> Parsed {
    let bytes = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let mut reader = Reader::from_reader(bytes);
    {
        let c = reader.config_mut();
        c.check_end_names = false;
        c.allow_unmatched_ends = true;
        c.expand_empty_elements = false;
    }
    let mut b = Builder {
        limits,
        stack: Vec::new(),
        roots: Vec::new(),
        skip: 0,
        nodes: 0,
        text_budget: limits.max_total_text,
        truncated: false,
    };
    let mut error = None;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                b.open(&e);
            }
            Ok(Event::Empty(e)) => {
                if b.open(&e) {
                    b.close();
                } else {
                    b.skip = b.skip.saturating_sub(1);
                }
            }
            Ok(Event::End(_)) => b.close(),
            Ok(Event::Text(t)) => {
                let s = String::from_utf8_lossy(t.as_ref());
                b.text(&s);
            }
            Ok(Event::CData(t)) => {
                let s = String::from_utf8_lossy(t.as_ref());
                b.text(&s);
            }
            Ok(Event::GeneralRef(r)) => {
                let resolved = match r.resolve_char_ref() {
                    Ok(Some(c)) => Some(c),
                    _ => match r.as_ref() {
                        b"lt" => Some('<'),
                        b"gt" => Some('>'),
                        b"amp" => Some('&'),
                        b"apos" => Some('\''),
                        b"quot" => Some('"'),
                        _ => None,
                    },
                };
                if let Some(c) = resolved {
                    let mut buf = [0u8; 4];
                    b.text(c.encode_utf8(&mut buf));
                } else {
                    // an entity that XML does not define, or a character that it cannot
                    // hold: a strict reader refuses the document
                    error.get_or_insert_with(|| "unsupported entity reference".to_owned());
                    b.text("\u{FFFD}");
                }
            }
            Ok(Event::DocType(_)) => {
                error = Some("DOCTYPE is not allowed".to_owned());
                break;
            }
            Ok(Event::Eof) => break,
            Ok(Event::Decl(_) | Event::PI(_) | Event::Comment(_)) => {}
            Err(e) => {
                error = Some(e.to_string());
                break;
            }
        }
    }
    let mut truncated = b.truncated;
    if !b.stack.is_empty() {
        truncated = true;
        b.close_all();
    }
    let mut cx = Cx {
        limits,
        type_tables: HashMap::new(),
    };
    let mut values = Vec::new();
    for root in &b.roots {
        if root.name == "Objs" {
            for child in &root.children {
                values.push(interpret(child, &mut cx, 0));
            }
        } else {
            values.push(interpret(root, &mut cx, 0));
        }
    }
    Parsed {
        values,
        truncated,
        error,
    }
}

struct Cx<'a> {
    limits: &'a Limits,
    type_tables: HashMap<u32, Vec<String>>,
}

const MAX_TYPE_NAMES: usize = 16;

fn interpret(node: &Node, cx: &mut Cx<'_>, depth: usize) -> Value {
    match node.name.as_str() {
        "Nil" => Value::Null,
        "B" => Value::Bool(matches!(
            node.text.trim().to_ascii_lowercase().as_str(),
            "true" | "1"
        )),
        "S" | "URI" | "XD" | "SBK" => Value::Str(decode_escapes(&node.text)),
        "C" => {
            let c = node
                .text
                .trim()
                .parse::<u32>()
                .ok()
                .and_then(char::from_u32);
            Value::Str(c.map_or_default(String::from))
        }
        "SS" => Value::Secure,
        "BA" => Value::Bytes {
            len: node.text.trim().len() / 4 * 3,
        },
        "Ref" => Value::Ref(node.ref_id.unwrap_or(0)),
        "Obj" => Value::Obj(Box::new(interpret_obj(node, cx, depth))),
        other => Value::Prim {
            tag: other.to_owned(),
            text: decode_escapes(&node.text),
        },
    }
}

fn interpret_obj(node: &Node, cx: &mut Cx<'_>, depth: usize) -> Obj {
    let mut obj = Obj {
        ref_id: node.ref_id,
        ..Obj::default()
    };
    if depth >= cx.limits.max_depth {
        return obj;
    }
    for child in &node.children {
        match child.name.as_str() {
            "TN" => {
                let names: Vec<String> = child
                    .children
                    .iter()
                    .filter(|t| t.name == "T")
                    .take(MAX_TYPE_NAMES)
                    .map(|t| t.text.trim().to_owned())
                    .collect();
                if let Some(id) = child.ref_id
                    && cx.type_tables.len() < cx.limits.max_type_tables
                {
                    cx.type_tables.insert(id, names.clone());
                }
                obj.type_names = names;
            }
            "TNRef" => {
                if let Some(names) = child.ref_id.and_then(|id| cx.type_tables.get(&id)) {
                    obj.type_names.clone_from(names);
                }
            }
            "ToString" => obj.to_string = Some(decode_escapes(&child.text)),
            "MS" | "Props" => {
                for p in &child.children {
                    let v = interpret(p, cx, depth + 1);
                    obj.props.push((p.n.clone().unwrap_or_default(), v));
                }
            }
            "LST" | "IE" | "STK" | "QUE" => {
                for it in &child.children {
                    let v = interpret(it, cx, depth + 1);
                    obj.items.push(v);
                }
            }
            "DCT" => {
                for en in &child.children {
                    if en.name != "En" {
                        continue;
                    }
                    let mut key = Value::Null;
                    let mut val = Value::Null;
                    for kv in &en.children {
                        let v = interpret(kv, cx, depth + 1);
                        match kv.n.as_deref() {
                            Some("Key") => key = v,
                            Some("Value") => val = v,
                            _ => {}
                        }
                    }
                    obj.dict.push((key, val));
                }
            }
            _ => {
                if obj.value.is_none() {
                    obj.value = Some(Box::new(interpret(child, cx, depth + 1)));
                }
            }
        }
    }
    obj
}

/// Decodes the `_xHHHH_` escapes PowerShell uses for characters that XML cannot carry (and for
/// `_` itself as `_x005F_`), joining UTF-16 surrogate pairs.
pub fn decode_escapes(s: &str) -> String {
    if !s.contains("_x") {
        return s.to_owned();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        if let Some(unit) = escape_at(&chars, i) {
            i += 7;
            if (0xD800..0xDC00).contains(&unit) {
                if let Some(low) = escape_at(&chars, i)
                    && (0xDC00..0xE000).contains(&low)
                {
                    i += 7;
                    let cp =
                        0x10000 + ((u32::from(unit) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
                    out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                } else {
                    out.push('\u{FFFD}');
                }
            } else {
                out.push(char::from_u32(u32::from(unit)).unwrap_or('\u{FFFD}'));
            }
        } else if let Some(c) = chars.get(i) {
            out.push(*c);
            i += 1;
        } else {
            break;
        }
    }
    out
}

/// `_xHHHH_` at position `i`, as a UTF-16 code unit.
fn escape_at(chars: &[char], i: usize) -> Option<u16> {
    if chars.get(i) != Some(&'_')
        || chars.get(i + 1) != Some(&'x')
        || chars.get(i + 6) != Some(&'_')
    {
        return None;
    }
    let mut v: u32 = 0;
    for k in 2..6 {
        v = (v << 4) | chars.get(i + k)?.to_digit(16)?;
    }
    u16::try_from(v).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Parsed {
        parse(s.as_bytes(), &Limits::default())
    }

    #[test]
    fn an_entity_xml_does_not_define_is_an_error() {
        let r = p("<S>a&nbsp;b</S>");
        assert!(r.error.is_some());
        let r = p("<S>a&#0;b</S>");
        assert!(r.error.is_some());
        assert!(p("<S>a&lt;&#65;</S>").error.is_none());
    }

    #[test]
    fn a_string_of_many_entities_is_parsed_in_linear_time() {
        // the cost of one text event used to grow with the string so far
        let xml = format!("<S>{}</S>", "&lt;".repeat(600_000));
        let started = std::time::Instant::now();
        let r = parse(xml.as_bytes(), &Limits::default());
        assert_eq!(r.values[0].as_str().map(str::len), Some(600_000));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn get_is_case_insensitive_and_get_unique_sees_duplicates() {
        let r = p(
            r#"<Obj><MS><S N="Cmd">a</S></MS><Props><S N="CMD">b</S><S N="Other">c</S></Props></Obj>"#,
        );
        let o = r.values[0].as_obj().unwrap();
        assert_eq!(o.get("cmd").and_then(Value::as_str), Some("a"));
        assert_eq!(o.get_unique("cmd"), Err(Duplicate));
        assert_eq!(
            o.get_unique("other").unwrap().and_then(Value::as_str),
            Some("c")
        );
        assert_eq!(o.get_unique("missing"), Ok(None));
    }

    #[test]
    fn primitives_and_escapes() {
        let r = p("<Objs><S>a_x000D__x000A_b_x005F_c</S><I32>5</I32><B>true</B><Nil/></Objs>");
        assert_eq!(r.values.len(), 4);
        assert_eq!(r.values[0], Value::Str("a\r\nb_c".into()));
        assert_eq!(r.values[1].as_i64(), Some(5));
        assert_eq!(r.values[2].as_bool(), Some(true));
        assert!(r.values[3].is_null());
    }

    #[test]
    fn surrogate_pair_escape() {
        assert_eq!(decode_escapes("_xD83D__xDE00_"), "\u{1F600}");
        assert_eq!(decode_escapes("_x12_ _xZZZZ_"), "_x12_ _xZZZZ_");
    }

    #[test]
    fn object_with_members_and_type_refs() {
        let r = p(
            r#"<Obj RefId="0"><TN RefId="0"><T>A.B</T><T>System.Object</T></TN><ToString>ts</ToString><MS><S N="Name">x</S><Obj N="Inner" RefId="1"><TNRef RefId="0"/><LST><I32>1</I32><I32>2</I32></LST></Obj></MS></Obj>"#,
        );
        let o = r.values[0].as_obj().unwrap();
        assert_eq!(o.type_names, vec!["A.B", "System.Object"]);
        assert_eq!(o.to_string.as_deref(), Some("ts"));
        let inner = o.get("Inner").unwrap().as_obj().unwrap();
        assert_eq!(inner.type_names.len(), 2);
        assert_eq!(inner.items.len(), 2);
    }

    #[test]
    fn dictionary_and_enum_value() {
        let r = p(r#"<Obj><TN><T>E</T></TN><ToString>Default</ToString><I32>0</I32></Obj>"#);
        assert_eq!(
            r.values[0]
                .as_obj()
                .unwrap()
                .value
                .as_deref()
                .and_then(Value::as_i64),
            Some(0)
        );
        let r = p(r#"<Obj><DCT><En><S N="Key">k</S><I32 N="Value">9</I32></En></DCT></Obj>"#);
        let o = r.values[0].as_obj().unwrap();
        assert_eq!(o.dict.len(), 1);
        assert_eq!(o.dict[0].0.as_str(), Some("k"));
    }

    #[test]
    fn secure_string_is_dropped() {
        let r = p("<Obj><MS><SS N=\"Password\">c2VjcmV0c2VjcmV0</SS></MS></Obj>");
        assert_eq!(r.values[0].get("Password"), Some(&Value::Secure));
        assert!(!format!("{r:?}").contains("c2VjcmV0"));
    }

    #[test]
    fn truncated_document_is_tolerated() {
        let r = p("<Obj><MS><S N=\"A\">hello</S><S N=\"B\">wor");
        assert!(r.truncated);
        let o = r.values[0].as_obj().unwrap();
        assert_eq!(o.get("A").unwrap().as_str(), Some("hello"));
        assert_eq!(o.get("B").unwrap().as_str(), Some("wor"));
    }

    #[test]
    fn deep_nesting_is_bounded() {
        let mut s = String::new();
        for _ in 0..100_000 {
            s.push_str("<Obj><MS><Obj N=\"x\">");
        }
        let r = p(&s);
        assert!(r.truncated);
        assert_eq!(r.values.len(), 1);
    }

    #[test]
    fn node_and_text_caps() {
        let limits = Limits {
            max_nodes: 50,
            max_string_chars: 10,
            ..Limits::default()
        };
        let mut s = String::from("<Obj><LST>");
        for _ in 0..1000 {
            s.push_str("<S>0123456789abcdef</S>");
        }
        s.push_str("</LST></Obj>");
        let r = parse(s.as_bytes(), &limits);
        assert!(r.truncated);
        let items = r.values[0].items();
        assert!(items.len() <= 50);
        assert_eq!(items[0].as_str(), Some("0123456789"));
    }

    #[test]
    fn doctype_is_rejected() {
        let r = p("<!DOCTYPE x [<!ENTITY a \"b\">]><Obj><S>&a;</S></Obj>");
        assert!(r.error.is_some());
        assert!(r.values.is_empty());
    }
}
