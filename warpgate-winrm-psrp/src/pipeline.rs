//! Command text extraction from a `CREATE_PIPELINE` message (MS-PSRP 2.2.2.10 / 2.2.3.11).

use crate::clixml::{Obj, RefIndex, Value};
use crate::text::argument_to_text;

const MAX_STATEMENTS: usize = 256;
const MAX_COMMANDS: usize = 256;
const MAX_ARGS: usize = 256;
/// Longest single argument or script kept in the decoded request (characters). Not below the
/// largest message the decoder keeps: a script or the base64 of a file is one string of the message.
pub const MAX_ARG_CHARS: usize = 4 << 20;

/// One argument of a command: a named parameter, a switch or a positional value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Argument {
    /// Parameter name as sent (`-Name` form), if any.
    pub name: Option<String>,
    /// Rendered value; `None` for a switch. SecureStrings render as a fixed placeholder.
    pub value: Option<String>,
    /// The value was a SecureString (content never captured).
    pub secure: bool,
}

/// One command of a pipeline: a cmdlet/function/executable name or, with `is_script`, script text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    pub name: String,
    pub is_script: bool,
    pub args: Vec<Argument>,
}

/// What the client asked the server to run.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct PipelineRequest {
    pub is_nested: bool,
    pub no_input: bool,
    pub add_to_history: bool,
    /// Statements; each statement is a pipeline of commands.
    pub statements: Vec<Vec<Command>>,
    /// Some part was cut or skipped because of caps.
    pub truncated: bool,
    /// Why the text of the request cannot be taken as what the target runs: a property that
    /// appears twice (PowerShell and this reader could pick different ones), a reference to
    /// nothing, a command without a name, or a value of an unexpected kind. The first reason.
    pub undecodable: Option<&'static str>,
}

impl PipelineRequest {
    /// Extracts the request from the parsed CREATE_PIPELINE object.
    pub fn from_value(v: &Value) -> Option<Self> {
        let mut w = Walk {
            refs: RefIndex::new(v),
            bad: None,
            cut: false,
        };
        let root = w.resolve(v)?.as_obj()?;
        let ps_value = w.unique(root, "PowerShell")?;
        let ps = w.resolve(ps_value)?.as_obj()?;
        let mut req = Self {
            is_nested: w.flag(ps, "IsNested"),
            no_input: w.flag(root, "NoInput"),
            add_to_history: w.flag(root, "AddToHistory"),
            ..Self::default()
        };
        match w.unique(ps, "Cmds") {
            Some(cmds) => w.statement(cmds, &mut req),
            None => w.fail("the pipeline has no Cmds"),
        }
        match w.unique(ps, "ExtraCmds") {
            None | Some(Value::Null) => {}
            Some(extra) => match w.resolve(extra) {
                Some(extra) if extra.as_obj().is_some() => {
                    for st in extra.items() {
                        let Some(st) = w.resolve(st).and_then(Value::as_obj) else {
                            w.fail("an ExtraCmds entry is not an object");
                            continue;
                        };
                        match w.unique(st, "Cmds") {
                            Some(cmds) => w.statement(cmds, &mut req),
                            None => w.fail("an ExtraCmds entry has no Cmds"),
                        }
                    }
                }
                _ => w.fail("ExtraCmds is not a list"),
            },
        }
        if req.statements.is_empty() {
            w.fail("the pipeline has no command");
        }
        req.truncated |= w.cut;
        req.undecodable = w.bad;
        Some(req)
    }

    /// Extracts the request from a GET_COMMAND_METADATA object (MS-PSRP 2.2.2.14). The server
    /// runs `Get-Command` for it, in a pipeline of its own, so it is audited as the command
    /// that it is: `Get-Command -Name a,b -CommandType ...` with the properties that are set.
    pub fn from_command_metadata(v: &Value) -> Option<Self> {
        let mut w = Walk {
            refs: RefIndex::new(v),
            bad: None,
            cut: false,
        };
        let root = w.resolve(v)?.as_obj()?;
        let mut cmd = Command {
            name: "Get-Command".to_owned(),
            is_script: false,
            args: Vec::new(),
        };
        for (property, parameter) in [
            ("Name", "-Name"),
            ("CommandType", "-CommandType"),
            ("Namespace", "-Namespace"),
            ("FullyQualifiedModule", "-FullyQualifiedModule"),
            ("ArgumentList", "-ArgumentList"),
        ] {
            let value = match w.unique(root, property) {
                None | Some(Value::Null) => continue,
                Some(value) => value,
            };
            let Some(value) = w.resolve(value) else {
                continue;
            };
            // a list is written the way a command line writes one: `a,b`
            let items = value.items();
            let mut texts = Vec::new();
            if items.is_empty() {
                texts.push(argument_to_text(value, MAX_ARG_CHARS, &w.refs));
            } else {
                for item in items.iter().take(MAX_ARGS) {
                    let item = w.resolve(item).unwrap_or(item);
                    texts.push(argument_to_text(item, MAX_ARG_CHARS, &w.refs));
                }
                w.cut |= items.len() > MAX_ARGS;
            }
            let mut joined = String::new();
            for (n, (text, cut)) in texts.into_iter().enumerate() {
                w.cut |= cut;
                if n > 0 {
                    joined.push(',');
                }
                joined.push_str(&text);
            }
            cmd.args.push(Argument {
                name: Some(parameter.to_owned()),
                value: Some(joined),
                secure: matches!(value, Value::Secure),
            });
        }
        Some(Self {
            statements: vec![vec![cmd]],
            truncated: w.cut,
            undecodable: w.bad,
            ..Self::default()
        })
    }

    /// The command line as a user would have typed it: commands joined with ` | `, statements with
    /// `; `. Script commands are shown verbatim.
    pub fn command_text(&self) -> String {
        let mut out = String::new();
        for (i, stmt) in self.statements.iter().enumerate() {
            if i > 0 {
                out.push_str("; ");
            }
            for (j, c) in stmt.iter().enumerate() {
                if j > 0 {
                    out.push_str(" | ");
                }
                c.write_text(&mut out);
            }
        }
        out
    }

    /// [`command_text`](Self::command_text) cut to at most `max_chars` characters; the flag says
    /// whether anything was cut.
    pub fn command_text_bounded(&self, max_chars: usize) -> (String, bool) {
        let full = self.command_text();
        if full.chars().count() <= max_chars {
            return (full, self.truncated);
        }
        (full.chars().take(max_chars).collect(), true)
    }
}

impl Command {
    fn write_text(&self, out: &mut String) {
        out.push_str(&self.name);
        for a in &self.args {
            out.push(' ');
            match (&a.name, &a.value) {
                (Some(n), Some(v)) => {
                    push_parameter(out, n);
                    out.push(' ');
                    out.push_str(&quote_if_needed(v));
                }
                (Some(n), None) => push_parameter(out, n),
                (None, Some(v)) => out.push_str(&quote_if_needed(v)),
                (None, None) => {}
            }
        }
    }
}

/// A parameter name as it reads on a command line: clients that call the API (`AddParameter`)
/// send it without the dash, which would read as a positional value.
fn push_parameter(out: &mut String, name: &str) {
    if !name.starts_with('-') {
        out.push('-');
    }
    out.push_str(name);
}

fn quote_if_needed(v: &str) -> String {
    let plain = !v.is_empty()
        && v.chars().all(|c| {
            c.is_alphanumeric()
                || matches!(
                    c,
                    '-' | '_' | '.' | ':' | '\\' | '/' | '$' | '@' | '%' | '*' | '+' | ','
                )
        });
    if plain {
        v.to_owned()
    } else {
        format!("'{}'", v.replace('\'', "''"))
    }
}

/// Reads the pipeline object with the same choices PowerShell makes, and says so when it could
/// not make them: see [`PipelineRequest::undecodable`].
struct Walk<'a> {
    refs: RefIndex<'a>,
    bad: Option<&'static str>,
    cut: bool,
}

impl<'a> Walk<'a> {
    fn fail(&mut self, why: &'static str) {
        self.bad.get_or_insert(why);
    }

    /// Follows a `<Ref>`; one that points at nothing is a failure.
    fn resolve(&mut self, v: &'a Value) -> Option<&'a Value> {
        let r = self.refs.resolve(v);
        if r.is_none() {
            self.fail("a reference points at no object");
        }
        r
    }

    /// The property `name` of `o`, when it appears once; twice is a failure.
    fn unique(&mut self, o: &'a Obj, name: &str) -> Option<&'a Value> {
        o.get_unique(name).unwrap_or_else(|_| {
            self.fail("a property of the pipeline appears twice");
            o.get(name)
        })
    }

    /// A boolean property; absent is false, one of another kind is a failure.
    fn flag(&mut self, o: &'a Obj, name: &str) -> bool {
        match self.unique(o, name) {
            None | Some(Value::Null) => false,
            Some(v) => {
                if let Some(Value::Bool(b)) = self.resolve(v) {
                    *b
                } else {
                    self.fail("a flag of the pipeline is not a boolean");
                    false
                }
            }
        }
    }

    /// A string by its base value, never by the `ToString` of a wrapper.
    fn text(&mut self, v: &'a Value) -> Option<&'a str> {
        let mut v = self.resolve(v)?;
        for _ in 0..4 {
            match v {
                Value::Str(s) => return Some(s),
                Value::Obj(o) => v = o.value.as_deref()?,
                _ => return None,
            }
        }
        None
    }

    fn statement(&mut self, cmds: &'a Value, req: &mut PipelineRequest) {
        if req.statements.len() >= MAX_STATEMENTS {
            req.truncated = true;
            return;
        }
        let Some(list) = self.resolve(cmds) else {
            return;
        };
        let stmt = self.commands(list);
        if stmt.is_empty() {
            self.fail("a statement has no command");
        } else {
            req.statements.push(stmt);
        }
    }

    fn commands(&mut self, cmds: &'a Value) -> Vec<Command> {
        let mut out = Vec::new();
        for c in cmds.items() {
            if out.len() >= MAX_COMMANDS {
                self.cut = true;
                break;
            }
            let Some(o) = self.resolve(c).and_then(Value::as_obj) else {
                self.fail("a command is not an object");
                continue;
            };
            let name = self
                .unique(o, "Cmd")
                .and_then(|v| self.text(v))
                .map(str::to_owned);
            let Some(name) = name else {
                self.fail("a command has no name");
                continue;
            };
            let (name, name_cut) = cap(&name);
            self.cut |= name_cut;
            let mut cmd = Command {
                name,
                is_script: self.flag(o, "IsScript"),
                args: Vec::new(),
            };
            match self.unique(o, "Args") {
                None | Some(Value::Null) => {}
                Some(args) => match self.resolve(args) {
                    Some(args) if args.as_obj().is_some() => {
                        for a in args.items() {
                            if cmd.args.len() >= MAX_ARGS {
                                self.cut = true;
                                break;
                            }
                            let arg = self.argument(a);
                            cmd.args.push(arg);
                        }
                    }
                    _ => self.fail("the arguments of a command are not a list"),
                },
            }
            out.push(cmd);
        }
        out
    }

    fn argument(&mut self, a: &'a Value) -> Argument {
        let Some(a) = self.resolve(a) else {
            return Argument {
                name: None,
                value: None,
                secure: false,
            };
        };
        // An argument is a {N, V} pair; a bare value is treated as a positional argument.
        let (name_v, value_v) = match a.as_obj() {
            Some(o) if o.get("N").is_some() || o.get("V").is_some() => {
                (self.unique(o, "N"), self.unique(o, "V"))
            }
            _ => (None, Some(a)),
        };
        let name = match name_v {
            None | Some(Value::Null) => None,
            Some(n) => {
                let t = self.text(n).map(str::to_owned);
                if t.is_none() {
                    self.fail("the name of an argument is not a string");
                }
                t
            }
        };
        let value_v = value_v.and_then(|v| self.resolve(v));
        match value_v {
            None | Some(Value::Null) => Argument {
                name,
                value: None,
                secure: false,
            },
            Some(Value::Secure) => Argument {
                name,
                value: Some("<SecureString>".to_owned()),
                secure: true,
            },
            Some(v) => {
                let (text, cut) = argument_to_text(v, MAX_ARG_CHARS, &self.refs);
                self.cut |= cut;
                Argument {
                    name,
                    value: Some(text),
                    secure: false,
                }
            }
        }
    }
}

fn cap(s: &str) -> (String, bool) {
    if s.chars().count() > MAX_ARG_CHARS {
        (s.chars().take(MAX_ARG_CHARS).collect(), true)
    } else {
        (s.to_owned(), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clixml::{Limits, parse};

    fn req(xml: &str) -> PipelineRequest {
        let p = parse(xml.as_bytes(), &Limits::default());
        PipelineRequest::from_value(&p.values[0]).unwrap()
    }

    #[test]
    fn script_pipeline() {
        let r = req(
            r#"<Obj RefId="0"><MS><B N="NoInput">true</B><B N="AddToHistory">false</B><Obj N="PowerShell" RefId="4"><MS><B N="IsNested">false</B><Nil N="ExtraCmds"/><Obj N="Cmds"><LST><Obj><MS><S N="Cmd">Write-Host 'hi'; Get-Date</S><B N="IsScript">true</B><Obj N="Args"><LST/></Obj></MS></Obj></LST></Obj></MS></Obj></MS></Obj>"#,
        );
        assert!(r.no_input);
        assert_eq!(r.command_text(), "Write-Host 'hi'; Get-Date");
    }

    #[test]
    fn cmdlet_with_args_and_extra_statements() {
        let r = req(r#"<Obj><MS><Obj N="PowerShell"><MS><Obj N="Cmds"><LST>
            <Obj><MS><S N="Cmd">Get-Process</S><B N="IsScript">false</B><Obj N="Args"><LST>
              <Obj><MS><S N="N">-Name</S><S N="V">power shell</S></MS></Obj>
              <Obj><MS><S N="N">-Id</S><I32 N="V">4</I32></MS></Obj>
              <Obj><MS><S N="N">-Verbose</S><Nil N="V"/></MS></Obj>
            </LST></Obj></MS></Obj>
            <Obj><MS><S N="Cmd">Out-String</S><B N="IsScript">false</B><Obj N="Args"><LST/></Obj></MS></Obj>
            </LST></Obj>
            <Obj N="ExtraCmds"><LST><Obj><MS><Obj N="Cmds"><LST><Obj><MS><S N="Cmd">whoami</S><B N="IsScript">false</B></MS></Obj></LST></Obj></MS></Obj></LST></Obj>
            </MS></Obj></MS></Obj>"#);
        assert_eq!(
            r.command_text(),
            "Get-Process -Name 'power shell' -Id 4 -Verbose | Out-String; whoami"
        );
    }

    #[test]
    fn secure_string_argument_is_redacted() {
        let r = req(
            r#"<Obj><MS><Obj N="PowerShell"><MS><Obj N="Cmds"><LST><Obj><MS><S N="Cmd">Set-X</S><Obj N="Args"><LST><Obj><MS><S N="N">-Password</S><SS N="V">AAAAsecretAAAA</SS></MS></Obj></LST></Obj></MS></Obj></LST></Obj></MS></Obj></MS></Obj>"#,
        );
        assert!(!format!("{r:?}").contains("secret"));
        assert!(r.statements[0][0].args[0].secure);
    }

    fn one(cmd_obj: &str) -> PipelineRequest {
        req(&format!(
            r#"<Obj><MS><Obj N="PowerShell"><MS><Obj N="Cmds"><LST>{cmd_obj}</LST></Obj></MS></Obj></MS></Obj>"#
        ))
    }

    #[test]
    fn property_names_match_without_regard_to_case() {
        let r = one(r#"<Obj><MS><S N="cMD">Get-Date</S><B N="isscript">false</B></MS></Obj>"#);
        assert_eq!(r.undecodable, None);
        assert_eq!(r.command_text(), "Get-Date");
    }

    #[test]
    fn a_name_in_both_members_and_props_is_not_decodable() {
        let r = one(
            r#"<Obj><Props><S N="Cmd">Get-Date</S></Props><MS><S N="Cmd">Invoke-Evil</S></MS></Obj>"#,
        );
        assert!(r.undecodable.is_some());
        // differently cased is the same name
        let r = one(r#"<Obj><MS><S N="Cmd">a</S><S N="CMD">b</S></MS></Obj>"#);
        assert!(r.undecodable.is_some());
        let r = one(
            r#"<Obj><MS><S N="Cmd">a</S><B N="IsScript">true</B><B N="IsScript">false</B></MS></Obj>"#,
        );
        assert!(r.undecodable.is_some());
        let r = one(
            r#"<Obj><MS><S N="Cmd">a</S><Obj N="Args"><LST/></Obj><Obj N="Args"><LST/></Obj></MS></Obj>"#,
        );
        assert!(r.undecodable.is_some());
    }

    #[test]
    fn a_command_that_cannot_be_read_is_not_skipped() {
        assert!(
            one(r"<Obj><MS><B N='IsScript'>true</B></MS></Obj>")
                .undecodable
                .is_some()
        );
        assert!(
            one(r#"<Obj><MS><I32 N="Cmd">4</I32></MS></Obj>"#)
                .undecodable
                .is_some()
        );
        assert!(one(r"<S>text</S>").undecodable.is_some());
        // a good command next to a bad one does not hide it
        let r =
            one(r#"<Obj><MS><S N="Cmd">ok</S></MS></Obj><Obj><MS><B N="x">true</B></MS></Obj>"#);
        assert!(r.undecodable.is_some());
        assert_eq!(r.command_text(), "ok");
    }

    #[test]
    fn a_pipeline_without_commands_is_not_decodable() {
        let r = req(
            r#"<Obj><MS><Obj N="PowerShell"><MS><Obj N="Cmds"><LST/></Obj></MS></Obj></MS></Obj>"#,
        );
        assert!(r.undecodable.is_some());
        let r =
            req(r#"<Obj><MS><Obj N="PowerShell"><MS><Nil N="ExtraCmds"/></MS></Obj></MS></Obj>"#);
        assert!(r.undecodable.is_some());
    }

    #[test]
    fn references_are_followed() {
        let r = req(r#"<Obj><MS><Obj N="PowerShell"><MS><Obj N="Cmds"><LST>
            <Obj RefId="9"><MS><S N="Cmd">Set-X</S><Obj N="Args" RefId="10"><LST><Obj RefId="11"><MS><S N="N">-Value</S><S N="V">one</S></MS></Obj></LST></Obj></MS></Obj>
            <Obj><MS><S N="Cmd">Set-Y</S><Ref N="Args" RefId="10"/></MS></Obj>
            </LST></Obj></MS></Obj></MS></Obj>"#);
        assert_eq!(r.undecodable, None);
        assert_eq!(r.command_text(), "Set-X -Value one | Set-Y -Value one");
        // a reference to nothing is not guessed at
        let r = one(r#"<Ref RefId="77"/>"#);
        assert!(r.undecodable.is_some());
    }

    #[test]
    fn a_wrapped_name_is_read_by_its_base_value() {
        let r = one(
            r#"<Obj><MS><Obj N="Cmd"><S>Get-Date</S><ToString>Invoke-Evil</ToString></Obj></MS></Obj>"#,
        );
        assert_eq!(r.command_text(), "Get-Date");
        // an object with no base value is not a name
        let r = one(r#"<Obj><MS><Obj N="Cmd"><ToString>Invoke-Evil</ToString></Obj></MS></Obj>"#);
        assert!(r.undecodable.is_some());
    }

    #[test]
    fn an_argument_with_a_base_value_and_a_tostring_shows_both() {
        let r = one(
            r#"<Obj><MS><S N="Cmd">Write-Host</S><Obj N="Args"><LST><Obj><MS><S N="N">-ForegroundColor</S><Obj N="V"><TN><T>System.ConsoleColor</T></TN><ToString>Red</ToString><I32>12</I32></Obj></MS></Obj></LST></Obj></MS></Obj>"#,
        );
        assert_eq!(r.command_text(), "Write-Host -ForegroundColor '12 [Red]'");
    }

    #[test]
    fn parameter_names_sent_without_a_dash_get_one() {
        let r = one(
            r#"<Obj><MS><S N="Cmd">Connect-X</S><Obj N="Args"><LST><Obj><MS><S N="N">Token</S><S N="V">abc</S></MS></Obj><Obj><MS><S N="N">Force</S><Nil N="V"/></MS></Obj></LST></Obj></MS></Obj>"#,
        );
        assert_eq!(r.command_text(), "Connect-X -Token abc -Force");
    }

    #[test]
    fn bounded_text() {
        let r = req(
            r#"<Obj><MS><Obj N="PowerShell"><MS><Obj N="Cmds"><LST><Obj><MS><S N="Cmd">aaaaaaaaaaaaaaaaaaaa</S><B N="IsScript">true</B></MS></Obj></LST></Obj></MS></Obj></MS></Obj>"#,
        );
        let (t, cut) = r.command_text_bounded(5);
        assert_eq!(t, "aaaaa");
        assert!(cut);
    }
}
