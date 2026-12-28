//! Turns decoded PSRP messages into terminal text: `PS> command`, then the output, errors and
//! host interaction the way an interactive session would have shown them.
//!
//! PSRP carries objects, not a byte stream, so objects are shown in a `Format-List`-like layout;
//! text produced with `Out-String` or by host calls (`Write-Host`, prompts) appears verbatim.
//! All text that comes from the remote side is stripped of control characters so a target cannot
//! inject escape sequences into a recording that an administrator replays.

use std::collections::{HashMap, VecDeque};

use crate::body::{Body, ErrorInfo, PipelineStateKind, ProgressInfo, RecordKind};
use crate::clixml::Value;
use crate::host::{HostCall, HostResponse};
use crate::message::Message;
use crate::pipeline::PipelineRequest;
use crate::text::{sanitize_for_terminal, value_to_text};

/// Which way a message travelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Client to server: requests, `Send` data.
    ClientToServer,
    /// Server to client: responses, `Receive` data.
    ServerToClient,
}

/// Options for [`Renderer`].
#[derive(Clone, Debug)]
pub struct RenderOptions {
    /// Colour errors and warnings with ANSI SGR sequences (generated here, never copied).
    pub ansi: bool,
    /// Prompt printed before each command.
    pub prompt: String,
    /// Print progress records as one line each.
    pub show_progress: bool,
    /// Longest terminal line; longer ones are cut with a marker.
    pub max_line_chars: usize,
    /// Characters of command text shown per command.
    pub max_command_chars: usize,
    /// Characters of output shown per pipeline; the rest is replaced by one notice.
    pub max_output_chars_per_pipeline: usize,
}

impl Default for RenderOptions {
    fn default() -> Self {
        Self {
            ansi: true,
            prompt: "PS> ".to_owned(),
            show_progress: false,
            max_line_chars: 4096,
            max_command_chars: 8 * 1024,
            max_output_chars_per_pipeline: 4 * 1024 * 1024,
        }
    }
}

const RED: &str = "\x1b[91m";
const YELLOW: &str = "\x1b[93m";
const GREEN: &str = "\x1b[92m";
const GRAY: &str = "\x1b[90m";
const RESET: &str = "\x1b[0m";

const MAX_PENDING_CALLS: usize = 64;
const MAX_RECENT: usize = 32;
const MAX_LIST_PROPS: usize = 64;
const MAX_VALUE_CHARS: usize = 512;

/// What a pending host call needs when its response arrives.
#[derive(Clone, Debug)]
enum Pending {
    Prompt { fields: Vec<(String, bool)> },
    Choice { labels: Vec<String> },
    ReadLine,
    ReadSecure,
    Credential { user: String },
}

/// Stateful renderer; feed it messages in the order they were observed.
#[derive(Debug)]
pub struct Renderer {
    opts: RenderOptions,
    at_line_start: bool,
    pending: HashMap<i64, Pending>,
    pending_order: VecDeque<i64>,
    recent_host: VecDeque<String>,
    recent_info: VecDeque<String>,
    pipeline_chars: usize,
    output_cut: bool,
    last_error: Option<String>,
}

impl Renderer {
    pub fn new(opts: RenderOptions) -> Self {
        Self {
            opts,
            at_line_start: true,
            pending: HashMap::new(),
            pending_order: VecDeque::new(),
            recent_host: VecDeque::new(),
            recent_info: VecDeque::new(),
            pipeline_chars: 0,
            output_cut: false,
            last_error: None,
        }
    }

    /// Renders one message. Returns the terminal text to append (may be empty).
    pub fn render(&mut self, dir: Direction, _msg: &Message, body: &Body) -> String {
        let mut out = String::new();
        match (dir, body) {
            (Direction::ClientToServer, Body::CreatePipeline(req)) => self.command(&mut out, req),
            (Direction::ClientToServer, Body::HostResponse(r)) => self.host_response(&mut out, r),
            (Direction::ServerToClient, Body::HostCall(c)) => self.host_call(&mut out, c),
            (Direction::ServerToClient, Body::PipelineOutput(v)) => self.output(&mut out, v),
            (Direction::ServerToClient, Body::Error(e)) => self.error(&mut out, e),
            (Direction::ServerToClient, Body::Record { kind, message }) => {
                self.record(&mut out, *kind, message)
            }
            (Direction::ServerToClient, Body::Progress(p)) => self.progress(&mut out, p),
            (Direction::ServerToClient, Body::PipelineState { state, reason }) => {
                self.state(&mut out, *state, reason.as_ref());
            }
            _ => {}
        }
        out
    }

    // ---- helpers -------------------------------------------------------------------------

    fn line_start(&mut self, out: &mut String) {
        if !self.at_line_start {
            out.push_str("\r\n");
            self.at_line_start = true;
        }
    }

    fn paint(&self, color: &str, s: &str) -> String {
        if self.opts.ansi && !s.is_empty() {
            format!("{color}{s}{RESET}")
        } else {
            s.to_owned()
        }
    }

    /// Appends remote text. `newline` ends the line after it (an empty text then gives an empty
    /// line, like `Write-Host ''`).
    fn put(&mut self, out: &mut String, text: &str, newline: bool, color: Option<&str>) {
        let clean = sanitize_for_terminal(text);
        let clean = self.cap_lines(&clean);
        if !self.charge(out, &clean) {
            return;
        }
        if !clean.is_empty() {
            match color {
                Some(c) => out.push_str(&self.paint(c, &clean)),
                None => out.push_str(&clean),
            }
            self.at_line_start = clean.ends_with('\n');
        }
        if newline {
            if !clean.ends_with('\n') {
                out.push_str("\r\n");
            }
            self.at_line_start = true;
        }
    }

    fn cap_lines(&self, s: &str) -> String {
        let max = self.opts.max_line_chars.max(16);
        if s.chars().count() <= max {
            return s.to_owned();
        }
        let mut out = String::with_capacity(s.len().min(max * 2));
        for (i, line) in s.split("\r\n").enumerate() {
            if i > 0 {
                out.push_str("\r\n");
            }
            if line.chars().count() > max {
                out.extend(line.chars().take(max));
                out.push_str("...[line cut]");
            } else {
                out.push_str(line);
            }
        }
        out
    }

    /// Accounts output against the per-pipeline budget. Returns false once the budget is spent.
    fn charge(&mut self, out: &mut String, s: &str) -> bool {
        if self.output_cut {
            return false;
        }
        self.pipeline_chars = self.pipeline_chars.saturating_add(s.chars().count());
        if self.pipeline_chars > self.opts.max_output_chars_per_pipeline {
            self.output_cut = true;
            self.line_start(out);
            out.push_str(&self.paint(GRAY, "[output cut: per-pipeline recording limit reached]"));
            out.push_str("\r\n");
            self.at_line_start = true;
            return false;
        }
        true
    }

    fn remember(list: &mut VecDeque<String>, s: &str) {
        if list.len() >= MAX_RECENT {
            list.pop_front();
        }
        list.push_back(s.to_owned());
    }

    fn take_if_present(list: &mut VecDeque<String>, s: &str) -> bool {
        if let Some(pos) = list.iter().position(|x| x == s) {
            list.remove(pos);
            true
        } else {
            false
        }
    }

    // ---- client to server ----------------------------------------------------------------

    fn command(&mut self, out: &mut String, req: &PipelineRequest) {
        self.pipeline_chars = 0;
        self.output_cut = false;
        self.last_error = None;
        self.line_start(out);
        let (text, cut) = req.command_text_bounded(self.opts.max_command_chars);
        let clean = sanitize_for_terminal(&text);
        let prompt = self.paint(GREEN, &sanitize_for_terminal(&self.opts.prompt));
        let cont = ">> ";
        for (i, line) in clean.split("\r\n").enumerate() {
            if i == 0 {
                out.push_str(&prompt);
            } else {
                out.push_str(cont);
            }
            out.push_str(&self.cap_lines(line));
            out.push_str("\r\n");
        }
        if cut {
            out.push_str(&self.paint(GRAY, "[command text cut]"));
            out.push_str("\r\n");
        }
        self.at_line_start = true;
    }

    fn host_response(&mut self, out: &mut String, r: &HostResponse) {
        let Some(p) = self.pending.remove(&r.call_id) else {
            return;
        };
        self.pending_order.retain(|id| *id != r.call_id);
        if r.error.is_some() {
            self.put(out, "[host call failed]", true, Some(GRAY));
            return;
        }
        match p {
            Pending::ReadLine => {
                let s = r
                    .result
                    .as_ref()
                    .map_or_default(|v| value_to_text(v, MAX_VALUE_CHARS).0);
                self.put(out, &s, true, None);
            }
            Pending::ReadSecure => self.put(out, "", true, None),
            Pending::Choice { labels } => {
                let idx = r.result.as_ref().and_then(Value::as_i64);
                let shown = idx
                    .and_then(|i| usize::try_from(i).ok())
                    .and_then(|i| labels.get(i))
                    .cloned()
                    .unwrap_or_else(|| idx.map_or_default(|i| i.to_string()));
                self.put(out, &shown, true, None);
            }
            Pending::Prompt { fields } => {
                let mut parts = Vec::new();
                if let Some(Value::Obj(o)) = &r.result {
                    for (k, v) in &o.dict {
                        let key = k.as_str().unwrap_or_default();
                        let secure_field = fields.iter().any(|(n, sec)| *sec && n == key);
                        let shown = match v {
                            _ if secure_field => "********".to_owned(),
                            Value::Secure => "********".to_owned(),
                            other => value_to_text(other, MAX_VALUE_CHARS).0,
                        };
                        parts.push((key.to_owned(), shown));
                    }
                }
                if parts.len() <= 1 || fields.len() <= 1 {
                    let joined = parts.first().map_or_default(|(_, v)| v.clone());
                    self.put(out, &joined, true, None);
                } else {
                    for (k, v) in parts {
                        self.put(out, &format!("{k}: {v}"), true, None);
                    }
                }
            }
            Pending::Credential { user } => {
                self.put(
                    out,
                    &format!("[credential supplied for {user}]"),
                    true,
                    Some(GRAY),
                );
            }
        }
    }

    // ---- server to client ----------------------------------------------------------------

    fn remember_call(&mut self, id: i64, p: Pending) {
        if self.pending_order.len() >= MAX_PENDING_CALLS
            && let Some(old) = self.pending_order.pop_front()
        {
            self.pending.remove(&old);
        }
        self.pending_order.push_back(id);
        self.pending.insert(id, p);
    }

    fn host_call(&mut self, out: &mut String, c: &HostCall) {
        let arg_text = |i: usize| -> String {
            c.args
                .get(i)
                .map_or_default(|v| value_to_text(v, MAX_VALUE_CHARS * 8).0)
        };
        match c.method.as_str() {
            "WriteLine1" => self.put(out, "", true, None),
            "WriteLine2" => self.write_line(out, &arg_text(0)),
            "WriteLine3" => self.write_line(out, &arg_text(2)),
            "Write1" => self.put(out, &arg_text(0), false, None),
            "Write2" => self.put(out, &arg_text(2), false, None),
            "WriteErrorLine" => {
                self.line_start(out);
                self.put(out, &arg_text(0), true, Some(RED));
            }
            "WriteWarningLine" => self.stream_line(out, RecordKind::Warning, &arg_text(0), true),
            "WriteVerboseLine" => self.stream_line(out, RecordKind::Verbose, &arg_text(0), true),
            "WriteDebugLine" => self.stream_line(out, RecordKind::Debug, &arg_text(0), true),
            "WriteProgress" => {
                if self.opts.show_progress
                    && let Some(p) = c.args.get(1)
                {
                    let info = crate::body::ProgressInfo {
                        activity: p
                            .get("Activity")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        status: p
                            .get("StatusDescription")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        percent: p
                            .get("PercentComplete")
                            .and_then(Value::as_i64)
                            .unwrap_or(-1),
                        current_operation: None,
                        completed: false,
                    };
                    self.progress(out, &info);
                }
            }
            "ReadLine" => self.remember_call(c.call_id, Pending::ReadLine),
            "ReadLineAsSecureString" => self.remember_call(c.call_id, Pending::ReadSecure),
            "Prompt" => self.prompt(out, c),
            "PromptForChoice" => self.prompt_choice(out, c, &arg_text(0), &arg_text(1)),
            "PromptForCredential1" | "PromptForCredential2" => {
                let caption = arg_text(0);
                let message = arg_text(1);
                let user = arg_text(2);
                self.line_start(out);
                if !caption.is_empty() {
                    self.put(out, &caption, true, None);
                }
                if !message.is_empty() {
                    self.put(out, &message, true, None);
                }
                self.put(out, "Credential:", true, None);
                self.remember_call(c.call_id, Pending::Credential { user });
            }
            _ => {}
        }
    }

    fn write_line(&mut self, out: &mut String, text: &str) {
        if Self::take_if_present(&mut self.recent_info, text) {
            return;
        }
        Self::remember(&mut self.recent_host, text);
        self.put(out, text, true, None);
    }

    fn stream_line(&mut self, out: &mut String, kind: RecordKind, text: &str, from_host: bool) {
        let key = format!("{kind:?}:{text}");
        if from_host {
            if Self::take_if_present(&mut self.recent_info, &key) {
                return;
            }
            Self::remember(&mut self.recent_host, &key);
        } else {
            if Self::take_if_present(&mut self.recent_host, &key) {
                return;
            }
            Self::remember(&mut self.recent_info, &key);
        }
        self.line_start(out);
        let prefix = match kind {
            RecordKind::Warning => "WARNING: ",
            RecordKind::Verbose => "VERBOSE: ",
            RecordKind::Debug => "DEBUG: ",
            RecordKind::Information => "",
        };
        self.put(out, &format!("{prefix}{text}"), true, Some(YELLOW));
    }

    fn prompt(&mut self, out: &mut String, c: &HostCall) {
        self.line_start(out);
        let caption = c.args.first().map_or_default(|v| value_to_text(v, 1024).0);
        let message = c.args.get(1).map_or_default(|v| value_to_text(v, 1024).0);
        if !caption.is_empty() {
            self.put(out, &caption, true, None);
        }
        if !message.is_empty() {
            self.put(out, &message, true, None);
        }
        let mut fields = Vec::new();
        if let Some(descs) = c.args.get(2) {
            for d in descs.items().iter().take(16) {
                let name = d
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let type_name = d
                    .get("parameterTypeFullName")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let secure =
                    type_name.contains("SecureString") || type_name.contains("PSCredential");
                let label = d
                    .get("label")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&name)
                    .to_owned();
                self.put(out, &format!("{label}: "), false, None);
                fields.push((name, secure));
                // Several fields are shown on their own lines.
                if descs.items().len() > 1 {
                    self.put(out, "", true, None);
                }
            }
        }
        self.remember_call(c.call_id, Pending::Prompt { fields });
    }

    fn prompt_choice(&mut self, out: &mut String, c: &HostCall, caption: &str, message: &str) {
        self.line_start(out);
        if !caption.is_empty() {
            self.put(out, caption, true, None);
        }
        if !message.is_empty() {
            self.put(out, message, true, None);
        }
        let mut shown = Vec::new();
        let mut labels = Vec::new();
        if let Some(choices) = c.args.get(2) {
            for ch in choices.items().iter().take(32) {
                let raw = ch.get("label").and_then(Value::as_str).unwrap_or_default();
                // "&Yes": the character after '&' is the hot key.
                let (hot, plain) = match raw.split_once('&') {
                    Some((a, b)) => (b.chars().next(), format!("{a}{b}")),
                    None => (None, raw.to_owned()),
                };
                let key = hot.map_or_default(|h| h.to_ascii_uppercase().to_string());
                shown.push(format!("[{key}] {plain}"));
                labels.push(if key.is_empty() { plain } else { key });
            }
        }
        self.put(out, &format!("{}: ", shown.join("  ")), false, None);
        self.remember_call(c.call_id, Pending::Choice { labels });
    }

    fn output(&mut self, out: &mut String, v: &Value) {
        match v {
            Value::Null => {}
            Value::Str(s) => self.put(out, s, true, None),
            // a primitive that carries extra properties (`Get-Date` is a `DT` with `DisplayHint`)
            // is shown as its value, not as the extra properties alone
            Value::Obj(o)
                if o.value.is_none()
                    && !o.props.is_empty()
                    && o.items.is_empty()
                    && o.dict.is_empty() =>
            {
                self.list_block(out, v);
            }
            other => {
                let (t, _) = value_to_text(other, MAX_VALUE_CHARS * 64);
                self.put(out, &t, true, None);
            }
        }
    }

    /// `Format-List`-like block for a property bag.
    fn list_block(&mut self, out: &mut String, v: &Value) {
        let Some(o) = v.as_obj() else { return };
        let width = o
            .props
            .iter()
            .take(MAX_LIST_PROPS)
            .map(|(n, _)| n.chars().count())
            .max()
            .unwrap_or(0)
            .min(40);
        for (name, val) in o.props.iter().take(MAX_LIST_PROPS) {
            let (text, cut) = value_to_text(val, MAX_VALUE_CHARS);
            let text = text.replace(['\r', '\n'], " ");
            let line = format!("{name:<width$} : {text}{}", if cut { "..." } else { "" });
            self.put(out, &line, true, None);
        }
        if o.props.len() > MAX_LIST_PROPS {
            self.put(out, "...", true, None);
        }
        self.put(out, "", true, None);
    }

    fn error(&mut self, out: &mut String, e: &ErrorInfo) {
        self.last_error = Some(e.message.clone());
        self.line_start(out);
        self.put(out, &e.message, true, Some(RED));
        if let Some(pos) = &e.position {
            self.put(out, pos, true, Some(RED));
        }
        if let Some(cat) = &e.category {
            self.put(
                out,
                &format!("    + CategoryInfo          : {cat}"),
                true,
                Some(RED),
            );
        }
        if let Some(id) = &e.fully_qualified_error_id {
            self.put(
                out,
                &format!("    + FullyQualifiedErrorId : {id}"),
                true,
                Some(RED),
            );
        }
    }

    fn record(&mut self, out: &mut String, kind: RecordKind, message: &str) {
        match kind {
            // Write-Host output arrives as an information record; the host call (if the client
            // has a host) carries the same text and is deduplicated.
            RecordKind::Information => {
                if Self::take_if_present(&mut self.recent_host, message) {
                    return;
                }
                Self::remember(&mut self.recent_info, message);
                self.put(out, message, true, None);
            }
            other => self.stream_line(out, other, message, false),
        }
    }

    fn progress(&mut self, out: &mut String, p: &ProgressInfo) {
        if !self.opts.show_progress || p.completed {
            return;
        }
        self.line_start(out);
        let pct = if p.percent >= 0 {
            format!(" {}%", p.percent)
        } else {
            String::new()
        };
        let line = format!("[progress] {}: {}{pct}", p.activity, p.status);
        self.put(out, &line, true, Some(GRAY));
    }

    fn state(&mut self, out: &mut String, state: PipelineStateKind, reason: Option<&ErrorInfo>) {
        match state {
            PipelineStateKind::Failed => {
                if let Some(r) = reason
                    && self.last_error.as_deref() != Some(r.message.as_str())
                {
                    self.error(out, r);
                }
            }
            PipelineStateKind::Stopped => {
                self.line_start(out);
                self.put(out, "[pipeline stopped]", true, Some(GRAY));
            }
            _ => {}
        }
        if state.is_final() {
            self.line_start(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clixml::{Limits, parse};
    use crate::message::{Destination, Guid, MessageType};

    fn dummy() -> Message {
        Message {
            destination: Destination::Client,
            message_type: MessageType::PipelineOutput,
            rpid: Guid::default(),
            pid: Guid::default(),
            payload: Vec::new(),
            payload_len: 0,
            truncated: false,
            payload_sha256: [0; 32],
        }
    }

    fn plain() -> Renderer {
        Renderer::new(RenderOptions {
            ansi: false,
            ..RenderOptions::default()
        })
    }

    #[test]
    fn output_is_sanitised() {
        let mut r = plain();
        let s = r.render(
            Direction::ServerToClient,
            &dummy(),
            &Body::PipelineOutput(Value::Str("ok\x1b]52;c;ZXZpbA==\x07\nnext".into())),
        );
        assert!(!s.contains('\x1b'));
        assert!(!s.contains('\x07'));
        assert_eq!(s, "ok]52;c;ZXZpbA==\r\nnext\r\n");
    }

    #[test]
    fn property_bag_list() {
        let p = parse(
            b"<Obj><MS><S N=\"Name\">svc</S><I32 N=\"Id\">4</I32></MS></Obj>",
            &Limits::default(),
        );
        let mut r = plain();
        let s = r.render(
            Direction::ServerToClient,
            &dummy(),
            &Body::PipelineOutput(p.values[0].clone()),
        );
        assert_eq!(s, "Name : svc\r\nId   : 4\r\n\r\n");
    }

    #[test]
    fn a_date_with_a_display_hint_is_shown_as_the_date() {
        // `Get-Date` over remoting: a DT primitive with the extended property DisplayHint
        let p = parse(
            b"<Obj RefId=\"0\"><DT>2026-12-28T18:30:19.1+00:00</DT><MS><Obj N=\"DisplayHint\" RefId=\"1\"><TN RefId=\"0\"><T>Microsoft.PowerShell.Commands.DisplayHintType</T><T>System.Enum</T></TN><ToString>DateTime</ToString><I32>2</I32></Obj></MS></Obj>",
            &Limits::default(),
        );
        let mut r = plain();
        let s = r.render(
            Direction::ServerToClient,
            &dummy(),
            &Body::PipelineOutput(p.values[0].clone()),
        );
        assert_eq!(s, "2026-12-28T18:30:19.1+00:00\r\n");
    }

    #[test]
    fn long_lines_and_budget_are_capped() {
        let mut r = Renderer::new(RenderOptions {
            ansi: false,
            max_line_chars: 20,
            max_output_chars_per_pipeline: 100,
            ..RenderOptions::default()
        });
        let s = r.render(
            Direction::ServerToClient,
            &dummy(),
            &Body::PipelineOutput(Value::Str("a".repeat(50))),
        );
        assert!(s.contains("...[line cut]"));
        let mut all = String::new();
        for _ in 0..50 {
            all.push_str(&r.render(
                Direction::ServerToClient,
                &dummy(),
                &Body::PipelineOutput(Value::Str("b".repeat(10))),
            ));
        }
        assert_eq!(all.matches("per-pipeline recording limit").count(), 1);
    }

    #[test]
    fn prompt_and_response_flow() {
        let mut r = plain();
        let call = HostCall {
            call_id: 5,
            method_id: 23,
            method: "Prompt".into(),
            args: vec![Value::Str(String::new()), Value::Str(String::new()), {
                let p = parse(b"<Obj><LST><Obj><MS><S N=\"name\">Your name</S><S N=\"label\"></S></MS></Obj></LST></Obj>", &Limits::default());
                p.values[0].clone()
            }],
        };
        let s = r.render(Direction::ServerToClient, &dummy(), &Body::HostCall(call));
        assert_eq!(s, "Your name: ");
        let resp = HostResponse {
            call_id: 5,
            method_id: 23,
            method: "Prompt".into(),
            result: Some(parse(b"<Obj><DCT><En><S N=\"Key\">Your name</S><SS N=\"Value\">c2VjcmV0</SS></En></DCT></Obj>", &Limits::default()).values[0].clone()),
            error: None,
        };
        let s = r.render(
            Direction::ClientToServer,
            &dummy(),
            &Body::HostResponse(resp),
        );
        assert_eq!(s, "********\r\n");
    }

    #[test]
    fn host_call_and_information_record_are_not_duplicated() {
        let mut r = plain();
        let call = HostCall {
            call_id: -100,
            method_id: 16,
            method: "WriteLine2".into(),
            args: vec![Value::Str("hello".into())],
        };
        let a = r.render(Direction::ServerToClient, &dummy(), &Body::HostCall(call));
        let b = r.render(
            Direction::ServerToClient,
            &dummy(),
            &Body::Record {
                kind: RecordKind::Information,
                message: "hello".into(),
            },
        );
        assert_eq!(a, "hello\r\n");
        assert_eq!(b, "");
    }
}
