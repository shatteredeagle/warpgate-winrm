use poem_openapi::{Enum, Object, Union};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use warpgate_tls::TlsMode;

use super::defaults::{
    _default_empty_string, _default_username, _default_winrm_ask_ttl_minutes, _default_winrm_port,
};
use super::target::{TargetSecrets, Tls};
use crate::secrets::MaybeSecretRef;

/// Longest time a supplied password may be kept (12 hours)
pub const WINRM_ASK_MAX_TTL_MINUTES: u32 = 720;

#[derive(Debug, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct TargetWinRmOptions {
    #[serde(default = "_default_empty_string")]
    pub host: String,

    #[serde(default = "_default_winrm_port")]
    #[oai(validator(minimum(value = "1")))]
    #[schemars(range(min = 1))]
    pub port: u16,

    /// TLS toward the target's WinRM service (5986). Verification is
    /// controlled by `tls.verify`; WinRM hosts commonly use self-signed certificates.
    #[serde(default)]
    pub tls: Tls,

    #[serde(default = "_default_username")]
    pub username: String,

    #[serde(default)]
    pub domain: Option<String>,

    /// Let WMI/CIM and other WS-Man requests that are not about shells
    /// (`.../wsman/1/wmi/root/cimv2/...`, `Get-CimInstance -ComputerName`,
    /// `wmic /node`) through to the target. Off by default: such requests can
    /// run code (`Win32_Process.Create`) and read the whole machine, and
    /// Warpgate does not decode them. Each one that is let through is audited
    /// (`WinRmNonShellRequestAllowed1`). Listing or reading shells stays
    /// refused either way.
    #[serde(default)]
    #[oai(default)]
    pub allow_wmi: bool,

    // How Warpgate authenticates to the target. A plain comment: a field
    // description wraps the union in allOf, which typescript-fetch
    // misgenerates.
    #[serde(default)]
    pub auth: WinRmTargetAuth,
}

/// The port WinRM listens on over plain HTTP
pub const WINRM_HTTP_PORT: u16 = 5985;

/// What a config file or gitops target says. Only the port needs the rest of the
/// target to be known: left out, it follows the TLS mode, so that a plain HTTP
/// target does not talk to the HTTPS listener (the target then drops the
/// connection). A port that is written down is used as it is.
#[derive(Deserialize)]
struct RawTargetWinRmOptions {
    #[serde(default = "_default_empty_string")]
    host: String,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    tls: Tls,
    #[serde(default = "_default_username")]
    username: String,
    #[serde(default)]
    domain: Option<String>,
    #[serde(default)]
    allow_wmi: bool,
    #[serde(default)]
    auth: WinRmTargetAuth,
}

// Not `#[serde(from)]`: schemars would then describe the raw shape, and the schemas
// of the config file and gitops keep the documented port
impl<'de> Deserialize<'de> for TargetWinRmOptions {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        RawTargetWinRmOptions::deserialize(deserializer).map(Self::from)
    }
}

impl From<RawTargetWinRmOptions> for TargetWinRmOptions {
    fn from(raw: RawTargetWinRmOptions) -> Self {
        let port = raw.port.unwrap_or_else(|| {
            if raw.tls.mode == TlsMode::Disabled {
                WINRM_HTTP_PORT
            } else {
                _default_winrm_port()
            }
        });
        Self {
            host: raw.host,
            port,
            tls: raw.tls,
            username: raw.username,
            domain: raw.domain,
            allow_wmi: raw.allow_wmi,
            auth: raw.auth,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Union, JsonSchema)]
#[serde(tag = "kind")]
#[oai(discriminator_name = "kind", one_of)]
pub enum WinRmTargetAuth {
    /// HTTP Basic over TLS. The target must allow Basic (it is off by default).
    #[serde(rename = "basic")]
    Basic(WinRmTargetBasicAuth),
    /// SPNEGO. Works over TLS (5986) and over plain HTTP (5985), where every
    /// message is encrypted with the negotiated session key.
    #[serde(rename = "negotiate")]
    Negotiate(WinRmTargetNegotiateAuth),
    /// No account password is stored anywhere. The user supplies it when they
    /// start a connection, and Warpgate keeps it in memory only, for the
    /// session and at most `ttl_minutes`.
    #[serde(rename = "ask_at_connect")]
    AskAtConnect(WinRmTargetAskAuth),
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct WinRmTargetBasicAuth {
    pub password: MaybeSecretRef,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
pub struct WinRmTargetNegotiateAuth {
    pub password: MaybeSecretRef,

    /// Kerberos KDC: `tcp://dc:88`, `udp://dc:88` or a KDC proxy `https://`
    /// URL. When set, Negotiate uses Kerberos only, and NTLM only when
    /// `allow_ntlm_fallback` is on: an unreachable KDC fails the connection
    /// otherwise. When empty, Negotiate uses NTLM.
    #[serde(default)]
    #[oai(validator(max_length = 2048, pattern = r"^$|^(tcp|udp|https?)://.+"))]
    #[schemars(length(max = 2048), pattern(r"^$|^(tcp|udp|https?)://.+"))]
    pub kdc_url: Option<String>,

    /// The host name Kerberos builds the service name `HTTP/<name>` from when
    /// it differs from `host` (an IP address, a forwarded port or a name that
    /// only the KDC knows). Empty means `host`.
    #[serde(default)]
    #[oai(validator(max_length = 253))]
    #[schemars(length(max = 253))]
    pub spn_host: Option<String>,

    /// With a KDC URL set: let Negotiate fall back to NTLM when Kerberos
    /// fails. Off by default: the KDC's error answers are not authenticated,
    /// so whoever can disturb the KDC traffic could push the connection to
    /// NTLM and obtain a crackable or relayable proof of the stored account.
    /// Without a KDC URL Negotiate uses NTLM anyway.
    #[serde(default)]
    #[oai(default)]
    pub allow_ntlm_fallback: bool,
}

/// How Warpgate authenticates to the target once the user has supplied the
/// password. Deliberately has no `password` field and refuses unknown fields,
/// so a stored secret cannot be smuggled into a target that must not hold one.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Object, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WinRmTargetAskAuth {
    // How Warpgate talks to the target. Only `basic` (HTTP Basic over TLS)
    // can be saved for now. Deliberately neither a doc comment nor
    // `oai(default)`: an enum field with a description or a default becomes an
    // inline `allOf` in the schema, which the TypeScript client generator
    // turns into invalid code inside a union member. The admin API therefore
    // requires the field; config files and gitops still default it.
    #[serde(default)]
    pub protocol: WinRmAskProtocol,

    /// How long a supplied password is kept, counted from the moment it was
    /// supplied. The session ending wipes it earlier.
    #[serde(default = "_default_winrm_ask_ttl_minutes")]
    #[oai(
        default = "_default_winrm_ask_ttl_minutes",
        validator(minimum(value = "1"), maximum(value = "720"))
    )]
    #[schemars(range(min = 1, max = 720))]
    pub ttl_minutes: u32,
}

impl Default for WinRmTargetAskAuth {
    fn default() -> Self {
        Self {
            protocol: WinRmAskProtocol::default(),
            ttl_minutes: _default_winrm_ask_ttl_minutes(),
        }
    }
}

/// Upstream protocol of an ask-at-connect target
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, Enum, JsonSchema)]
pub enum WinRmAskProtocol {
    #[serde(rename = "basic")]
    #[default]
    Basic,
    /// Not usable yet: refused when the target is saved
    #[serde(rename = "negotiate")]
    Negotiate,
}

impl Default for WinRmTargetAuth {
    fn default() -> Self {
        Self::Basic(WinRmTargetBasicAuth {
            password: MaybeSecretRef::default(),
        })
    }
}

impl WinRmTargetAuth {
    /// The stored account password of the target, or `None` when the target
    /// has none (`ask_at_connect`: the user supplies it and it lives in memory
    /// only). Callers must handle `None` explicitly: there is no empty-string
    /// stand-in, so a code path that forgot the new kind cannot send an empty
    /// password to the target.
    pub const fn password(&self) -> Option<&MaybeSecretRef> {
        match self {
            Self::Basic(auth) => Some(&auth.password),
            Self::Negotiate(auth) => Some(&auth.password),
            Self::AskAtConnect(_) => None,
        }
    }

    /// [`Self::password`] for changing it; `None` for `ask_at_connect`
    pub const fn password_mut(&mut self) -> Option<&mut MaybeSecretRef> {
        match self {
            Self::Basic(auth) => Some(&mut auth.password),
            Self::Negotiate(auth) => Some(&mut auth.password),
            Self::AskAtConnect(_) => None,
        }
    }

    pub const fn negotiate(&self) -> Option<&WinRmTargetNegotiateAuth> {
        match self {
            Self::Negotiate(auth) => Some(auth),
            Self::Basic(_) | Self::AskAtConnect(_) => None,
        }
    }

    pub const fn ask_at_connect(&self) -> Option<&WinRmTargetAskAuth> {
        match self {
            Self::AskAtConnect(auth) => Some(auth),
            Self::Basic(_) | Self::Negotiate(_) => None,
        }
    }
}

impl TargetWinRmOptions {
    /// The first setting that can never work, as the form field and the reason
    pub fn invalid_setting(&self) -> Option<(&'static str, &'static str)> {
        if self.host.trim().is_empty() {
            return Some(("options.host", "the target has no host"));
        }
        if let WinRmTargetAuth::AskAtConnect(ask) = &self.auth {
            if ask.protocol != WinRmAskProtocol::Basic {
                return Some((
                    "options.auth.protocol",
                    "asking for the password at connect works with Basic only for now; \
                     Negotiate and Kerberos to the target are a later extension",
                ));
            }
            if !self.tls.verify && !self.tls.is_pinned() {
                return Some((
                    "options.tls.verify",
                    "asking for the password at connect sends the user's Windows password to the \
                     target, so its certificate must be checked: turn on certificate verification \
                     or pin the target's certificate (SHA-256 fingerprint)",
                ));
            }
            if !(1..=WINRM_ASK_MAX_TTL_MINUTES).contains(&ask.ttl_minutes) {
                return Some((
                    "options.auth.ttl_minutes",
                    "the time to keep the password must be between 1 and 720 minutes",
                ));
            }
        }
        if matches!(
            self.auth,
            WinRmTargetAuth::Basic(_) | WinRmTargetAuth::AskAtConnect(_)
        ) {
            if self.tls.mode == TlsMode::Disabled {
                return Some((
                    "options.tls.mode",
                    "plain HTTP needs the Negotiate authentication",
                ));
            }
            if self.username.contains(':')
                || self.domain.as_deref().is_some_and(|d| d.contains(':'))
            {
                return Some((
                    "options.username",
                    "a Basic authentication user name cannot contain a colon",
                ));
            }
        }
        None
    }

    /// For an ask-at-connect target, the account the target fixes: its
    /// `username` when that is not blank. `None` means the user names the
    /// account when supplying the password. Always `None` for other kinds.
    pub fn fixed_ask_username(&self) -> Option<&str> {
        self.auth
            .ask_at_connect()
            .and_then(|_| Some(self.username.trim()).filter(|name| !name.is_empty()))
    }
}

impl TargetSecrets for TargetWinRmOptions {
    fn secrets_mut(&mut self) -> Vec<&mut MaybeSecretRef> {
        self.auth.password_mut().into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::TargetOptions;

    fn options(value: serde_json::Value) -> TargetWinRmOptions {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn a_target_that_names_no_auth_is_a_basic_target_without_options() {
        let opts = options(json!({"host": "h"}));
        assert!(matches!(opts.auth, WinRmTargetAuth::Basic(_)));
        assert!(!opts.allow_wmi);
        assert_eq!(opts.auth.negotiate(), None);
    }

    #[test]
    fn a_left_out_port_follows_the_tls_mode() {
        assert_eq!(options(json!({"host": "h"})).port, 5986);
        assert_eq!(
            options(json!({"host": "h", "tls": {"mode": "required"}})).port,
            5986
        );
        assert_eq!(
            options(json!({"host": "h", "tls": {"mode": "preferred"}})).port,
            5986
        );
        assert_eq!(
            options(json!({"host": "h", "tls": {"mode": "disabled"}})).port,
            5985
        );
        // an empty tls block is the default mode
        assert_eq!(options(json!({"host": "h", "tls": {}})).port, 5986);
    }

    #[test]
    fn a_written_down_port_is_never_changed() {
        for (mode, port) in [
            ("disabled", 5986),
            ("disabled", 5985),
            ("disabled", 8080),
            ("required", 5985),
            ("preferred", 5985),
        ] {
            let opts = options(json!({"host": "h", "port": port, "tls": {"mode": mode}}));
            assert_eq!(opts.port, port, "{mode} {port}");
        }
        // what the database stores for an existing target keeps its port
        let stored = serde_json::to_string(&TargetOptions::WinRm(options(
            json!({"host": "h", "port": 5986, "tls": {"mode": "disabled"}}),
        )))
        .unwrap();
        let TargetOptions::WinRm(back) = serde_json::from_str(&stored).unwrap() else {
            panic!("not a WinRM target");
        };
        assert_eq!(back.port, 5986);
    }

    #[test]
    fn the_auth_kinds_round_trip() {
        let stored = json!({
            "host": "dc", "port": 5986, "username": "u",
            "auth": {
                "kind": "negotiate", "password": "",
                "kdc_url": "tcp://dc:88", "spn_host": "dc.example.com",
                "allow_ntlm_fallback": true,
            },
            "allow_wmi": true,
        });
        let opts = options(stored);
        let negotiate = opts.auth.negotiate().unwrap();
        assert_eq!(negotiate.kdc_url.as_deref(), Some("tcp://dc:88"));
        assert_eq!(negotiate.spn_host.as_deref(), Some("dc.example.com"));
        assert!(negotiate.allow_ntlm_fallback);
        assert!(opts.allow_wmi);

        let again = serde_json::to_value(&opts).unwrap();
        assert_eq!(again["auth"]["kind"], "negotiate");
        assert_eq!(again["auth"]["allow_ntlm_fallback"], true);
        assert_eq!(again["allow_wmi"], true);
        assert_eq!(options(again), opts);

        let basic = serde_json::to_value(options(json!({
            "host": "dc", "auth": {"kind": "basic", "password": ""},
        })))
        .unwrap();
        assert_eq!(basic["auth"], json!({"kind": "basic", "password": ""}));
    }

    /// The admin API speaks poem-openapi JSON, where the discriminator values
    /// are the variant names (`Negotiate`); config files and the database use the
    /// serde names (`negotiate`). The generated web client switches on the first
    /// and the stored shape is the second, so both must stay what they are.
    #[test]
    fn the_auth_kinds_round_trip_through_the_admin_api_and_the_stored_shape() {
        use poem_openapi::types::{ParseFromJSON, ToJSON};

        for (api_kind, stored_kind, auth) in [
            ("Basic", "basic", json!({"password": "pw"})),
            (
                "Negotiate",
                "negotiate",
                json!({
                    "password": "pw", "kdc_url": "tcp://dc:88",
                    "spn_host": "dc.example.com", "allow_ntlm_fallback": true,
                }),
            ),
            (
                "AskAtConnect",
                "ask_at_connect",
                json!({"protocol": "Basic", "ttl_minutes": 30}),
            ),
        ] {
            let mut api_auth = auth.clone();
            api_auth["kind"] = json!(api_kind);
            let api_options = json!({
                "host": "h", "port": 5986, "username": "u",
                "tls": {"mode": "Required", "verify": false},
                "auth": api_auth,
            });
            let parsed = TargetWinRmOptions::parse_from_json(Some(api_options.clone()))
                .unwrap_or_else(|e| panic!("{api_kind}: {}", e.into_message()));
            // what the admin API answers is what the generated client switches on
            let answer = parsed.to_json().unwrap();
            assert_eq!(answer["auth"]["kind"], api_kind);
            let reparsed = TargetWinRmOptions::parse_from_json(Some(answer)).unwrap();
            assert_eq!(reparsed, parsed);

            // what the database stores
            let stored = serde_json::to_value(TargetOptions::WinRm(parsed.clone())).unwrap();
            assert_eq!(stored["winrm"]["auth"]["kind"], stored_kind);
            let back: TargetOptions = serde_json::from_value(stored).unwrap();
            assert_eq!(back, TargetOptions::WinRm(parsed.clone()));

            // the stored kind is not an admin API kind, and the other way round
            let mut wrong = api_options;
            wrong["auth"]["kind"] = json!(stored_kind);
            assert!(TargetWinRmOptions::parse_from_json(Some(wrong)).is_err());
            let mut wrong = serde_json::to_value(&parsed).unwrap();
            wrong["auth"]["kind"] = json!(api_kind);
            assert!(serde_json::from_value::<TargetWinRmOptions>(wrong).is_err());
        }
    }

    /// The generated web client is built from the checked-in admin schema: its
    /// `WinRmTargetAuth` must offer exactly the kinds the API answers with
    #[test]
    fn the_admin_schema_offers_every_auth_kind() {
        let schema: serde_json::Value = serde_json::from_str(include_str!(
            "../../../warpgate-web/src/admin/lib/openapi-schema.json"
        ))
        .unwrap();
        let auth = &schema["components"]["schemas"]["WinRmTargetAuth"];
        assert_eq!(auth["discriminator"]["propertyName"], "kind");
        assert_eq!(
            auth["discriminator"]["mapping"],
            json!({
                "Basic": "#/components/schemas/WinRmTargetAuth_WinRmTargetBasicAuth",
                "Negotiate": "#/components/schemas/WinRmTargetAuth_WinRmTargetNegotiateAuth",
                "AskAtConnect": "#/components/schemas/WinRmTargetAuth_WinRmTargetAskAuth",
            })
        );
        for (kind, name) in [
            ("Basic", "WinRmTargetBasicAuth"),
            ("Negotiate", "WinRmTargetNegotiateAuth"),
            ("AskAtConnect", "WinRmTargetAskAuth"),
        ] {
            let variant = &schema["components"]["schemas"][format!("WinRmTargetAuth_{name}")];
            assert_eq!(
                variant["allOf"][0]["properties"]["kind"]["enum"],
                json!([kind])
            );
        }
    }

    #[test]
    fn the_old_auth_shapes_do_not_decode() {
        for auth in [
            json!({"kind": "password", "password": ""}),
            json!({"kind": "Password", "password": ""}),
        ] {
            let result =
                serde_json::from_value::<TargetWinRmOptions>(json!({"host": "h", "auth": auth}));
            assert!(result.is_err());
        }
    }

    #[test]
    fn negotiate_options_do_not_hide_at_the_top_level() {
        // An option of the old flat shape is not a field of the new one
        let opts = options(json!({"host": "h", "kdc_url": "tcp://dc:88"}));
        assert_eq!(opts.auth.negotiate(), None);
    }

    #[test]
    fn ask_at_connect_defaults_and_round_trip() {
        let opts = options(json!({"host": "h", "auth": {"kind": "ask_at_connect"}}));
        let ask = opts.auth.ask_at_connect().unwrap();
        assert_eq!(ask.protocol, WinRmAskProtocol::Basic);
        assert_eq!(ask.ttl_minutes, 240);
        assert!(opts.auth.password().is_none());
        assert_eq!(opts.invalid_setting(), None);

        let again = serde_json::to_value(&opts).unwrap();
        assert_eq!(
            again["auth"],
            json!({"kind": "ask_at_connect", "protocol": "basic", "ttl_minutes": 240})
        );
        assert_eq!(options(again), opts);
        // The shape the database stores
        let stored = serde_json::to_string(&TargetOptions::WinRm(opts.clone())).unwrap();
        let back: TargetOptions = serde_json::from_str(&stored).unwrap();
        assert_eq!(back, TargetOptions::WinRm(opts));
    }

    #[test]
    fn ask_at_connect_has_no_password_anywhere() {
        let mut opts = options(json!({
            "host": "h", "auth": {"kind": "ask_at_connect", "ttl_minutes": 5},
        }));
        assert!(opts.secrets_mut().is_empty());
        assert!(opts.auth.password_mut().is_none());
        let json = serde_json::to_string(&opts).unwrap();
        assert!(!json.contains("password"), "{json}");
        let schema = serde_json::to_value(schemars::schema_for!(WinRmTargetAskAuth)).unwrap();
        assert!(schema["properties"].get("password").is_none(), "{schema}");
    }

    #[test]
    fn ask_at_connect_refuses_a_stored_password_and_unknown_fields() {
        for auth in [
            json!({"kind": "ask_at_connect", "password": "x"}),
            json!({"kind": "ask_at_connect", "kdc_url": "tcp://dc:88"}),
            json!({"kind": "ask_at_connect", "protocol": "kerberos"}),
            json!({"kind": "ask_at_connect", "ttl_minutes": -1}),
        ] {
            let result =
                serde_json::from_value::<TargetWinRmOptions>(json!({"host": "h", "auth": auth}));
            assert!(result.is_err(), "{auth}");
        }
    }

    #[test]
    fn ask_at_connect_settings_are_validated() {
        let with = |auth: serde_json::Value, rest: serde_json::Value| {
            let mut value = json!({"host": "h", "auth": auth});
            value
                .as_object_mut()
                .unwrap()
                .extend(rest.as_object().unwrap().clone());
            options(value)
        };
        let ask = |ttl: u32| json!({"kind": "ask_at_connect", "ttl_minutes": ttl});
        assert_eq!(with(ask(1), json!({})).invalid_setting(), None);
        assert_eq!(with(ask(720), json!({})).invalid_setting(), None);
        for ttl in [0, 721] {
            let (field, _) = with(ask(ttl), json!({})).invalid_setting().unwrap();
            assert_eq!(field, "options.auth.ttl_minutes");
        }
        let (field, reason) = with(
            json!({"kind": "ask_at_connect", "protocol": "negotiate"}),
            json!({}),
        )
        .invalid_setting()
        .unwrap();
        assert_eq!(field, "options.auth.protocol");
        assert!(
            reason.contains("Basic") && reason.contains("later"),
            "{reason}"
        );
        let (field, _) = with(ask(5), json!({"username": "a:b"}))
            .invalid_setting()
            .unwrap();
        assert_eq!(field, "options.username");
        // the supplied password goes to the target: its certificate is checked or pinned
        let (field, reason) = with(
            ask(5),
            json!({"tls": {"mode": "required", "verify": false}}),
        )
        .invalid_setting()
        .unwrap();
        assert_eq!(field, "options.tls.verify");
        assert!(reason.contains("pin"), "{reason}");
        let pin = "a".repeat(64);
        assert_eq!(
            with(
                ask(5),
                json!({"tls": {"mode": "required", "verify": false, "pinned_sha256": [pin]}})
            )
            .invalid_setting(),
            None
        );
        assert_eq!(
            with(ask(5), json!({"tls": {"mode": "required", "verify": true}})).invalid_setting(),
            None
        );
        let (field, _) = with(ask(5), json!({"tls": {"mode": "disabled"}}))
            .invalid_setting()
            .unwrap();
        assert_eq!(field, "options.tls.mode");
    }

    #[test]
    fn the_target_username_wins_when_set() {
        let ask = json!({"kind": "ask_at_connect"});
        assert_eq!(
            options(json!({"host": "h", "auth": ask, "username": " svc "})).fixed_ask_username(),
            Some("svc")
        );
        assert_eq!(
            options(json!({"host": "h", "auth": ask, "username": ""})).fixed_ask_username(),
            None
        );
        assert_eq!(
            options(json!({"host": "h", "username": "svc"})).fixed_ask_username(),
            None
        );
    }

    #[test]
    fn stored_account_kinds_still_have_a_password() {
        let opts = options(json!({"host": "h"}));
        assert!(opts.auth.password().is_some());
        assert!(opts.auth.ask_at_connect().is_none());
    }
}
