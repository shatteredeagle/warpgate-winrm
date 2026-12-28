use std::collections::BTreeMap;
use std::time::Duration;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::SniCertificateConfig;
use super::defaults::{
    _default_false, _default_true, _default_winrm_listen, _default_winrm_session_max_age,
};
use crate::{ListenEndpoint, SecretRef};

/// WinRM / PowerShell remoting. Limits are fixed, and the policies that
/// administrators change at run time (command text in the audit log, automatic
/// user mapping, shell cleanup) are settings of the admin UI (Config >
/// WinRM), not keys of this file.
#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct WinRmConfig {
    #[serde(default = "_default_false")]
    pub enable: bool,

    #[serde(default = "_default_winrm_listen")]
    pub listen: ListenEndpoint,

    /// More addresses the TLS listener also binds, served by the same
    /// handler as `listen` (for example `['[::1]:5986']` next to
    /// `127.0.0.1:5986`, so `localhost` works whichever family a client tries
    /// first). A failure to bind one of these (no IPv6 on the host, address in
    /// use) is logged as a warning and does not stop the listener; a failure
    /// to bind `listen` itself does. Read when the listener starts, and a
    /// change rebinds it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listen_also: Vec<ListenEndpoint>,

    /// Accept HAProxy PROXY protocol v1/v2 headers from the listener's peer.
    #[serde(default)]
    pub proxy_protocol: bool,

    #[serde(default)]
    pub external_port: Option<u16>,

    #[serde(default)]
    pub external_host: Option<String>,

    #[serde(default)]
    pub certificate: String,

    #[serde(default)]
    pub key: String,

    /// More certificates for the TLS listener, chosen by the TLS server name
    /// (SNI) the client asks for, in the same shape as `http.sni_certificates`.
    /// A certificate is used for the names in its subject alternative names;
    /// `certificate` / `key` remain the default for clients that send no name
    /// or an unknown one. Kerberos channel bindings follow the certificate
    /// that was actually presented.
    #[serde(default)]
    pub sni_certificates: Vec<SniCertificateConfig>,

    /// How long a correlated WinRM session takes in new connections. A
    /// connection that arrives after the session is older than this opens a
    /// session of its own (and a new approval, where the target needs one);
    /// the connections the old session already has, and their shells and
    /// commands, are not cut off, and the session ends once it has been idle.
    /// On a cluster this holds on every node. Read again on every check, so a
    /// change applies to open sessions too.
    #[serde(default = "_default_winrm_session_max_age", with = "humantime_serde")]
    #[schemars(with = "String")]
    pub session_max_age: Duration,

    /// Plain-HTTP listener (conventionally `0.0.0.0:5985`). Off unless set.
    /// It accepts only Negotiate/Kerberos with message-level encryption
    /// (Basic is refused) and needs a keytab (`kerberos.keytab_path` or
    /// `kerberos.keytab_secret`).
    #[serde(default)]
    pub http_listen: Option<ListenEndpoint>,

    /// More addresses the plain-HTTP listener also binds, with the same
    /// rules as `listen_also`. Ignored while `http_listen` is not set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub http_listen_also: Vec<ListenEndpoint>,

    /// Kerberos/Negotiate for WinRM clients (both listeners)
    #[serde(default)]
    pub kerberos: WinRmKerberosConfig,

    /// Kill-switch for targets that ask for the account password at connect
    /// (`auth.kind: ask_at_connect`). When off, such a target can still be
    /// saved (the setting is a file key, read at run time), but Warpgate
    /// refuses to accept a supplied password and to use one for it, and wipes
    /// the ones it holds. Read again on every check.
    #[serde(default = "_default_true")]
    pub ask_at_connect_enabled: bool,
}

/// Kerberos acceptor settings for WinRM clients.
#[derive(Debug, Deserialize, Serialize, Clone, JsonSchema)]
pub struct WinRmKerberosConfig {
    /// MIT keytab holding the AES keys of the service principals, e.g.
    /// `HTTP/warpgate.example.com@EXAMPLE.COM`. Read at startup and again when
    /// the file or this section changes (the file is checked every few
    /// seconds). The file must not be readable by other users (Warpgate
    /// restricts it to its own user unless `--skip-securing-files` is given,
    /// and refuses to load it while others can still read it). Set exactly one
    /// of `keytab_path` and `keytab_secret`; neither disables Kerberos.
    #[serde(default)]
    pub keytab_path: String,

    /// Alternative to `keytab_path`: a secret reference
    /// (`secret://backend/mount/path#field`) to a KV field that holds the
    /// keytab, base64 encoded. Resolved through the configured secret backend
    /// at startup, when this section changes and every few minutes.
    #[serde(default)]
    pub keytab_secret: String,

    /// Service principals (`HTTP/host`, `HOST/host`, with or without realm)
    /// to accept; empty accepts every AES key in the keytab.
    #[serde(default)]
    pub spns: Vec<String>,

    /// Extra realm names treated as a realm of the keytab: only dotless
    /// NetBIOS-style names, which is what Windows clients send for the domain
    /// when they log in as `EXAMPLE\alice`: `{"EXAMPLE": "EXAMPLE.TEST"}`. A name with a dot
    /// is refused when the config loads, and so are two names that differ only
    /// in letter case. All realm names (the keytab's, the aliases', the realm in
    /// a ticket and in the stored credentials) are compared ignoring letter
    /// case, and the realm a ticket maps to is stored in upper case.
    #[serde(default)]
    pub realm_aliases: BTreeMap<String, String>,

    /// Whether a Kerberos login on the TLS listener must be bound to its TLS
    /// connection (RFC 4121 channel bindings, `tls-server-end-point`).
    /// Windows clients send the binding over HTTPS. `auto` (default) requires
    /// it when `http_listen` is set and accepts logins without one
    /// otherwise; `required` and `when_present` force either way. A login
    /// without a binding could have been made for the plain-HTTP listener,
    /// where an on-path attacker can capture it; a binding that does not
    /// match this listener's certificate is always refused.
    #[serde(default)]
    pub tls_channel_binding: WinRmChannelBinding,

    /// A Kerberos credential bound to an account SID (see the credential's
    /// "bound SID") is only accepted for tickets whose PAC carries that SID.
    /// With `require_pac` on (default), a ticket without a usable PAC is
    /// refused for such a credential; off, it is accepted by name alone, as
    /// for a credential that is not bound. KDCs that never write a PAC (MIT,
    /// Heimdal) cannot be used with bound credentials while this is on.
    #[serde(default = "super::defaults::_default_true")]
    pub require_pac: bool,
}

impl Default for WinRmKerberosConfig {
    fn default() -> Self {
        Self {
            keytab_path: String::new(),
            keytab_secret: String::new(),
            spns: Vec::new(),
            realm_aliases: BTreeMap::new(),
            tls_channel_binding: WinRmChannelBinding::default(),
            require_pac: true,
        }
    }
}

/// Where the keytab comes from, as `keytab_path` and `keytab_secret` say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeytabSource {
    /// Kerberos is off
    None,
    File(String),
    Secret(SecretRef),
}

impl WinRmKerberosConfig {
    /// The keytab source: at most one of `keytab_path` and `keytab_secret`
    /// may be set, and `keytab_secret` must be a valid secret reference.
    pub fn keytab_source(&self) -> Result<KeytabSource, String> {
        let path = self.keytab_path.trim();
        let secret = self.keytab_secret.trim();
        match (path.is_empty(), secret.is_empty()) {
            (true, true) => Ok(KeytabSource::None),
            (false, true) => Ok(KeytabSource::File(path.to_owned())),
            (true, false) => secret
                .parse::<SecretRef>()
                .map(KeytabSource::Secret)
                .map_err(|_| {
                    "winrm.kerberos.keytab_secret is not a valid secret reference (expected secret://backend/mount/path#field)".to_owned()
                }),
            (false, false) => Err(
                "winrm.kerberos.keytab_path and winrm.kerberos.keytab_secret are both set: set exactly one"
                    .to_owned(),
            ),
        }
    }

    /// Checks `realm_aliases`: each alias is a dotless NetBIOS-style name (at most
    /// 15 characters, ASCII, no whitespace, control characters, `@`, `/` or `\\`)
    /// naming a non-empty realm, and no two aliases are the same name in another
    /// letter case.
    pub fn check_realm_aliases(&self) -> Result<(), String> {
        let mut seen: BTreeMap<String, &String> = BTreeMap::new();
        for (alias, realm) in &self.realm_aliases {
            if let Some(first) = seen.insert(realm_key(alias), alias) {
                return Err(format!(
                    "Invalid `winrm.kerberos.realm_aliases` entries `{first}` and `{alias}`: realm names are compared ignoring letter case, so they are the same alias"
                ));
            }
            let problem = if alias.is_empty() {
                Some("is empty")
            } else if alias.contains('.') {
                Some(
                    "contains a dot: only dotless NetBIOS-style names are accepted (a real realm such as EXAMPLE.TEST needs no alias)",
                )
            } else if alias.chars().count() > 15 {
                Some("is longer than 15 characters, the NetBIOS limit")
            } else if !alias.is_ascii() {
                Some("contains characters other than ASCII: realm names in tickets are ASCII")
            } else if alias
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '@' | '/' | '\\'))
            {
                Some("contains whitespace, a control character, `@`, `/` or `\\`")
            } else if realm.trim().is_empty() {
                Some("maps to an empty realm")
            } else {
                None
            };
            if let Some(problem) = problem {
                return Err(format!(
                    "Invalid `winrm.kerberos.realm_aliases` entry `{alias}`: the alias {problem}"
                ));
            }
        }
        Ok(())
    }
}

/// The form a Kerberos realm is compared and stored in: ASCII upper case.
/// Realm names travel as ASCII strings, so a Unicode case mapping (`ß` to `SS`,
/// the long `ſ` to `S`) could only make a name match a ticket that did not
/// carry it, and is never used.
#[must_use]
pub fn realm_key(realm: &str) -> String {
    realm.to_ascii_uppercase()
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, Default, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WinRmChannelBinding {
    /// `required` when `http_listen` is set, `when_present` otherwise
    #[default]
    Auto,
    Required,
    WhenPresent,
}

impl WinRmChannelBinding {
    /// Whether a login without a binding is refused.
    pub const fn required(self, http_listener_enabled: bool) -> bool {
        match self {
            Self::Auto => http_listener_enabled,
            Self::Required => true,
            Self::WhenPresent => false,
        }
    }
}

impl Default for WinRmConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: _default_winrm_listen(),
            listen_also: vec![],
            proxy_protocol: false,
            external_port: None,
            external_host: None,
            certificate: String::new(),
            key: String::new(),
            sni_certificates: vec![],
            session_max_age: _default_winrm_session_max_age(),
            http_listen: None,
            http_listen_also: vec![],
            kerberos: WinRmKerberosConfig::default(),
            ask_at_connect_enabled: true,
        }
    }
}

impl WinRmConfig {
    pub fn external_port(&self) -> u16 {
        self.external_port.unwrap_or_else(|| self.listen.port())
    }

    pub fn external_host(&self) -> Option<String> {
        self.external_host.clone()
    }

    /// Errors that make the WinRM section unusable: a bad realm alias (it
    /// would let a ticket for an unrelated realm pass as a known one, or never
    /// match) and an unusable keytab source.
    pub fn validate(&self) -> Result<(), String> {
        self.kerberos.check_realm_aliases()?;
        self.kerberos.keytab_source().map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{WinRmConfig, WinRmKerberosConfig};

    #[test]
    fn a_session_lasts_twelve_hours_by_default() {
        assert_eq!(
            WinRmConfig::default().session_max_age,
            Duration::from_hours(12)
        );
        let parsed: WinRmConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed.session_max_age, Duration::from_hours(12));
    }

    #[test]
    fn the_extra_listen_addresses_are_empty_by_default_and_not_written_when_empty() {
        let parsed: WinRmConfig = serde_json::from_str("{}").unwrap();
        assert!(parsed.listen_also.is_empty());
        assert!(parsed.http_listen_also.is_empty());
        let written = serde_json::to_value(WinRmConfig::default()).unwrap();
        assert!(written.get("listen_also").is_none());
        assert!(written.get("http_listen_also").is_none());
    }

    #[test]
    fn the_extra_listen_addresses_round_trip() {
        let parsed: WinRmConfig = serde_json::from_str(
            r#"{"listen": "127.0.0.1:15986", "listen_also": ["[::1]:15986"], "http_listen": "127.0.0.1:15985", "http_listen_also": ["[::1]:15985"]}"#,
        )
        .unwrap();
        assert_eq!(parsed.listen_also.len(), 1);
        assert_eq!(parsed.listen_also[0].address().to_string(), "[::1]:15986");
        assert_eq!(
            parsed.http_listen_also[0].address().to_string(),
            "[::1]:15985"
        );
        let written = serde_json::to_string(&parsed).unwrap();
        let again: WinRmConfig = serde_json::from_str(&written).unwrap();
        assert_eq!(again.listen_also, parsed.listen_also);
        assert_eq!(again.http_listen_also, parsed.http_listen_also);
    }

    #[test]
    fn ask_at_connect_is_enabled_by_default_and_can_be_switched_off() {
        assert!(WinRmConfig::default().ask_at_connect_enabled);
        let parsed: WinRmConfig = serde_json::from_str("{}").unwrap();
        assert!(parsed.ask_at_connect_enabled);
        let off: WinRmConfig =
            serde_json::from_str(r#"{"ask_at_connect_enabled": false}"#).unwrap();
        assert!(!off.ask_at_connect_enabled);
    }

    #[test]
    fn a_dotted_realm_alias_makes_the_section_unusable() {
        let config = |alias: &str| WinRmConfig {
            kerberos: WinRmKerberosConfig {
                realm_aliases: [(alias.to_owned(), "EXAMPLE.TEST".to_owned())].into(),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(config("EXAMPLE").validate().is_ok());
        let error = config("example.test").validate().unwrap_err();
        assert!(error.contains("realm_aliases"), "{error}");
    }

    #[test]
    fn keys_that_the_file_no_longer_reads_are_ignored() {
        let parsed: WinRmConfig = serde_json::from_str(
            r#"{"max_connections_per_user": 3, "audit": {"command_text": "full"},
                "kerberos": {"auto_map_username": true, "limits": {}}}"#,
        )
        .unwrap();
        assert!(parsed.kerberos.require_pac);
        assert!(parsed.kerberos.keytab_path.is_empty());
    }
}
