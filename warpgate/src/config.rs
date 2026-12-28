use std::sync::Arc;

use anyhow::{Context, Result};
use notify::{RecursiveMode, Watcher, recommended_watcher};
use tokio::sync::{Mutex, mpsc, watch};
use tracing::{error, info};
use warpgate_common::helpers::fs::secure_file;
use warpgate_common::{
    GlobalParams, WarpgateConfig, WarpgateConfigStore, clear_config_warnings, emit_config_warning,
};

pub fn load_config(params: &GlobalParams, secure: bool) -> Result<WarpgateConfig> {
    clear_config_warnings();

    let text = std::fs::read_to_string(params.config_path()).context("Could not load config")?;
    let mut store: yaml_serde::Value =
        match yaml_serde::from_str(&text).context("Could not parse YAML")? {
            // An empty file loads as an empty config, not as null.
            yaml_serde::Value::Null => yaml_serde::Value::Mapping(yaml_serde::Mapping::default()),
            value => value,
        };

    if secure && params.should_secure_files() {
        secure_file(params.config_path()).context("Could not secure config")?;
    }

    check_and_migrate_config(&mut store);
    for message in drop_removed_winrm_keys(&mut store) {
        emit_config_warning(message);
    }

    // Deserialize via serde_ignored so that unknown / misplaced keys are
    // surfaced instead of silently dropped. Warpgate's config structs do not
    // use `deny_unknown_fields`, so a typo'd or wrongly-nested key (e.g.
    // `roles_claim` placed on the sso_providers entry instead of under
    // `provider`, or `log.retention_days` instead of `log.retention`) would
    // otherwise parse green and have no effect — and `warpgate check` could not
    // catch it. We keep loading (non-breaking) but warn with the full path of
    // each ignored key.
    let (store, ignored_keys) =
        deserialize_store_collecting_ignored(store).context("Could not load config")?;
    for path in ignored_keys {
        emit_config_warning(format!(
            "Ignoring unknown config key `{path}` — likely a typo or a misplaced key; it has NO effect"
        ));
    }

    let config = WarpgateConfig { store };

    info!("Using config: {:?}", params.config_path());
    // The warning is for a running instance that keeps its old config when a
    // reload fails
    if let Err(message) = config.check() {
        emit_config_warning(format!("{message}. The config was NOT loaded."));
        anyhow::bail!(message);
    }
    config.validate();
    Ok(config)
}

/// Deserialize the merged config value into the typed store, collecting the
/// dotted paths of any keys Warpgate does not recognise. Because the config
/// structs have no `deny_unknown_fields`, such keys are otherwise silently
/// dropped; we record them so the caller can warn instead.
fn deserialize_store_collecting_ignored(
    value: yaml_serde::Value,
) -> Result<(WarpgateConfigStore, Vec<String>), yaml_serde::Error> {
    use serde::de::IntoDeserializer;
    let mut ignored = vec![];
    let store = serde_ignored::deserialize(
        IntoDeserializer::<yaml_serde::Error>::into_deserializer(value),
        |path| ignored.push(path.to_string()),
    )?;
    Ok((store, ignored))
}

/// WinRM keys that older config files set and that are not read any more, with
/// what replaced them. Such a key used to change behaviour, so it is reported
/// by name (and dropped, so that it is not also reported as a typo).
const REMOVED_WINRM_KEYS: &[(&[&str], &str)] = &[
    (
        &["max_request_body_bytes"],
        "the request size limit is fixed (1 MiB)",
    ),
    (
        &["max_connections_per_session"],
        "the connection limits are fixed",
    ),
    (
        &["max_connections_per_user"],
        "the connection limits are fixed",
    ),
    (
        &["max_pre_auth_connections_per_source"],
        "WinRM listeners accept at least 256 unauthenticated connections per source",
    ),
    (
        &["max_concurrent_auth_per_address"],
        "the limit of concurrent password checks is fixed",
    ),
    (
        &["memory_budget_bytes"],
        "WinRM has no memory budget: one answer is held up to a fixed 4 MiB",
    ),
    (
        &["memory_budget_per_user_bytes"],
        "WinRM has no memory budget: one answer is held up to a fixed 4 MiB",
    ),
    (
        &["fail_on_recording_error"],
        "a session whose recording fails always ends",
    ),
    (
        &["cleanup_shells_on"],
        "it is now the WinRM setting 'Shell cleanup' (Config > WinRM)",
    ),
    (
        &["audit"],
        "`audit.command_text` is now the WinRM setting 'Command text in the audit log' (Config > WinRM)",
    ),
    (
        &["kerberos", "auto_map_username"],
        "it is now the WinRM setting 'Map Kerberos principals to users automatically' (Config > WinRM)",
    ),
    (
        &["kerberos", "limits"],
        "the Kerberos login limits are fixed",
    ),
    (
        &["kerberos", "allow_ntlm"],
        "it never had an effect: NTLM logins are always refused",
    ),
];

/// Drops the WinRM keys of [`REMOVED_WINRM_KEYS`] that the file still sets and
/// returns one warning per key. Only a warning: the rest of the file loads.
fn drop_removed_winrm_keys(store: &mut yaml_serde::Value) -> Vec<String> {
    use yaml_serde::Value;
    let mut warnings = vec![];
    let Some(Value::Mapping(winrm)) = store
        .as_mapping_mut()
        .and_then(|map| map.get_mut(Value::String("winrm".into())))
    else {
        return warnings;
    };
    for (path, replacement) in REMOVED_WINRM_KEYS {
        let [parents @ .., last] = *path else {
            continue;
        };
        let mut section = Some(&mut *winrm);
        for parent in parents {
            section = match section.and_then(|map| map.get_mut(Value::String((*parent).into()))) {
                Some(Value::Mapping(next)) => Some(next),
                _ => None,
            };
        }
        if section.is_some_and(|map| map.remove(Value::String((*last).into())).is_some()) {
            warnings.push(format!(
                "`winrm.{}` is no longer read from the config file: {replacement}",
                path.join(".")
            ));
        }
    }
    warnings
}

fn check_and_migrate_config(store: &mut yaml_serde::Value) {
    use yaml_serde::Value;
    if let Some(map) = store.as_mapping_mut() {
        if let Some(web_admin) = map.remove(Value::String("web_admin".into())) {
            emit_config_warning(
                "The `web_admin` config section is deprecated. Rename it to `http`.".to_owned(),
            );
            map.insert(Value::String("http".into()), web_admin);
        }

        if let Some(Value::Sequence(users)) = map.get_mut(Value::String("users".into())) {
            for user in users {
                if let Value::Mapping(user) = user
                    && let Some(new_require) = match user.get(Value::String("require".into())) {
                        Some(Value::Sequence(old_requires)) => Some(Value::Mapping(
                            vec![
                                (
                                    Value::String("ssh".into()),
                                    Value::Sequence(old_requires.clone()),
                                ),
                                (
                                    Value::String("http".into()),
                                    Value::Sequence(old_requires.clone()),
                                ),
                            ]
                            .into_iter()
                            .collect(),
                        )),
                        x => x.cloned(),
                    }
                {
                    user.insert(Value::String("require".into()), new_require);
                }
            }
        }

        // `ssh.keepalive_interval` used to be read as a raw `Duration`, so old
        // configs carry the `{secs, nanos}` shape where a humantime string is
        // now expected.
        if let Some(Value::Mapping(ssh)) = map.get_mut(Value::String("ssh".into())) {
            let key = Value::String("keepalive_interval".into());
            if let Some(Value::Mapping(legacy)) = ssh.get(&key) {
                let duration = std::time::Duration::new(
                    legacy.get("secs").and_then(Value::as_u64).unwrap_or(0),
                    legacy
                        .get("nanos")
                        .and_then(Value::as_u64)
                        .and_then(|n| u32::try_from(n).ok())
                        .unwrap_or(0),
                );
                let humantime = humantime::format_duration(duration).to_string();
                emit_config_warning(format!(
                    "Deprecated duration format for `ssh.keepalive_interval` — replace it with `{humantime}`"
                ));
                ssh.insert(key, Value::String(humantime));
            }

            for option in [
                "inactivity_timeout",
                "keepalive_interval",
                "target_handshake_timeout",
                "host_key_verification",
            ] {
                if ssh.contains_key(option) {
                    emit_config_warning(format!(
                        "The `ssh.{option}` config option is deprecated. Its value has been imported into the database, you can remove it from the file."
                    ));
                }
            }
        }

        // An older config may map a group to a single role name
        if let Some(Value::Sequence(providers)) = map.get_mut("sso_providers") {
            for entry in providers {
                // `match_by: subject` never matched a credential without a subject
                if let Value::Mapping(entry) = entry
                    && let Some(match_by) = entry.remove("match_by")
                    && match_by.as_str() == Some("subject")
                {
                    entry.insert(Value::String("bootstrap_claim".into()), Value::Null);
                }
                for key in ["role_mappings", "admin_role_mappings"] {
                    // An older config has the mappings under `provider`. An
                    // entry-level key had no effect there
                    if let Some(Value::Mapping(provider)) = entry.get_mut("provider")
                        && let Some(mappings) = provider.remove(key)
                        && let Value::Mapping(entry) = entry
                    {
                        entry.insert(Value::String(key.into()), mappings);
                    }
                    let Some(Value::Mapping(mappings)) = entry.get_mut(key) else {
                        continue;
                    };
                    for roles in mappings.values_mut() {
                        if let Value::String(_) = roles {
                            *roles = Value::Sequence(vec![std::mem::take(roles)]);
                        }
                    }
                }
            }
        }

        if store.get("recordings").is_some() {
            emit_config_warning(
                "The `recordings` config section is deprecated. Its values have been imported into the database, you can remove this section from the file.".to_owned()
            );
        }

        if store
            .get("sso_providers")
            .and_then(Value::as_sequence)
            .is_some_and(|providers| !providers.is_empty())
        {
            emit_config_warning(
                "The SSO provider config has been imported into the database and are editable in the UI. You can remove the `sso_providers` config section.".to_owned()
            );
        }
    }
}

/// Watch the config file and push each successfully reloaded [`WarpgateConfig`]
/// onto a [`watch`] channel. The `config` mutex remains the canonical store that
/// existing readers lock; the returned receiver is the change stream that drives
/// realtime consumers such as the port-listener supervisors.
pub async fn watch_config(
    params: &GlobalParams,
    config: Arc<Mutex<WarpgateConfig>>,
) -> Result<watch::Receiver<WarpgateConfig>> {
    let params = params.clone();

    let (tx, mut rx) = mpsc::channel(16);
    let mut watcher = recommended_watcher(move |res| {
        let _ = tx.blocking_send(res);
    })?;
    watcher.watch(params.config_path().as_ref(), RecursiveMode::NonRecursive)?;

    let (tx2, rx2) = watch::channel(config.lock().await.clone());
    tokio::spawn(async move {
        let _watcher = watcher; // avoid dropping the watcher
        loop {
            // Block until a modify event, then debounce: editors emit several
            // events per save, so wait for 500ms of quiet before reloading once.
            match rx.recv().await {
                Some(Ok(event)) if event.kind.is_modify() => {}
                Some(Ok(_)) => continue,
                Some(Err(error)) => {
                    error!(?error, "Failed to watch config");
                    continue;
                }
                None => {
                    error!("Config watch failed");
                    break;
                }
            }
            while let Ok(pending) =
                tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv()).await
            {
                match pending {
                    Some(Err(error)) => error!(?error, "Failed to watch config"),
                    None => return,
                    Some(Ok(_)) => {} // more activity, keep debouncing
                }
            }

            match load_config(&params, true) {
                Ok(new_config) => {
                    *(config.lock().await) = new_config.clone();
                    let _ = tx2.send(new_config);
                    info!("Reloaded config");
                }
                Err(error) => error!(?error, "Failed to reload config"),
            }
        }
    });

    Ok(rx2)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn parse(yaml: &str) -> (WarpgateConfigStore, Vec<String>) {
        let value: yaml_serde::Value = yaml_serde::from_str(yaml).unwrap();
        deserialize_store_collecting_ignored(value).unwrap()
    }

    #[test]
    fn removed_winrm_keys_are_reported_once_each_and_not_as_typos() {
        let mut value: yaml_serde::Value = yaml_serde::from_str(
            "winrm:\n  enable: true\n  max_connections_per_user: 3\n  fail_on_recording_error: false\n  cleanup_shells_on: [kill]\n  audit:\n    command_text: full\n  kerberos:\n    auto_map_username: true\n    allow_ntlm: true\n    limits:\n      logins_per_minute: 5\n    require_pac: false\n",
        )
        .unwrap();
        let warnings = drop_removed_winrm_keys(&mut value);
        assert_eq!(warnings.len(), 7, "{warnings:#?}");
        for key in [
            "winrm.max_connections_per_user",
            "winrm.fail_on_recording_error",
            "winrm.cleanup_shells_on",
            "winrm.audit",
            "winrm.kerberos.auto_map_username",
            "winrm.kerberos.limits",
            "winrm.kerberos.allow_ntlm",
        ] {
            assert!(
                warnings.iter().any(|w| w.contains(&format!("`{key}`"))),
                "{key}: {warnings:#?}"
            );
        }
        // the rest of the file still loads, and nothing is left to be reported as a typo
        let (store, ignored) = deserialize_store_collecting_ignored(value).unwrap();
        assert!(store.winrm.enable && !store.winrm.kerberos.require_pac);
        assert!(ignored.is_empty(), "{ignored:?}");
    }

    #[test]
    fn a_config_without_removed_keys_has_nothing_to_report() {
        let mut value: yaml_serde::Value =
            yaml_serde::from_str("winrm:\n  enable: true\n  session_max_age: 1h\n").unwrap();
        assert!(drop_removed_winrm_keys(&mut value).is_empty());
    }

    #[test]
    fn migrates_legacy_keepalive_interval() {
        let mut value: yaml_serde::Value = yaml_serde::from_str(
            "ssh:\n  keepalive_interval:\n    secs: 90\n    nanos: 0\n  inactivity_timeout: 5m\n",
        )
        .unwrap();
        check_and_migrate_config(&mut value);

        let (store, ignored) = deserialize_store_collecting_ignored(value).unwrap();
        assert!(ignored.is_empty(), "unexpected ignored keys: {ignored:?}");
        assert_eq!(store.ssh.keepalive_interval, Some(Duration::from_secs(90)));
        assert_eq!(store.ssh.inactivity_timeout, Some(Duration::from_secs(300)));
    }

    #[test]
    fn migrates_provider_role_mappings() {
        let mut value: yaml_serde::Value = yaml_serde::from_str(
            "
sso_providers:
  - name: keycloak
    provider:
      type: custom
      client_id: x
      client_secret: y
      issuer_url: https://idp.example
      scopes: [email]
      role_mappings:
        devs: developer
        ops: [admin, developer]
      admin_role_mappings:
        ops: warpgate:admin
",
        )
        .unwrap();
        check_and_migrate_config(&mut value);

        let (store, ignored) = deserialize_store_collecting_ignored(value).unwrap();
        assert!(ignored.is_empty(), "unexpected ignored keys: {ignored:?}");
        let provider = &store.sso_providers[0];
        let roles = provider.role_mappings.as_ref().unwrap();
        assert_eq!(roles["devs"], vec!["developer"]);
        assert_eq!(roles["ops"], vec!["admin", "developer"]);
        assert_eq!(
            provider.admin_role_mappings.as_ref().unwrap()["ops"],
            vec!["warpgate:admin"]
        );
    }

    #[test]
    fn migrates_match_by_to_the_bootstrap_claim() {
        let provider = |match_by: &str| {
            let mut value: yaml_serde::Value = yaml_serde::from_str(&format!(
                "
sso_providers:
  - name: keycloak
    {match_by}
    provider:
      type: custom
      client_id: x
      client_secret: y
      issuer_url: https://idp.example
      scopes: [email]
"
            ))
            .unwrap();
            check_and_migrate_config(&mut value);
            let (mut store, ignored) = deserialize_store_collecting_ignored(value).unwrap();
            assert!(ignored.is_empty(), "unexpected ignored keys: {ignored:?}");
            store.sso_providers.remove(0).bootstrap_claim
        };
        assert_eq!(provider("").as_deref(), Some("email"));
        assert_eq!(provider("match_by: email").as_deref(), Some("email"));
        assert_eq!(provider("match_by: subject"), None);
    }

    #[test]
    fn keeps_humantime_keepalive_interval() {
        let mut value: yaml_serde::Value =
            yaml_serde::from_str("ssh:\n  keepalive_interval: 1m\n").unwrap();
        check_and_migrate_config(&mut value);

        let (store, _) = deserialize_store_collecting_ignored(value).unwrap();
        assert_eq!(store.ssh.keepalive_interval, Some(Duration::from_secs(60)));
    }

    #[test]
    fn known_keys_produce_no_ignored_paths() {
        let (_store, ignored) =
            parse("external_host: bastion.example\nhttp:\n  listen: \"0.0.0.0:8888\"\n");
        assert!(ignored.is_empty(), "unexpected ignored keys: {ignored:?}");
    }

    #[test]
    fn reports_unknown_top_level_key() {
        let (_store, ignored) = parse("external_host: x\nbogus_key: 1\n");
        assert_eq!(ignored, vec!["bogus_key".to_string()]);
    }

    #[test]
    fn reports_misplaced_nested_key_with_full_path() {
        // roles_claim belongs under `provider:`, not on the sso_providers entry
        let yaml = "
sso_providers:
  - name: keycloak
    provider:
      type: custom
      client_id: warpgate
      client_secret: secret
      issuer_url: https://id.example/realms/x
      scopes: [openid]
    roles_claim: groups
";
        let (_store, ignored) = parse(yaml);
        assert!(
            ignored.iter().any(|p| p.contains("roles_claim")),
            "expected the misplaced roles_claim to be reported, got {ignored:?}"
        );
    }
}
