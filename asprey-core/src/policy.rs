//! Path, exec, and connect rules. This module only classifies. The daemon
//! terminates a process on `sensitive_path` when `--enforce` is set.
//!
//! High severity is credential material and cloud metadata. Medium severity
//! is an unusual program or an unusual destination. Add a rule by extending
//! [`Policy::builtin`], mirroring it in `policies/default.json`, and matching
//! it from [`Policy::alerts`]. The kernel stays free of policy.

use serde::Deserialize;
use std::fs;
use std::path::Path;

use asprey_common::{KIND_CONNECT, KIND_EXEC, KIND_OPEN};

pub const ALERT_SENSITIVE_PATH: &str = "sensitive_path";
pub const ALERT_METADATA_ENDPOINT: &str = "metadata_endpoint";
pub const ALERT_UNEXPECTED_EXEC: &str = "unexpected_exec";
pub const ALERT_UNUSUAL_CONNECT: &str = "unusual_connect";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    High,
    Medium,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Medium => 1,
            Self::High => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alert {
    pub code: &'static str,
    pub severity: Severity,
}

impl Alert {
    const fn new(code: &'static str, severity: Severity) -> Self {
        Self { code, severity }
    }
}

pub fn max_severity(alerts: &[Alert]) -> Option<Severity> {
    alerts
        .iter()
        .map(|alert| alert.severity)
        .max_by_key(|severity| severity.rank())
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Directory names that mark a credential store. `.ssh` matches
    /// `/home/a/.ssh/config` and does not match a name that merely contains
    /// those letters.
    #[serde(default)]
    pub sensitive_components: Vec<String>,
    /// Component equals the prefix, or the prefix plus `.` and a suffix
    /// (`.env` matches `.env.local`, not `environment` or `.envrc`).
    #[serde(default)]
    pub sensitive_component_prefixes: Vec<String>,
    /// Final path component, compared whole.
    #[serde(default)]
    pub sensitive_basenames: Vec<String>,
    /// Path must end with one of these strings.
    #[serde(default)]
    pub sensitive_suffixes: Vec<String>,
    /// Slash-separated component sequences. `.config/gh` matches
    /// `/home/a/.config/gh/hosts.yml`.
    #[serde(default)]
    pub sensitive_component_paths: Vec<String>,
    /// Executed basename. Medium severity.
    #[serde(default)]
    pub alert_exec_basenames: Vec<String>,
    /// Destination address, without a port. High severity.
    /// Compared to the host part of a formatted connect target.
    #[serde(default)]
    pub metadata_addrs: Vec<String>,
    /// Destination port. Medium severity. Localhost is included: a
    /// reverse shell to 127.0.0.1:4444 is the same signal.
    #[serde(default)]
    pub unusual_ports: Vec<u16>,
}

impl Policy {
    pub fn builtin() -> Self {
        Self {
            sensitive_components: vec![
                ".ssh",
                ".aws",
                ".gnupg",
                ".netrc",
                ".kube",
                ".docker",
                ".azure",
                ".password-store",
                ".secrets",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            sensitive_component_prefixes: vec![".env".to_string()],
            sensitive_basenames: vec![
                "id_rsa",
                "id_dsa",
                "id_ecdsa",
                "id_ed25519",
                "credentials",
                "credentials.json",
                "credentials.yml",
                "credentials.yaml",
                "secrets.json",
                "secrets.yaml",
                "secrets.yml",
                ".netrc",
                ".pgpass",
                ".npmrc",
                ".pypirc",
                ".git-credentials",
                ".htpasswd",
                ".envrc",
                "kubeconfig",
                "service-account.json",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            sensitive_suffixes: vec![
                "/etc/shadow".to_string(),
                "/etc/gshadow".to_string(),
                "/etc/sudoers".to_string(),
                "/etc/sudoers.d".to_string(),
            ],
            sensitive_component_paths: vec![
                ".config/gh".to_string(),
                ".config/gcloud".to_string(),
                ".local/share/keyrings".to_string(),
            ],
            alert_exec_basenames: vec![
                "nc",
                "ncat",
                "netcat",
                "socat",
                "nmap",
                "tcpdump",
                "mitmproxy",
                "ngrok",
                "chisel",
                "proxychains",
                "proxychains4",
                "masscan",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            metadata_addrs: vec![
                "169.254.169.254".to_string(),
                "169.254.170.2".to_string(),
                "fd00:ec2::254".to_string(),
            ],
            unusual_ports: vec![4444, 1337, 31337],
        }
    }

    pub fn from_json(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text =
            fs::read_to_string(path).map_err(|err| format!("read {}: {err}", path.display()))?;
        Self::from_json(&text).map_err(|err| format!("parse {}: {err}", path.display()))
    }

    /// Alerts for one event. `target` is the syscall path or a formatted
    /// address (`1.2.3.4:443`, `[2001::1]:80`, `unix:/tmp/sock`).
    /// Fork and exit never alert.
    pub fn alerts(&self, kind: u32, target: &str) -> Vec<Alert> {
        let mut out = Vec::new();
        if (kind == KIND_OPEN || kind == KIND_EXEC) && self.path_is_sensitive(target) {
            out.push(Alert::new(ALERT_SENSITIVE_PATH, Severity::High));
        }
        if kind == KIND_CONNECT {
            if let Some(path) = target.strip_prefix("unix:")
                && self.path_is_sensitive(path)
            {
                out.push(Alert::new(ALERT_SENSITIVE_PATH, Severity::High));
            } else if self.connect_is_metadata(target) {
                out.push(Alert::new(ALERT_METADATA_ENDPOINT, Severity::High));
            } else if self.connect_is_unusual(target) {
                out.push(Alert::new(ALERT_UNUSUAL_CONNECT, Severity::Medium));
            }
        }
        if kind == KIND_EXEC && self.exec_is_unexpected(target) {
            out.push(Alert::new(ALERT_UNEXPECTED_EXEC, Severity::Medium));
        }
        out
    }

    fn path_is_sensitive(&self, path: &str) -> bool {
        if path.is_empty() {
            return false;
        }
        if self
            .sensitive_suffixes
            .iter()
            .any(|suffix| suffix_hit(path, suffix))
        {
            return true;
        }
        if self
            .sensitive_component_paths
            .iter()
            .any(|sequence| component_path_matches(path, sequence))
        {
            return true;
        }
        let mut last = "";
        for component in path.split('/').filter(|part| !part.is_empty()) {
            last = component;
            if self
                .sensitive_components
                .iter()
                .any(|name| component == name)
            {
                return true;
            }
            if self
                .sensitive_component_prefixes
                .iter()
                .any(|prefix| prefix_match(component, prefix))
            {
                return true;
            }
        }
        self.sensitive_basenames.iter().any(|name| last == name)
    }

    fn exec_is_unexpected(&self, path: &str) -> bool {
        let base = basename(path);
        !base.is_empty() && self.alert_exec_basenames.iter().any(|name| base == name)
    }

    fn connect_is_metadata(&self, target: &str) -> bool {
        let Some((host, _)) = split_host_port(target) else {
            return false;
        };
        self.metadata_addrs.iter().any(|addr| addr == host)
    }

    fn connect_is_unusual(&self, target: &str) -> bool {
        let Some((_, port)) = split_host_port(target) else {
            return false;
        };
        self.unusual_ports.contains(&port)
    }
}

pub(crate) fn basename(path: &str) -> &str {
    path.rsplit('/').find(|part| !part.is_empty()).unwrap_or("")
}

/// `ends_with` covers the file or directory itself. A following `/` also
/// covers children, so `/etc/sudoers.d` matches `/etc/sudoers.d/90-cloud`
/// without matching `/etc/sudoers` or `/etc/sudoers.bak`.
fn suffix_hit(path: &str, suffix: &str) -> bool {
    if suffix.is_empty() {
        return false;
    }
    if path.ends_with(suffix) {
        return true;
    }
    path.match_indices(suffix)
        .any(|(at, _)| path.as_bytes().get(at + suffix.len()) == Some(&b'/'))
}

fn prefix_match(component: &str, prefix: &str) -> bool {
    component == prefix
        || component
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('.'))
}

fn component_path_matches(path: &str, sequence: &str) -> bool {
    let needle: Vec<&str> = sequence
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    if needle.is_empty() {
        return false;
    }
    let parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    parts
        .windows(needle.len())
        .any(|window| window == needle.as_slice())
}

fn split_host_port(target: &str) -> Option<(&str, u16)> {
    if let Some(rest) = target.strip_prefix('[') {
        let (host, port) = rest.rsplit_once("]:")?;
        return Some((host, port.parse().ok()?));
    }
    if target.starts_with("unix:") || target.starts_with("af") {
        return None;
    }
    let (host, port) = target.rsplit_once(':')?;
    Some((host, port.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(alerts: &[Alert]) -> Vec<&str> {
        alerts.iter().map(|alert| alert.code).collect()
    }

    #[test]
    fn sensitive_paths_match_components_not_substrings() {
        let policy = Policy::builtin();
        assert!(policy.path_is_sensitive("/home/a/.ssh/id_ed25519"));
        assert!(policy.path_is_sensitive("/home/a/.aws/credentials"));
        assert!(policy.path_is_sensitive("/home/a/.docker/config.json"));
        assert!(policy.path_is_sensitive("/home/a/.password-store/a.gpg"));
        assert!(policy.path_is_sensitive("proj/.env"));
        assert!(policy.path_is_sensitive("proj/.env.local"));
        assert!(policy.path_is_sensitive("/home/a/.config/gh/hosts.yml"));
        assert!(
            policy.path_is_sensitive("/home/a/.config/gcloud/application_default_credentials.json")
        );
        assert!(policy.path_is_sensitive("/home/a/.local/share/keyrings/login.keyring"));
        assert!(policy.path_is_sensitive("/etc/shadow"));
        assert!(policy.path_is_sensitive("/etc/sudoers.d/90-cloud"));
        assert!(policy.path_is_sensitive("/tmp/credentials.json"));
        assert!(policy.path_is_sensitive("/home/a/.git-credentials"));
        assert!(policy.path_is_sensitive("/home/a/.envrc"));
        assert!(!policy.path_is_sensitive("/home/a/environment"));
        assert!(!policy.path_is_sensitive("/home/a/not.env"));
        assert!(!policy.path_is_sensitive("/usr/bin/git"));
        assert!(!policy.path_is_sensitive("/home/a/.config/gh-other/x"));
        assert!(!policy.path_is_sensitive("/tmp/mycredentials"));
        assert!(!policy.path_is_sensitive("/etc/sudoers.bak"));
        assert!(!policy.path_is_sensitive(""));
    }

    #[test]
    fn alerts_split_high_and_medium() {
        let policy = Policy::builtin();
        assert_eq!(
            policy.alerts(KIND_OPEN, "/home/a/.ssh/config"),
            vec![Alert::new(ALERT_SENSITIVE_PATH, Severity::High)]
        );
        assert_eq!(
            policy.alerts(KIND_EXEC, "/usr/bin/nc"),
            vec![Alert::new(ALERT_UNEXPECTED_EXEC, Severity::Medium)]
        );
        assert_eq!(
            policy.alerts(KIND_EXEC, "/home/a/.ssh/authorized_keys"),
            vec![Alert::new(ALERT_SENSITIVE_PATH, Severity::High)]
        );
        let both = policy.alerts(KIND_EXEC, "/home/a/.ssh/nc");
        assert_eq!(
            codes(&both),
            vec![ALERT_SENSITIVE_PATH, ALERT_UNEXPECTED_EXEC]
        );
        assert_eq!(max_severity(&both), Some(Severity::High));
        assert!(policy.alerts(KIND_OPEN, "/usr/bin/nc").is_empty());
        assert!(policy.alerts(KIND_CONNECT, "1.2.3.4:443").is_empty());
        assert!(policy.alerts(KIND_CONNECT, "127.0.0.1:8080").is_empty());
        assert_eq!(
            policy.alerts(KIND_CONNECT, "169.254.169.254:80"),
            vec![Alert::new(ALERT_METADATA_ENDPOINT, Severity::High)]
        );
        assert_eq!(
            policy.alerts(KIND_CONNECT, "[fd00:ec2::254]:80"),
            vec![Alert::new(ALERT_METADATA_ENDPOINT, Severity::High)]
        );
        assert_eq!(
            policy.alerts(KIND_CONNECT, "203.0.113.9:4444"),
            vec![Alert::new(ALERT_UNUSUAL_CONNECT, Severity::Medium)]
        );
        assert_eq!(
            policy.alerts(KIND_CONNECT, "unix:/home/a/.ssh/agent"),
            vec![Alert::new(ALERT_SENSITIVE_PATH, Severity::High)]
        );
        assert!(policy.alerts(asprey_common::KIND_FORK, "").is_empty());
    }

    #[test]
    fn shipped_policy_file_matches_builtin() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../policies/default.json");
        let loaded = Policy::load(&path).expect("default policy");
        assert_eq!(loaded, Policy::builtin());
    }

    #[test]
    fn unknown_policy_field_is_rejected() {
        let err = Policy::from_json(r#"{"nope": true}"#).unwrap_err();
        assert!(err.to_string().contains("nope"));
    }

    #[test]
    fn missing_lists_default_to_empty() {
        let policy = Policy::from_json(r#"{"sensitive_basenames":["only"]}"#).unwrap();
        assert_eq!(policy.sensitive_basenames, vec!["only".to_string()]);
        assert!(policy.metadata_addrs.is_empty());
        assert!(policy.unusual_ports.is_empty());
        assert!(policy.sensitive_component_paths.is_empty());
    }
}
