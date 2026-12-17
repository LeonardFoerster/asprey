//! Path, exec, and connect rules. This module only classifies. Which class
//! fired is [`Policy::detection_hit`]. The action for a class is
//! [`crate::rules::DetectionActions`]. A `rules` list is the other boot-file shape.
//!
//! High severity is credential material and cloud metadata. Medium severity
//! is an unusual program or an unusual destination. Add a rule by extending
//! [`Policy::builtin`], mirroring it in `policies/default.json`, and matching
//! it from [`Policy::alerts`]. The kernel stays free of policy.

use serde::Deserialize;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use asprey_common::{KIND_CONNECT, KIND_EXEC, KIND_OPEN};

pub const ALERT_SENSITIVE_PATH: &str = "sensitive_path";
pub const ALERT_METADATA_ENDPOINT: &str = "metadata_endpoint";
pub const ALERT_UNEXPECTED_EXEC: &str = "unexpected_exec";
pub const ALERT_UNUSUAL_CONNECT: &str = "unusual_connect";

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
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

/// True when a code is `unexpected_exec` or `unusual_connect`.
/// A high code on the same event does not hide the medium one.
pub fn alerts_include_medium(codes: &[&str]) -> bool {
    codes
        .iter()
        .any(|code| *code == ALERT_UNEXPECTED_EXEC || *code == ALERT_UNUSUAL_CONNECT)
}

/// Which detection classes one event hit. Several path classes can be set
/// together. A connect is a sensitive unix path, or a metadata address, or
/// an unusual port.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DetectionHit {
    pub sensitive_components: bool,
    pub sensitive_component_prefixes: bool,
    pub sensitive_basenames: bool,
    pub sensitive_suffixes: bool,
    pub sensitive_component_paths: bool,
    pub unexpected_exec: bool,
    pub metadata_endpoint: bool,
    pub unusual_connect: bool,
}

impl DetectionHit {
    pub fn has_sensitive_path(self) -> bool {
        self.sensitive_components
            || self.sensitive_component_prefixes
            || self.sensitive_basenames
            || self.sensitive_suffixes
            || self.sensitive_component_paths
    }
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
        let hit = self.detection_hit(kind, target);
        let mut out = Vec::new();
        if hit.has_sensitive_path() {
            out.push(Alert::new(ALERT_SENSITIVE_PATH, Severity::High));
        }
        if hit.metadata_endpoint {
            out.push(Alert::new(ALERT_METADATA_ENDPOINT, Severity::High));
        }
        if hit.unusual_connect {
            out.push(Alert::new(ALERT_UNUSUAL_CONNECT, Severity::Medium));
        }
        if hit.unexpected_exec {
            out.push(Alert::new(ALERT_UNEXPECTED_EXEC, Severity::Medium));
        }
        out
    }

    /// Classes this event matches. [`Self::alerts`] is this hit, turned into codes.
    pub fn detection_hit(&self, kind: u32, target: &str) -> DetectionHit {
        let mut hit = DetectionHit::default();
        let path = if kind == KIND_CONNECT {
            target.strip_prefix("unix:")
        } else if kind == KIND_OPEN || kind == KIND_EXEC {
            Some(target)
        } else {
            None
        };
        if let Some(path) = path {
            self.mark_path(&mut hit, path);
        }
        // A sensitive unix path is the connect choice. Metadata and an
        // unusual port are the later choices, and they are not combined.
        if kind == KIND_CONNECT && !hit.has_sensitive_path() {
            if self.connect_is_metadata(target) {
                hit.metadata_endpoint = true;
            } else if self.connect_is_unusual(target) {
                hit.unusual_connect = true;
            }
        }
        if kind == KIND_EXEC && self.exec_is_unexpected(target) {
            hit.unexpected_exec = true;
        }
        hit
    }

    #[cfg(test)]
    fn path_is_sensitive(&self, path: &str) -> bool {
        let mut hit = DetectionHit::default();
        self.mark_path(&mut hit, path);
        hit.has_sensitive_path()
    }

    fn mark_path(&self, hit: &mut DetectionHit, path: &str) {
        if path.is_empty() {
            return;
        }
        hit.sensitive_suffixes = self
            .sensitive_suffixes
            .iter()
            .any(|suffix| suffix_hit(path, suffix));
        hit.sensitive_component_paths = self
            .sensitive_component_paths
            .iter()
            .any(|sequence| component_path_matches(path, sequence));
        let mut last = "";
        for component in path.split('/').filter(|part| !part.is_empty()) {
            last = component;
            if self
                .sensitive_components
                .iter()
                .any(|name| component == name)
            {
                hit.sensitive_components = true;
            }
            if self
                .sensitive_component_prefixes
                .iter()
                .any(|prefix| prefix_match(component, prefix))
            {
                hit.sensitive_component_prefixes = true;
            }
        }
        hit.sensitive_basenames = self.sensitive_basenames.iter().any(|name| last == name);
    }

    fn exec_is_unexpected(&self, path: &str) -> bool {
        let base = basename(path);
        !base.is_empty() && self.alert_exec_basenames.iter().any(|name| base == name)
    }

    fn connect_is_metadata(&self, target: &str) -> bool {
        let Some((host, _)) = split_host_port(target) else {
            return false;
        };
        // By value: an IPv6 socket reaches an IPv4 address in its mapped
        // form, and one IPv6 address has many spellings.
        let parse = |text: &str| text.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
        let Some(host) = parse(host) else {
            return false;
        };
        self.metadata_addrs
            .iter()
            .any(|addr| parse(addr) == Some(host))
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
    fn detection_hit_names_each_class() {
        let policy = Policy::builtin();
        let ssh = policy.detection_hit(KIND_OPEN, "/home/a/.ssh/config");
        assert!(ssh.sensitive_components);
        assert!(!ssh.sensitive_basenames);
        assert!(ssh.has_sensitive_path());

        let env = policy.detection_hit(KIND_OPEN, "proj/.env.local");
        assert!(env.sensitive_component_prefixes);
        assert!(!env.sensitive_components);

        let key = policy.detection_hit(KIND_OPEN, "/tmp/id_ed25519");
        assert!(key.sensitive_basenames);
        assert!(!key.sensitive_components);

        let shadow = policy.detection_hit(KIND_OPEN, "/etc/shadow");
        assert!(shadow.sensitive_suffixes);

        let gh = policy.detection_hit(KIND_OPEN, "/home/a/.config/gh/hosts.yml");
        assert!(gh.sensitive_component_paths);

        let nested = policy.detection_hit(KIND_EXEC, "/home/a/.ssh/nc");
        assert!(nested.sensitive_components);
        assert!(nested.unexpected_exec);
        assert!(!nested.metadata_endpoint);

        let unix = policy.detection_hit(KIND_CONNECT, "unix:/home/a/.ssh/agent");
        assert!(unix.sensitive_components);
        assert!(!unix.metadata_endpoint);
        assert!(!unix.unusual_connect);

        let meta = policy.detection_hit(KIND_CONNECT, "169.254.169.254:80");
        assert!(meta.metadata_endpoint);
        assert!(!meta.has_sensitive_path());
        assert!(!meta.unusual_connect);

        let port = policy.detection_hit(KIND_CONNECT, "127.0.0.1:4444");
        assert!(port.unusual_connect);
        assert!(!port.metadata_endpoint);

        assert_eq!(
            policy.detection_hit(KIND_OPEN, "/etc/hostname"),
            DetectionHit::default()
        );
    }

    #[test]
    fn metadata_addresses_match_by_value() {
        let policy = Policy::builtin();
        for target in [
            "[::ffff:169.254.169.254]:80",
            "[::ffff:169.254.170.2]:80",
            "[fd00:ec2::254]:80",
        ] {
            let hit = policy.detection_hit(KIND_CONNECT, target);
            assert!(hit.metadata_endpoint, "{target}");
        }
        let spelled =
            Policy::from_json(r#"{"metadata_addrs":["FD00:EC2:0:0:0:0:0:254"]}"#).unwrap();
        assert!(
            spelled
                .detection_hit(KIND_CONNECT, "[fd00:ec2::254]:80")
                .metadata_endpoint
        );
        let other = policy.detection_hit(KIND_CONNECT, "[::ffff:10.0.0.1]:80");
        assert!(!other.metadata_endpoint);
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

    #[test]
    fn medium_codes_are_the_exec_and_the_port() {
        assert!(alerts_include_medium(&[ALERT_UNEXPECTED_EXEC]));
        assert!(alerts_include_medium(&[
            ALERT_SENSITIVE_PATH,
            ALERT_UNEXPECTED_EXEC
        ]));
        assert!(!alerts_include_medium(&[ALERT_SENSITIVE_PATH]));
        assert!(!alerts_include_medium(&[ALERT_METADATA_ENDPOINT]));
        assert!(alerts_include_medium(&[ALERT_UNUSUAL_CONNECT]));
    }
}
