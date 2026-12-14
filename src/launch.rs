//! What the client should do on start, for packages that need no typing: settings
//! come from the command line, the environment, a file beside the executable, a
//! 4 KiB slot inside the binary, or a `varco-assist-<ticket>` download name.
use crate::core::error::FailReason;
use crate::credential::{Credential, Pin};
use crate::embed::{self, Embedded, ParsedTicket, TicketId};
use serde::Deserialize;
use std::path::{Path, PathBuf};

// No `Debug`: these hold the Code, whose secret must never reach a log.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    pub code: Option<String>,
    pub server: Option<String>,
    pub port: Option<u16>,
    pub ssh_pubkey: Option<String>,
    pub ssh_only: Option<bool>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedTicket {
    pub ticket: TicketId,
    pub server: String,
    pub pin: Pin,
}

pub enum Target {
    Direct(Credential),
    Ticket(ResolvedTicket),
}

#[derive(Clone, Default)]
pub struct Launch {
    pub code: Option<String>,
    pub ticket: Option<ResolvedTicket>,
    pub server: Option<String>,
    pub port: Option<u16>,
    pub ssh_pubkey: Option<String>,
    pub ssh_only: bool,
    /// Said outright, so a key inside the Code must not change it.
    pub ssh_only_explicit: bool,
    /// Locked to one server's TLS key (e.g. baked in before EV signing).
    pub pinned: Option<(Option<String>, Pin)>,
    /// Allowed target hostnames (lowercase, without port); empty means unrestricted.
    pub locked_hosts: Vec<String>,
    /// Started with a pre-packaged credential or ticket rather than an empty window.
    pub preconfigured: bool,
    /// The settings could not be used. Nothing should start by itself.
    pub problem: Option<String>,
}

fn filled(value: Option<String>) -> Option<String> {
    value.filter(|text| !text.trim().is_empty())
}

/// The command line wins, then the environment, then the file, then the binary slot.
pub fn resolve(cli: Options, env: Options, file: Options) -> Launch {
    resolve_all(cli, env, file, Embedded::default(), None)
}

pub fn resolve_all(
    cli: Options,
    env: Options,
    file: Options,
    embedded: Embedded,
    path_ticket: Option<ParsedTicket>,
) -> Launch {
    let pinned = match embedded.pinned() {
        Ok(pinned) => pinned,
        Err(problem) => {
            return Launch {
                problem: Some(problem),
                ..Launch::default()
            };
        }
    };
    let locked_hosts = embedded.locked_hosts();
    let embedded_code = filled(embedded.code);
    let file_code = filled(file.code);
    let code = filled(cli.code)
        .or(filled(env.code))
        .or(file_code.clone())
        .or(embedded_code.clone());
    let cli_key = filled(cli.ssh_pubkey);
    let file_key = filled(file.ssh_pubkey);
    let embedded_key = filled(embedded.ssh_pubkey);
    // A key handed over this way means a package made for remote support, which
    // must not depend on a virtual NIC. `VARCO_SSH_PUBKEY` predates that and keeps
    // the meaning it always had.
    let default_ssh_only = cli_key.is_some() || file_key.is_some() || embedded_key.is_some();
    let server = filled(cli.server)
        .or(filled(env.server))
        .or(filled(file.server))
        .or(filled(embedded.server));
    let port = cli.port.or(env.port).or(file.port).or(embedded.port);
    let ssh_only_explicit = cli.ssh_only.is_some()
        || env.ssh_only.is_some()
        || file.ssh_only.is_some()
        || embedded.ssh_only.is_some();

    let mut problem = None;
    let ticket = if code.is_none() {
        match path_ticket {
            Some(parsed) => match resolve_parsed_ticket(
                parsed,
                pinned.as_ref(),
                &locked_hosts,
                server.as_deref(),
                port,
            ) {
                Ok(resolved) => Some(resolved),
                Err(message) => {
                    problem = Some(message);
                    None
                }
            },
            None => None,
        }
    } else {
        None
    };

    let preconfigured = code.is_some() || ticket.is_some();
    Launch {
        code,
        ticket,
        server,
        port,
        ssh_pubkey: cli_key
            .or(filled(env.ssh_pubkey))
            .or(file_key)
            .or(embedded_key),
        ssh_only: cli
            .ssh_only
            .or(env.ssh_only)
            .or(file.ssh_only)
            .or(embedded.ssh_only)
            .unwrap_or(default_ssh_only),
        ssh_only_explicit,
        pinned,
        locked_hosts,
        preconfigured,
        problem,
    }
}

fn check_host_lock(server: &str, locked_hosts: &[String]) -> Result<(), String> {
    if embed::host_matches_lock(server, locked_hosts) {
        Ok(())
    } else {
        Err(format!("此客户端仅限连接 {}", locked_hosts.join(" / ")))
    }
}

fn resolve_parsed_ticket(
    parsed: ParsedTicket,
    pinned: Option<&(Option<String>, Pin)>,
    locked_hosts: &[String],
    server_override: Option<&str>,
    port_override: Option<u16>,
) -> Result<ResolvedTicket, String> {
    let (ticket, base_server, pin) = match parsed {
        ParsedTicket::Full {
            ticket,
            server,
            pin,
        } => {
            if let Some((_, expected_pin)) = pinned {
                if &pin != expected_pin {
                    return Err("此客户端仅限连接绑定的技术支持服务器".to_owned());
                }
            }
            (ticket, server, pin)
        }
        ParsedTicket::Pinned { ticket } => {
            let Some((Some(default_server), pin)) = pinned else {
                return Err("此协助程序缺少绑定的服务器配置".to_owned());
            };
            (ticket, default_server.clone(), *pin)
        }
    };
    let dummy = Credential {
        server: base_server,
        pin,
        secret: [0; 32],
        ssh_pubkey: None,
    };
    let adjusted = dummy
        .with_address(server_override, port_override)
        .map_err(|_| "服务端地址或端口无效".to_owned())?;
    check_host_lock(&adjusted.server, locked_hosts)?;
    Ok(ResolvedTicket {
        ticket,
        server: adjusted.server,
        pin,
    })
}

/// `tool.exe` and `tool` both read `tool.toml`. Only `.exe` is removed: released
/// Linux names contain dots that are not extensions, as in `varco-0.2.0-linux-x64`.
pub fn config_path_for(exe: &Path) -> Option<PathBuf> {
    let name = exe.file_name()?.to_str()?;
    let stem = match name.len().checked_sub(4) {
        Some(at) if name.is_char_boundary(at) && name[at..].eq_ignore_ascii_case(".exe") => {
            &name[..at]
        }
        _ => name,
    };
    Some(exe.with_file_name(format!("{stem}.toml")))
}

fn parse_file(text: &str, name: &str) -> Result<Options, String> {
    // Only the message: the full error quotes the line, which may hold the Code.
    toml::from_str(text).map_err(|error| format!("配置文件 {name} 有误：{}", error.message()))
}

fn read_file(path: &Path) -> Result<Options, String> {
    let name = path.file_name().map_or_else(
        || path.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    match std::fs::read_to_string(path) {
        Ok(text) => parse_file(&text, &name),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Options::default()),
        Err(error) => Err(format!("无法读取配置文件 {name}（{error}）")),
    }
}

/// A broken file is reported instead of being ignored, because ignoring it would
/// start the program in a different mode from the one its author wrote down.
pub fn load(cli: Options, env: Options) -> Launch {
    let exe = std::env::current_exe().ok();
    let path = exe.as_deref().and_then(config_path_for);
    let (file, file_problem) = match path.map(|path| read_file(&path)) {
        Some(Ok(file)) => (file, None),
        Some(Err(problem)) => (Options::default(), Some(problem)),
        None => (Options::default(), None),
    };
    let (embedded, embed_problem) = match embed::read_embedded() {
        Ok(Some(embedded)) => (embedded, None),
        Ok(None) => (Embedded::default(), None),
        Err(problem) => (Embedded::default(), Some(problem)),
    };
    let path_ticket = exe.as_deref().and_then(embed::extract_ticket_from_path);
    let resolved = resolve_all(cli, env, file, embedded, path_ticket);
    Launch {
        problem: file_problem.or(embed_problem).or(resolved.problem),
        ..resolved
    }
}

impl Launch {
    /// The address settings go with the configured Code. A different one pasted
    /// into the window names its own server and is left as it is.
    pub fn credential(&self, code: &str) -> Result<Credential, String> {
        let credential =
            Credential::parse(code).map_err(|_| FailReason::BadCredential.to_string())?;
        if let Some((_, expected_pin)) = &self.pinned {
            if &credential.pin != expected_pin {
                return Err("此客户端仅限连接绑定的技术支持服务器".to_owned());
            }
        }
        let same_code = self
            .code
            .as_deref()
            .is_none_or(|configured| configured.trim() == code.trim());
        let resolved = if !same_code {
            credential
        } else {
            credential
                .with_address(self.server.as_deref(), self.port)
                .map_err(|_| "服务端地址或端口无效".to_owned())?
        };
        check_host_lock(&resolved.server, &self.locked_hosts)?;
        Ok(resolved)
    }

    /// Parses either a `varco://` Code or a `varco-assist-...` ticket string.
    pub fn target(&self, input: &str) -> Result<Target, String> {
        let trimmed = input.trim();
        if trimmed.starts_with("varco://") {
            return self.credential(trimmed).map(Target::Direct);
        }
        if let Ok(parsed) = embed::parse_ticket_token(trimmed) {
            return resolve_parsed_ticket(
                parsed,
                self.pinned.as_ref(),
                &self.locked_hosts,
                self.server.as_deref(),
                self.port,
            )
            .map(Target::Ticket);
        }
        if let Some(parsed) = embed::extract_ticket_from_name(trimmed) {
            return resolve_parsed_ticket(
                parsed,
                self.pinned.as_ref(),
                &self.locked_hosts,
                self.server.as_deref(),
                self.port,
            )
            .map(Target::Ticket);
        }
        Err(FailReason::BadCredential.to_string())
    }

    /// Who may log in once this Code is used: a key given to the program directly
    /// wins over one carried in the Code.
    pub fn granted_key(&self, credential: &Credential) -> Option<String> {
        self.ssh_pubkey
            .clone()
            .or_else(|| credential.ssh_pubkey_text())
    }

    pub fn ssh_only_for(&self, credential: &Credential) -> bool {
        if self.ssh_only_explicit {
            return self.ssh_only;
        }
        self.ssh_only || credential.ssh_pubkey.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::ssh::store;

    fn with_code(code: &str) -> Options {
        Options {
            code: Some(code.to_owned()),
            ..Options::default()
        }
    }

    fn with_key(key: &str) -> Options {
        Options {
            ssh_pubkey: Some(key.to_owned()),
            ..Options::default()
        }
    }

    fn none() -> Options {
        Options::default()
    }

    #[test]
    fn config_sits_beside_the_executable_under_its_name() {
        for (exe, expected) in [
            ("/a/varco.exe", "/a/varco.toml"),
            ("/a/VARCO.EXE", "/a/VARCO.toml"),
            ("/a/varco", "/a/varco.toml"),
            (
                "/a/varco-0.2.0-windows-x64.exe",
                "/a/varco-0.2.0-windows-x64.toml",
            ),
            ("/a/varco-0.2.0-linux-x64", "/a/varco-0.2.0-linux-x64.toml"),
            ("/a/.exe", "/a/.toml"),
        ] {
            assert_eq!(
                config_path_for(Path::new(exe)).unwrap(),
                Path::new(expected),
                "{exe}"
            );
        }
    }

    #[test]
    fn file_accepts_every_setting() {
        let file = parse_file(
            "code = \"c\"\nserver = \"s\"\nport = 1\nssh_pubkey = \"k\"\nssh_only = false\n",
            "t.toml",
        )
        .ok()
        .unwrap();
        assert_eq!(file.code.as_deref(), Some("c"));
        assert_eq!(file.server.as_deref(), Some("s"));
        assert_eq!(file.port, Some(1));
        assert_eq!(file.ssh_pubkey.as_deref(), Some("k"));
        assert_eq!(file.ssh_only, Some(false));
    }

    #[test]
    fn file_mistakes_are_named_without_quoting_the_secret() {
        for text in [
            "cod = \"varco://SECRET\"\n",
            "code = \"varco://SECRET\"\nport = \"x\"\n",
            "code = \"varco://SECRET\n",
        ] {
            let problem = parse_file(text, "t.toml").err().unwrap();
            assert!(problem.contains("t.toml"), "{problem}");
            assert!(!problem.contains("SECRET"), "{problem}");
        }
    }

    #[test]
    fn a_missing_file_is_fine() {
        let path = std::env::temp_dir().join("varco-no-such-file.toml");
        assert!(read_file(&path).is_ok());
    }

    #[test]
    fn command_line_beats_environment_beats_file() {
        let cli = Options {
            code: Some("cli".into()),
            server: Some("cli".into()),
            port: Some(1),
            ssh_pubkey: Some("cli".into()),
            ssh_only: Some(false),
        };
        let env = Options {
            code: Some("env".into()),
            ssh_pubkey: Some("env".into()),
            ..none()
        };
        let file = Options {
            code: Some("file".into()),
            server: Some("file".into()),
            port: Some(3),
            ssh_pubkey: Some("file".into()),
            ssh_only: Some(true),
        };
        let launch = resolve(cli, env, file);
        assert_eq!(launch.code.as_deref(), Some("cli"));
        assert_eq!(launch.server.as_deref(), Some("cli"));
        assert_eq!(launch.port, Some(1));
        assert_eq!(launch.ssh_pubkey.as_deref(), Some("cli"));
        assert!(!launch.ssh_only);

        let launch = resolve(none(), with_code("env"), with_code("file"));
        assert_eq!(launch.code.as_deref(), Some("env"));
        let launch = resolve(none(), none(), with_code("file"));
        assert_eq!(launch.code.as_deref(), Some("file"));
    }

    #[test]
    fn empty_settings_count_as_absent() {
        let launch = resolve(with_code("  "), none(), with_code("file"));
        assert_eq!(launch.code.as_deref(), Some("file"));
        let launch = resolve(none(), with_key(""), none());
        assert_eq!(launch.ssh_pubkey, None);
    }

    #[test]
    fn a_handed_over_key_means_ssh_only_unless_told_otherwise() {
        assert!(!resolve(none(), none(), none()).ssh_only);
        assert!(!resolve(with_code("c"), none(), none()).ssh_only);
        assert!(resolve(with_key("k"), none(), none()).ssh_only);
        assert!(resolve(none(), none(), with_key("k")).ssh_only);
        let refused = Options {
            ssh_only: Some(false),
            ..with_key("k")
        };
        assert!(!resolve(none(), none(), refused).ssh_only);
    }

    #[test]
    fn the_older_environment_key_keeps_the_virtual_nic() {
        assert!(!resolve(none(), with_key("k"), none()).ssh_only);
    }

    fn sample_code() -> String {
        Credential {
            server: "code.example.com:8443".into(),
            pin: [7; 32],
            secret: [9; 32],
            ssh_pubkey: None,
        }
        .encode()
    }

    #[test]
    fn address_settings_apply_to_the_configured_code() {
        let code = sample_code();
        let launch = Launch {
            code: Some(code.clone()),
            server: Some("other.example.com".into()),
            port: Some(9000),
            ..Launch::default()
        };
        let credential = launch.credential(&format!(" {code}\n")).unwrap();
        assert_eq!(credential.server, "other.example.com:9000");
        assert_eq!(credential.pin, [7; 32]);
        assert_eq!(credential.secret, [9; 32]);
    }

    #[test]
    fn address_settings_apply_when_the_code_is_pasted() {
        let launch = Launch {
            port: Some(9000),
            ..Launch::default()
        };
        let credential = launch.credential(&sample_code()).unwrap();
        assert_eq!(credential.server, "code.example.com:9000");
    }

    #[test]
    fn a_different_code_keeps_its_own_address() {
        let launch = Launch {
            code: Some("varco://another".into()),
            server: Some("other.example.com".into()),
            ..Launch::default()
        };
        let credential = launch.credential(&sample_code()).unwrap();
        assert_eq!(credential.server, "code.example.com:8443");
    }

    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    fn code_with_key() -> Credential {
        Credential::parse(&sample_code())
            .unwrap()
            .with_ssh_pubkey(store::parse_public_key(KEY).unwrap())
    }

    #[test]
    fn a_key_in_the_code_grants_login_and_defaults_to_ssh_only() {
        let launch = Launch::default();
        assert_eq!(launch.granted_key(&code_with_key()).as_deref(), Some(KEY));
        assert!(launch.ssh_only_for(&code_with_key()));
    }

    #[test]
    fn a_plain_code_changes_nothing() {
        let plain = Credential::parse(&sample_code()).unwrap();
        let launch = Launch::default();
        assert_eq!(launch.granted_key(&plain), None);
        assert!(!launch.ssh_only_for(&plain));
    }

    #[test]
    fn a_key_given_directly_beats_the_one_in_the_code() {
        let launch = resolve(with_key("direct"), none(), none());
        assert_eq!(
            launch.granted_key(&code_with_key()).as_deref(),
            Some("direct")
        );
    }

    #[test]
    fn an_explicit_choice_beats_the_key_in_the_code() {
        let refused = Options {
            ssh_only: Some(false),
            ..none()
        };
        let launch = resolve(refused, none(), none());
        assert!(!launch.ssh_only_for(&code_with_key()));
    }

    #[test]
    fn bad_input_is_reported() {
        assert!(Launch::default().credential("nonsense").is_err());
        let launch = Launch {
            server: Some("has space".into()),
            ..Launch::default()
        };
        assert!(launch.credential(&sample_code()).is_err());
    }

    #[test]
    fn file_beats_embedded_and_pinned_server_enforces_pin() {
        let embedded = Embedded {
            code: Some("embedded_code".into()),
            pinned_pin: Some(embed::encode_pin(&[7; 32])),
            pinned_server: Some("vpn.example.com:8443".into()),
            ..Embedded::default()
        };
        let launch = resolve_all(none(), none(), with_code(&sample_code()), embedded, None);
        assert_eq!(launch.code.as_deref(), Some(sample_code().as_str()));
        assert!(launch.credential(&sample_code()).is_ok());

        let wrong_pin = Credential {
            server: "evil.example.com:8443".into(),
            pin: [1; 32],
            secret: [9; 32],
            ssh_pubkey: None,
        }
        .encode();
        assert!(launch.credential(&wrong_pin).is_err());
    }

    #[test]
    fn ticket_from_filename_resolves_against_pinned_server() {
        let embedded = Embedded {
            pinned_pin: Some(embed::encode_pin(&[7; 32])),
            pinned_server: Some("vpn.example.com:8443".into()),
            ..Embedded::default()
        };
        let parsed = ParsedTicket::Pinned { ticket: [3; 16] };
        let launch = resolve_all(none(), none(), none(), embedded, Some(parsed));
        let ticket = launch.ticket.unwrap();
        assert_eq!(ticket.server, "vpn.example.com:8443");
        assert_eq!(ticket.pin, [7; 32]);
        assert!(launch.preconfigured);
    }

    #[test]
    fn locked_host_allows_matching_domain_and_refuses_others() {
        let embedded = Embedded {
            locked_host: Some("code.example.com".into()),
            ..Embedded::default()
        };
        let launch = resolve_all(none(), none(), none(), embedded.clone(), None);
        assert!(launch.credential(&sample_code()).is_ok());

        let other_host = Credential {
            server: "other.example.com:8443".into(),
            pin: [7; 32],
            secret: [9; 32],
            ssh_pubkey: None,
        }
        .encode();
        assert!(launch.credential(&other_host).is_err());

        let escaped = resolve_all(
            Options {
                server: Some("evil.example.com".into()),
                ..none()
            },
            none(),
            none(),
            embedded,
            None,
        );
        assert!(escaped.credential(&sample_code()).is_err());
    }
}
