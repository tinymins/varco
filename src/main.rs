// No extra console window when double-clicked. `--cli` attaches to one instead.
#![cfg_attr(all(windows, feature = "gui"), windows_subsystem = "windows")]

mod cli;
#[cfg(feature = "gui")]
mod gui;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use russh::keys::PublicKey;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use varco::core::ssh::store;
use varco::credential::{compose, Credential};
use varco::embed::{self, Embedded};
use varco::launch::{self, Launch, Options};

#[derive(Parser)]
#[command(name = "varco", version, about = "凭证接入的 TCP 和 WSS 组网工具")]
struct Args {
    /// 使用命令行而不是窗口
    #[arg(long)]
    cli: bool,
    /// 启动后直接加入组网，不用再粘贴
    #[arg(long, value_name = "CODE")]
    code: Option<String>,
    /// 改用这个服务端地址，代替 Code 里的（证书校验不变）
    #[arg(long, value_name = "HOST")]
    server: Option<String>,
    /// 改用这个服务端端口，代替 Code 里的
    #[arg(long, value_name = "PORT")]
    port: Option<u16>,
    /// 允许登录内置 SSH 的公钥，加入后自动开启 SSH
    #[arg(long, value_name = "KEY")]
    ssh_pubkey: Option<String>,
    /// 不创建虚拟网卡，只通过组网提供 SSH。传了公钥时默认开启，可用 --ssh-only=false 关闭
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true", value_name = "BOOL")]
    ssh_only: Option<bool>,
    /// 仅 SSH 模式转入后台时 SSH 以谁的身份运行：root 或 user（当前用户）。不传时询问，默认 root
    #[cfg(unix)]
    #[arg(long, value_enum, value_name = "WHO")]
    ssh_as: Option<cli::SshAs>,
    /// 命令行版连上后留在前台，不转入后台
    #[cfg(unix)]
    #[arg(long)]
    foreground: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// 处理已有的 Code（离线，不需要服务端）
    Code {
        #[command(subcommand)]
        action: CodeAction,
    },
    /// 运行服务端，打开管理后台完成初始化
    Server {
        /// 数据目录，也可用环境变量 VARCO_DATA_DIR
        #[arg(long, value_name = "DIR")]
        data_dir: Option<PathBuf>,
        /// 管理后台监听地址，也可用环境变量 VARCO_ADMIN_LISTEN
        #[arg(long, value_name = "ADDR")]
        admin_listen: Option<String>,
        #[command(subcommand)]
        action: Option<ServerAction>,
    },
    /// 结束在后台运行的命令行客户端
    #[cfg(unix)]
    Stop {
        #[arg(long, hide = true, value_parser = clap::value_parser!(i32).range(1..))]
        pid: Option<i32>,
    },
    /// 内部使用：窗口程序拉起的提权进程
    #[cfg(unix)]
    #[command(hide = true)]
    Helper {
        #[arg(long)]
        socket: PathBuf,
        #[arg(long)]
        ssh_only: bool,
    },
    /// 内部使用：命令行客户端转入后台后的进程
    #[cfg(unix)]
    #[command(name = "__worker", hide = true)]
    Worker {
        #[arg(long)]
        run_dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum ServerAction {
    /// 把 root 的密码恢复成默认值，下次登录时必须修改
    ResetRootPassword,
}

#[derive(Subcommand)]
enum CodeAction {
    /// 把 SSH 公钥编进已有的 Code，不用改服务端配置
    AddSshKey {
        #[arg(long, value_name = "CODE")]
        code: String,
        /// 文件路径或公钥文本
        #[arg(long, value_name = "KEY")]
        ssh_pubkey: String,
    },
    /// 生成内置连接配置（或预锁定服务端供 EV 签名使用）的客户端程序包
    Pack {
        /// 内置进客户端的 Code（与 --pin-from-code 二选一）
        #[arg(long, value_name = "CODE", conflicts_with = "pin_from_code")]
        code: Option<String>,
        /// 允许接入内置 SSH 的公钥（文件路径或公钥文本）
        #[arg(long, value_name = "KEY", conflicts_with = "pin_from_code")]
        ssh_pubkey: Option<String>,
        /// 改用这个服务端地址，代替 Code 里的
        #[arg(long, value_name = "HOST")]
        server: Option<String>,
        /// 改用这个服务端端口，代替 Code 里的
        #[arg(long, value_name = "PORT")]
        port: Option<u16>,
        /// 是否使用仅 SSH 模式（不创建虚拟网卡）
        #[arg(
            long,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "true",
            value_name = "BOOL",
            conflicts_with = "pin_from_code"
        )]
        ssh_only: Option<bool>,
        /// 仅从该 Code 提取服务端地址与证书指纹写入客户端（不含密钥），供 EV 签名前锁定服务端使用
        #[arg(long, value_name = "CODE")]
        pin_from_code: Option<String>,
        /// 限制该客户端仅允许连接指定的域名或 IP（多个用逗号分隔，如 varco.example.com），可单独使用或与 --code / --pin-from-code 组合
        #[arg(long, value_name = "HOST")]
        lock_host: Option<String>,
        /// 模板客户端路径（Windows .exe、Linux 二进制或 macOS .zip）；不传则使用当前程序自身
        #[arg(long, value_name = "PATH")]
        from: Option<PathBuf>,
        /// 输出文件路径
        #[arg(short, long, value_name = "PATH")]
        output: PathBuf,
    },
}

/// A path or the key itself. Never echoes the input, which could be a private key
/// passed by mistake.
fn read_public_key(argument: &str) -> Result<PublicKey> {
    let path = Path::new(argument);
    let text = if path.is_file() {
        std::fs::read_to_string(path).with_context(|| format!("无法读取 {}", path.display()))?
    } else {
        argument.to_owned()
    };
    Ok(store::parse_public_key(&text)?)
}

#[allow(clippy::too_many_arguments)]
fn pack_command(
    code: Option<String>,
    ssh_pubkey: Option<String>,
    server: Option<String>,
    port: Option<u16>,
    ssh_only: Option<bool>,
    pin_from_code: Option<String>,
    lock_host: Option<String>,
    from: Option<PathBuf>,
    output: &Path,
) -> Result<ExitCode> {
    let source = match from {
        Some(path) => path,
        None => {
            std::env::current_exe().context("无法定位当前程序自身，请用 --from 指定模板路径")?
        }
    };
    let bytes =
        std::fs::read(&source).with_context(|| format!("无法读取模板文件 {}", source.display()))?;

    let existing = if embed::is_zip(&bytes) {
        embed::inspect_macos_zip(&bytes)
            .map(|info| info.embedded)
            .unwrap_or(None)
    } else {
        embed::inspect_binary_slot(&bytes).unwrap_or(None)
    };

    let lock_host_clean = lock_host
        .map(|h| {
            h.split(',')
                .map(|part| {
                    part.trim()
                        .trim_start_matches("https://")
                        .trim_start_matches("http://")
                        .trim_end_matches('/')
                        .to_ascii_lowercase()
                })
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(",")
        })
        .filter(|h| !h.is_empty());
    let effective_lock = lock_host_clean
        .clone()
        .or_else(|| existing.as_ref().and_then(|e| e.locked_host.clone()));

    let (embedded, summary) = if let Some(sample) = pin_from_code {
        let cred = Credential::parse(&sample)
            .map_err(|_| anyhow::anyhow!("--pin-from-code 中的 Code 格式不正确"))?
            .with_address(server.as_deref(), port)
            .map_err(|_| anyhow::anyhow!("服务端地址或端口无效"))?;
        let embedded = Embedded {
            pinned_pin: Some(embed::encode_pin(&cred.pin)),
            pinned_server: Some(cred.server.clone()),
            locked_host: effective_lock,
            ..Embedded::default()
        };
        if !embed::host_matches_lock(&cred.server, &embedded.locked_hosts()) {
            anyhow::bail!("--pin-from-code 中的服务端地址不在 --lock-host 允许范围内");
        }
        let summary = format!(
            "已写入绑定服务端 {}（不含密钥，可继续使用 EV 证书签名）",
            cred.server
        );
        (embedded, summary)
    } else if let Some(raw_code) = code {
        let mut cred =
            Credential::parse(&raw_code).map_err(|_| anyhow::anyhow!("Code 格式不正确"))?;
        if let Some((_, expected_pin)) = existing.as_ref().and_then(|e| e.pinned().ok().flatten()) {
            if cred.pin != expected_pin {
                anyhow::bail!("Code 的证书指纹与模板程序绑定的服务端不一致");
            }
        }
        if let Some(key_arg) = ssh_pubkey {
            let key = read_public_key(&key_arg)?;
            cred = cred.with_ssh_pubkey(key);
        }
        let target_cred = cred
            .clone()
            .with_address(server.as_deref(), port)
            .map_err(|_| anyhow::anyhow!("服务端地址或端口无效"))?;
        let embedded = Embedded {
            code: Some(cred.encode()),
            server,
            port,
            ssh_pubkey: None,
            ssh_only,
            pinned_pin: existing.as_ref().and_then(|e| e.pinned_pin.clone()),
            pinned_server: existing.as_ref().and_then(|e| e.pinned_server.clone()),
            locked_host: effective_lock,
        };
        if !embed::host_matches_lock(&target_cred.server, &embedded.locked_hosts()) {
            anyhow::bail!(
                "Code 目标地址 {} 不在允许的锁定域名范围内",
                target_cred.server
            );
        }
        let key_note = match &cred.ssh_pubkey {
            Some(key) => format!("，内置诊断公钥 {}", store::fingerprint(key)),
            None => String::new(),
        };
        let summary = format!("服务端 {}{key_note}", target_cred.server);
        (embedded, summary)
    } else if let Some(locked) = lock_host_clean {
        let summary = format!("已锁定允许连接域名 {locked}（不含密钥，可继续签名）");
        let embedded = Embedded {
            pinned_pin: existing.as_ref().and_then(|e| e.pinned_pin.clone()),
            pinned_server: existing.as_ref().and_then(|e| e.pinned_server.clone()),
            locked_host: Some(locked),
            ..Embedded::default()
        };
        (embedded, summary)
    } else {
        anyhow::bail!(
            "请提供 --code（内置凭证）、--pin-from-code（锁定服务端指纹）或 --lock-host（锁定域名）"
        );
    };

    let packed = embed::pack_artifact(&bytes, &embedded).map_err(|err| match err {
        embed::PackError::SignedBinary => anyhow::anyhow!(
            "{err}；请在签名前执行 pack，或将已签名的客户端放入服务端 clients/ 目录由后台按短票据文件名免重签分发"
        ),
        other => anyhow::anyhow!("{other}"),
    })?;

    if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("无法创建目录 {}", parent.display()))?;
    }
    std::fs::write(output, &packed).with_context(|| format!("无法写入 {}", output.display()))?;
    #[cfg(unix)]
    if !embed::is_zip(&packed) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(output, std::fs::Permissions::from_mode(0o755))
            .with_context(|| format!("无法设置执行权限 {}", output.display()))?;
    }
    println!("已生成 {}（{summary}）", output.display());
    Ok(ExitCode::SUCCESS)
}

fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,varco=info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

#[cfg(all(windows, feature = "gui"))]
fn use_console() {
    use windows_sys::Win32::System::Console::{AllocConsole, AttachConsole, ATTACH_PARENT_PROCESS};
    // SAFETY: both calls take plain values and report failure by return value,
    // which is harmless here: output is simply not shown.
    unsafe {
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            AllocConsole();
        }
    }
}

#[cfg(not(all(windows, feature = "gui")))]
fn use_console() {}

fn run_client(
    runtime: &tokio::runtime::Runtime,
    force_cli: bool,
    launch: Launch,
    #[cfg(unix)] start: cli::Start,
) -> Result<ExitCode> {
    #[cfg(feature = "gui")]
    if !force_cli && std::env::var_os(cli::CREDENTIAL_ENV).is_none() {
        match gui::run(runtime.handle().clone(), &launch) {
            Ok(()) => return Ok(ExitCode::SUCCESS),
            Err(error) => {
                use_console();
                eprintln!("无法打开窗口（{error}），改用命令行");
            }
        }
    } else {
        use_console();
    }
    #[cfg(not(feature = "gui"))]
    let _ = force_cli;
    runtime.block_on(cli::run(
        launch,
        #[cfg(unix)]
        start,
    ))
}

fn main() -> Result<ExitCode> {
    let args = Args::try_parse().unwrap_or_else(|error| {
        // A window program has nowhere to print this otherwise, and would seem
        // to do nothing at all.
        use_console();
        error.exit()
    });
    let console_needed = args.command.is_some();
    if console_needed {
        use_console();
    }
    init_logging();
    // Built by hand because a GUI event loop has to own the main thread.
    let runtime = tokio::runtime::Runtime::new()?;
    match args.command {
        None => {
            let options = Options {
                code: args.code,
                server: args.server,
                port: args.port,
                ssh_pubkey: args.ssh_pubkey,
                ssh_only: args.ssh_only,
            };
            let environment = Options {
                code: std::env::var(cli::CREDENTIAL_ENV).ok(),
                ssh_pubkey: std::env::var(cli::SSH_PUBKEY_ENV).ok(),
                ..Options::default()
            };
            run_client(
                &runtime,
                args.cli,
                launch::load(options, environment),
                #[cfg(unix)]
                cli::Start {
                    foreground: args.foreground,
                    ssh_as: args.ssh_as,
                },
            )
        }
        Some(Command::Server {
            data_dir,
            admin_listen,
            action,
        }) => {
            let data_dir = data_dir
                .or_else(|| std::env::var_os("VARCO_DATA_DIR").map(PathBuf::from))
                .unwrap_or_else(varco::server::default_data_dir);
            if matches!(action, Some(ServerAction::ResetRootPassword)) {
                varco::server::open_store(&data_dir)?.reset_root_password()?;
                println!("root 的密码已恢复为默认值，下次登录时必须修改。");
                return Ok(ExitCode::SUCCESS);
            }
            let admin_listen = admin_listen
                .or_else(|| std::env::var("VARCO_ADMIN_LISTEN").ok())
                .unwrap_or_else(|| varco::server::DEFAULT_ADMIN_LISTEN.to_owned());
            runtime.block_on(varco::server::run(&data_dir, &admin_listen))?;
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Code {
            action: CodeAction::AddSshKey { code, ssh_pubkey },
        }) => {
            let key = read_public_key(&ssh_pubkey)?;
            let text = key.to_openssh().context("公钥无效")?;
            let composed = compose(&code, &text)?;
            println!("{}", composed.code);
            println!(
                "服务端 {}，公钥 {}",
                composed.server, composed.key_fingerprint
            );
            println!("对方打开连接后，可使用对应私钥接入一对一问题诊断。");
            Ok(ExitCode::SUCCESS)
        }
        Some(Command::Code {
            action:
                CodeAction::Pack {
                    code,
                    ssh_pubkey,
                    server,
                    port,
                    ssh_only,
                    pin_from_code,
                    lock_host,
                    from,
                    output,
                },
        }) => pack_command(
            code,
            ssh_pubkey,
            server,
            port,
            ssh_only,
            pin_from_code,
            lock_host,
            from,
            &output,
        ),
        #[cfg(unix)]
        Some(Command::Stop { pid }) => cli::stop(pid),
        #[cfg(unix)]
        Some(Command::Helper { socket, ssh_only }) => {
            use varco::core::helper::run_helper;
            if ssh_only {
                let factory = varco::core::netstack::NetstackFactory::new().0;
                runtime.block_on(run_helper(&socket, factory))?;
            } else {
                runtime.block_on(run_helper(&socket, varco::core::tun::TunFactory))?;
            }
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(unix)]
        Some(Command::Worker { run_dir }) => runtime.block_on(cli::run_worker(run_dir)),
    }
}
