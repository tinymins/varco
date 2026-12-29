# varco

[官网](https://lab.vmins.com/varco/) · [下载](../../releases/latest)

支持 TCP 和 WSS 的凭证组网工具。打开程序，粘贴 Code，确认后加入组网。组网内的机器可以互通，除此之外什么也访问不了。

```
客户端 A: 虚拟网卡 <-> TLS/TCP ─┐
客户端 B: 虚拟网卡 <-> TLS/WSS ─┼─ varco server（授权、配对和中继）
客户端 C: 虚拟网卡 <-> TLS/TCP ─┘
```

服务端没有虚拟网卡，也不向外转发，所以客户端没有通往服务器本机、云内网或公网的路径。同一工作区的 TCP 和 WSS 客户端可以互通。

### 直连优先

从 v1.5.0 起使用协议 v3。升级时请一起更新服务端、控制端和协助端，重新下载带票据的客户端。远程协助的控制端与被控端都上线后自动探测直连，普通组网成员在首次访问对方虚拟 IP 时开始探测。两端依次优先尝试内网、IPv6 和公网 IPv4，探测期间数据走中继。打洞并完成双向认证后，IP 包通过加密的 QUIC Datagram 直传。超出路径容量的包仍走中继。UDP 被禁用或直连中断时继续使用原来的虚拟 IP，后续流量触发重试。成员列表显示各连接的线路、直连往返时间或探测失败原因。

控制连接始终保留。对端能看到参与配对的网络地址。中继只向获准配对的成员转发候选地址，退出、撤权或连接被替换时撤销配对。中继统计只计实际转发流量。

即使两端公网出口不同，已授权配对的控制端和被控端也可通过 RFC 1918 私网地址尝试直连，例如经 WireGuard 互通的两个网段。跨出口时，中继只接受每台设备使用同一 UDP 高端口（32768 及以上）的私网候选。若内网网关改写了源地址，收到私网高端口候选的一端可通过本次配对的认证探测额外确认一个实际私网地址和高端口。每个私网候选只做有限次初始探测。普通组网成员仍须共用公网出口才可交换内网候选。

地址发现由客户端完成。远程配对时双方用打洞套接字向 `stun.miwifi.com`、`stun.chat.bilibili.com`、`stun.hitv.com` 的 UDP 3478 发送标准 STUN Binding 请求。这些服务可以看到请求来源 IP 和端口，收不到凭证或组网数据。中继无需额外监听 UDP，只转交与控制连接来源 IP 一致的公网候选。多出口网络、代理或对称 NAT 可能导致公网直连不可用。客户端在获得公网 IPv4 观测后尝试通过默认网关申请短期 NAT-PMP 或 UPnP 映射，连接结束时请求释放。

需要远程调试时，[内置 SSH](#内置-ssh-服务器v020-起) 不用对方安装任何东西。对方电脑建不起虚拟网卡也没关系，[仅 SSH 模式](#仅-ssh-模式)依然能让你连上去。

## 下载

[官网](https://lab.vmins.com/varco/)会按你的系统直接下载，也可以在 [Releases](../../releases) 页面选择：

| 平台 | 文件 | 用途 |
|---|---|---|
| Windows | `varco-windows-x64.exe`、`varco-windows-x86.exe`、`varco-windows-arm64.exe` | 窗口客户端。x64 和 x86 支持 Windows 7 及以上版本，32 位 Windows 请选择 x86 |
| macOS | `varco-macos-arm64.zip`、`varco-macos-x64.zip` | 窗口客户端 |
| Linux 桌面 | `varco-linux-gui-x64`、`varco-linux-gui-arm64` | 窗口客户端，需要 glibc 2.36 以上和 fontconfig |
| Linux 服务器 | `varco-linux-x64`、`varco-linux-arm64` | 服务端和无界面客户端，静态链接 |
| 服务端包 | `varco-server-linux-x64.tar.gz`、`varco-server-linux-arm64.tar.gz` | 含服务端和上面 9 个客户端，用户可以直接从后台下载客户端 |

已经有服务端的话，也可以打开后台地址下的 `/downloads` 页面下载，不用登录，页面会默认突出当前系统对应的版本。登录页有它的链接，管理页也有“下载客户端”标签页。

## 客户端

桌面客户端、控制台和下载页默认跟随系统外观。你可以手动选择浅色或深色。桌面设置保存在本机，网页设置保存在当前浏览器。

打开程序，粘贴管理员发来的 Code，点确认。连接后窗口会显示本机 IP、网段、延迟、流量和在线成员。断线时自动重连，IP 不变。关闭窗口只会缩到托盘（macOS 在菜单栏），连接照常保持；点托盘图标或菜单里的“显示窗口”恢复，选“退出”才断开。没有托盘区的 Linux 桌面（比如没装扩展的 GNOME）看不到图标，关闭窗口后只能用 `pkill varco` 结束。

| 平台 | 打开方式 |
|---|---|
| Windows | 双击 exe，同意 UAC |
| macOS | 解压后打开 `varco.app`，点确认后输入系统密码 |
| Linux 桌面 | `chmod +x` 后运行，点确认后通过 pkexec 授权 |
| Linux 无界面 | `varco --cli`（需要 root 时会调用 sudo），或 `sudo VARCO_CREDENTIAL=<Code> varco` 用于无人值守 |

程序本身不含任何服务器地址，要连哪台服务器完全由 Code 决定。

程序没有正式代码签名，首次运行可能被系统拦截：

- **Windows SmartScreen**：点“更多信息”，再点“仍要运行”。
- **macOS**：执行 `xattr -dr com.apple.quarantine varco.app`。

无法打开窗口时会自动改用命令行，也可以用 `--cli` 指定。

### 命令行后台运行（macOS / Linux）

在终端里运行时，命令行版连上后会转入后台，打印本机 IP、SSH 命令和日志位置后把终端还给你：

```sh
varco --cli --code <Code> --ssh-pubkey "$(cat ~/.ssh/id_ed25519.pub)"
varco stop    # 结束后台连接，先关 SSH 再断开
```

- **提权**：需要 root 时先在终端里运行 `sudo -v` 输入密码，后台进程再以 root 身份启动。虚拟网卡模式必须有 root；仅 SSH 模式拿不到 root 时退回当前用户。
- **SSH 身份**：仅 SSH 模式下会问 `SSH 以什么身份运行？[1] root（默认） [2] 当前用户`，直接回车选 root。也可以用 `--ssh-as root` 或 `--ssh-as user` 直接指定。
- **前台运行**：加 `--foreground`，或在非交互环境（systemd、docker、脚本）里运行，程序留在前台，Ctrl+C 结束，和以前一样。前台运行时身份就是启动它的用户。
- **日志**：写在运行目录的 `client.log`（Linux 为 `$XDG_RUNTIME_DIR/varco`，macOS 为 `~/Library/Application Support/varco`）。同一时间只能有一个后台实例，已在运行时需要先 `varco stop`。
- Windows 命令行版不转入后台。

### 常见错误

| 提示 | 处理 |
|---|---|
| Code 格式不正确 | 检查是否复制完整 |
| Code 无效或已被删除 | 向管理员要新的 Code |
| 这个 Code 已被使用 | 被控端或普通入网已用完次数。若非预期，请告诉管理员 |
| 这个 Code 已过期 | 向管理员要新的 Code |
| 已被管理员移出 | 联系管理员 |
| 连不上服务器 | 检查网络，以及防火墙是否允许访问服务端端口 |
| 服务器证书与 Code 不符 | 当前网络在拦截加密连接，换一个网络。Code 不会被发出 |
| 没有管理员权限 | 重新打开程序并同意提权 |
| 创建虚拟网卡失败 | 检查安全软件是否拦截；只需要远程调试时可改用[仅 SSH 模式](#仅-ssh-模式)；否则把完整提示发给管理员 |

### 内置 SSH 服务器（v0.2.0 起）

方便远程调试，对方电脑不用安装或开启任何 SSH 服务。连接后在窗口里粘贴**你的公钥**（`.pub` 文件的内容），打开“SSH 服务器”开关，把窗口显示的命令拿到另一台成员上执行：

```sh
ssh -p 2222 emil@10.77.1.3
```

- **能做什么**：交互 shell、执行命令、`scp` / `sftp`、`ssh -L`（只能转发到对方本机 `127.0.0.1`，适合远程调试器和 VS Code Remote）。
- **谁能连**：只监听组网 IP，只有同一工作区的成员能连到端口，并且只认这一个公钥，没有密码登录。
- **默认关闭**：每次启动都是关的，公钥会记住。关开关、断开组网或退出程序，所有 SSH 会话和它们启动的进程都会立刻结束。
- **权限**：Windows 上远程 shell 是**管理员**（程序本身已提权）；macOS 和 Linux 默认是 **root**，加入组网时输入一次系统密码。窗口里显示的命令会带上实际用户名，比如 `ssh -p 2222 root@10.77.1.3`。
- **防火墙**：Windows 会自动添加一条只针对组网网段的规则，退出时删除。macOS 开了应用防火墙时可能需要手动允许；Linux 的 `ufw` 等请自行放行组网网段的 2222 端口。
- **无界面机器**：设置环境变量 `VARCO_SSH_PUBKEY=<公钥>` 即自动开启。
- **注意**：开启后，持有对应私钥的人能完全控制这台电脑，不用时请关闭。

另一台电脑用普通模式加入，在「在线成员」中点目标成员旁的「复制」。默认复制 IP 和主机名。对方已开启内置 SSH 且双方客户端和服务端都支持查询时，还会复制授权公钥、SSH 主机指纹和连接命令。首次连接时请核对主机指纹。

开启内置 SSH 后，客户端会把上述 SSH 信息上报给服务端，供同一工作区的在线成员按需查询。关闭 SSH 或离线后，服务端不再提供这些信息。

### 仅 SSH 模式

网卡建不起来（比如系统网络配置被劫持或拦截）时，对方电脑可以不创建网卡，只把内置 SSH 暴露到组网里。在加入页勾选“仅 SSH，不创建网卡”，或在命令行运行：

```sh
VARCO_CREDENTIAL=<Code> VARCO_SSH_PUBKEY=<公钥> varco --ssh-only
```

连接方式不变。另一台电脑用普通模式加入后，在「在线成员」中复制目标成员的 SSH 命令。

- **不改系统网络**：不创建网卡、不加路由、不加防火墙规则，也不需要虚拟网卡驱动。
- **只有 SSH**：组网流量由程序自己处理，只接受 TCP 2222，这台电脑本机的其他端口不会暴露；`ssh -L` 仍可转发到它的 `127.0.0.1`。
- **不能主动访问**：这台电脑不能访问其他成员。
- **其他规则相同**：公钥、会话随退出结束等都和上面一样。Windows 版程序仍会请求管理员权限，远程 shell 也仍是管理员。macOS 和 Linux 加入时同样会请求系统密码让 SSH 以 root 运行；取消或授权失败时照常加入，SSH 退回当前用户。

### 托管 SSH 密钥和控制端设备授权

1. 在工作区的 Code 列表点「复制」。首次打开有效 Code 的分发窗口时，服务端会自动生成一对托管 SSH 密钥。已有密钥会继续使用。
   - **控制端**（`varco-control-`）仅供操作人员使用，请勿发给客户。下载的程序携带票据，设备授权通过后，服务端才会下发私钥。
   - **被控端**（`varco-assist-`）发给需要帮助的人。可点「复制被控端链接」或「下载被控端」。启动后只获取对应的公钥并开启 SSH。
   - **普通入网**（`varco-join-`）在「高级选项」中，只加入网络，不会自动开启 SSH。
2. 打开控制端，在浏览器中访问它显示的授权地址。用有权管理该工作区的账号登录，核对工作区、主机、系统和来源 IP，输入控制端显示的 6 位确认码。遇到陌生请求请选择拒绝。
3. 默认仅授权本次。系统钥匙串可用时，可选择记住 7 天或 30 天。授权有效期内，同一台设备可以直接取得连接凭证和托管私钥，仍须遵守 Code 的有效期。
4. 在工作区设备列表撤销授权，服务端会断开相关连接，下一次使用需要重新审批。授权操作可在审计中查看。若私钥已被复制，请同时更换该 Code 的托管密钥，在线两端会自动同步。

控制端需要能通过 HTTPS 访问管理后台。默认使用中继对外地址的主机名，例如 `vpn.example.com:8443` 对应 `https://vpn.example.com`。如果后台使用其他域名、端口或路径前缀，请在服务设置中填写控制台地址。仅本机回环地址可以使用 HTTP。

### 一键拉起与快速援助

把你的 SSH 公钥编进 Code，或直接生成**内置好凭证的单个协助程序**发给客户。对方双击打开、同意系统授权后，程序会自动加入并开启 SSH，默认用[仅 SSH 模式](#仅-ssh-模式)，不创建网卡。协助就绪后，窗口只显示「已连接」和实时上下行网速。要结束协助，在 Windows 托盘或 macOS 菜单栏选择「退出」，Linux 上直接关闭协助窗口即可。

**分发内置凭证的快速援助程序（对方无需复制粘贴）**：

- **管理后台直接分发**：在“我的账号设置”添加你的 SSH 公钥后，在工作区 Code 列表点“复制”，展开“高级选项”。
  - 在对应公钥的“快速援助”行点 **“复制被控端链接”**，发给客户后网页会自动识别系统并推荐对应的协助程序。链接形如 `https://…/downloads?id=<短票据>`，不含原始密钥与公钥，Code 失效或删除后同步作废。
  - 也可以在同一行点 **“下载被控端”**，直接下载对应系统的定制程序发给客户。
  - “普通入网”行的 **“复制入网链接”** 和 **“下载入网包”** 仅用于入网，不携带 SSH 公钥。
- **命令行离线打包**：不需要访问服务端，直接将 Code（和公钥）写进任意平台的客户端模板（支持 Windows `.exe`、Linux 二进制与 macOS `.zip`）：

```sh
varco code pack \
  --code <Code> \
  --ssh-pubkey ~/.ssh/id_ed25519.pub \
  --from ./varco-windows-x64.exe \
  --output ./varco-assist.exe
```

- **EV 代码签名兼容**：
  - 若服务端 `clients/` 目录放入的是**已带 Windows Authenticode（如 EV 证书）或 Apple Developer ID 签名的客户端**，后台和专属下载页**不会修改二进制的任何字节**（100% 保持原签名与单一文件哈希），而是自动通过 `varco-assist-<短票据>.exe` 文件名下发，客户端启动后通过指定的 TCP 或 WSS 入口兑换凭证；只要服务端未删除（吊销）对应 Code，该协助程序就长期有效。
  - 在对客户端做 EV 签名前，可先执行 `varco code pack --lock-host vpn.example.com --from varco-windows-x64.exe -o varco-locked.exe`（仅锁定域名，不需要先搭好服务端）或 `--pin-from-code <任意本服Code>`（锁定服务端证书指纹，TCP 地址匹配时可使用短票据）再签名，防止已签名客户端被第三方挪作他用。

**只生成联合 Code 文本**（三种方式都不需要联网，密钥不变，已配置的凭证继续有效）：

- **窗口**：在加入页点“生成远程协助 Code”，填入 Code 和公钥，点“复制联合 Code”。
- **已有 Code**：`varco code add-ssh-key --code <Code> --ssh-pubkey ~/.ssh/id_ed25519.pub`，不用改服务端配置，也不用重启。
- **管理后台**：在“我的账号设置”添加公钥，在 Code 操作列点“复制”，展开“高级选项”即可查看每个公钥的联合 Code。

公钥可以写文件路径或公钥文本。

**也可以用旁路配置文件或脚本**：把设置放在程序旁边的同名配置文件里（`varco-windows-x64.exe` 对应 `varco-windows-x64.toml`），或者写进一个 `.cmd`：

```toml
code = "varco://…"
# 以下可选
ssh_pubkey = "ssh-ed25519 AAAA… me@host"   # 优先于 Code 里的公钥
server = "vpn.example.com"                 # 代替 Code 里的服务端地址
port = 8443                                # 代替 Code 里的端口
ssh_only = false                           # 默认：有公钥时为 true
```

```bat
@echo off
"%~dp0varco-windows-x64.exe" --code "varco://…"
```

- **优先级**：命令行（`--code`、`--ssh-pubkey`、`--server`、`--port`、`--ssh-only`）> 环境变量（`VARCO_CREDENTIAL`、`VARCO_SSH_PUBKEY`）> 同名 `.toml` 配置文件 > 二进制内置槽位 > 文件名中的票据（`varco-control-`、`varco-assist-` 或 `varco-join-` 前缀）。
- **改地址是安全的**：`server` 和 `port` 只改变连接目标，证书指纹和密钥仍来自 Code。指向别的服务器只会连接失败，密钥不会发出。
- **写错不会被忽略**：配置文件有错、公钥或 Code 无效时不会连接，并提示原因。
- **公钥不会被记住**：Code、内置包、配置文件或命令行带来的公钥不写入用户目录。

使用前请注意：

- **带公钥的 Code 等于远程控制权。** 普通 Code 只能入网，这种 Code 还会把这台电脑的控制权交给私钥持有者，Windows 上是管理员权限。只发给知情并同意的人；收到的人也只应使用可信来源的 Code，并核对指纹。Code 没有签名，拿到 Code 的人可以换掉里面的公钥。
- Code 是明文密钥，配置文件和 `.cmd` 要像 Code 一样保管。
- 命令行参数能被本机其他进程看到，多人共用的电脑上请用配置文件。

macOS 的 `varco.app` 请把配置放在 `varco.app/Contents/MacOS/varco.toml`，或直接用命令行参数。

## 服务端

**1.0 与旧版不兼容**：不再有配置文件，也不迁移旧数据。升级后重新初始化，并重新发 Code。1.0 测试版的数据同样不能直接使用。旧版的说明见 [v0.3.0 的 README](https://github.com/tinymins/varco/blob/v0.3.0/README.md)。

### 安装（Docker Compose）

[vmins/varco](https://hub.docker.com/r/vmins/varco) 支持 Linux amd64 和 arm64，包含后台可下载的全部 9 个客户端。把 [compose.yaml](compose.yaml) 放在一个独立目录里，进入该目录执行：

```sh
docker compose up -d --wait
curl -fsS http://127.0.0.1:8444/healthz
```

Compose 对外发布中继端口 `8443/tcp`，请在防火墙或云安全组放行。容器内后台监听 `0.0.0.0:8444`，在宿主机上仅映射到 `127.0.0.1:8444`。

首次启动返回 `{"relay_listening":false}` 属于正常现象。按[初始化](#初始化)完成设置，中继监听地址填 `0.0.0.0:8443`，再检查 `relay_listening` 是否变为 `true`。

数据库和服务端密钥保存在命名卷 `varco-data`，挂载到 `/var/lib/varco`。容器以 UID/GID `10001:10001` 运行。升级时在原目录执行以下命令，保留数据卷。要固定版本，可把 Compose 中的 `latest` 换成具体版本号，例如 `1.3.0`。

```sh
docker compose pull
docker compose up -d
```

### 安装（systemd）

使用 TCP 直连时，在防火墙或云安全组放行中继端口（默认 8443）。

```sh
tar xzf varco-server-linux-x64.tar.gz && cd varco-server-linux-x64
useradd --system --no-create-home --shell /usr/sbin/nologin varco
install -m 755 varco /usr/local/bin/varco
install -d /usr/local/share/varco/clients
install -m 755 clients/* /usr/local/share/varco/clients/
install -m 644 varco.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now varco
```

后台提供的客户端来自 `/usr/local/share/varco/clients`，也会查找程序旁边的 `clients` 目录。不需要这项功能时，可以只安装 `varco-linux-x64` 这一个文件，后台仍会显示官网链接。升级服务端时请一起替换这个目录，否则后台提供的还是旧版客户端。

不用写任何配置。启动参数只有两个，因为它们必须在数据库打开之前知道：

| 参数 | 环境变量 | 默认值 |
|---|---|---|
| `--data-dir` | `VARCO_DATA_DIR` | Linux 上是 `/var/lib/varco`，其他系统是用户数据目录下的 `varco-server` |
| `--admin-listen` | `VARCO_ADMIN_LISTEN` | `127.0.0.1:8444` |

### 初始化

1. 把后台端口反向代理出去（见下），或者用 `ssh -L 8444:127.0.0.1:8444 服务器` 临时访问。
2. 用 `root` / `admin` 登录，必须先改密码。密码没有任何限制，可以和原来相同，风险自担。
3. 填写对外地址（写进 Code）和中继监听地址，保存后中继开始监听。
4. 创建第一个工作区。

**默认密码改掉之前，谁先打开页面谁就能接管。** 所以后台默认只监听本机。如果要改成监听外部地址，请先完成初始化。

后台端口是明文 HTTP，对外时请用反向代理加上 HTTPS。例如 nginx：

```nginx
location / {
    proxy_pass http://127.0.0.1:8444;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
}
```

后台可以挂在以 `/` 结尾的子路径。TCP 直连的中继端口使用自己的 TLS，客户端直接连接该端口。

### 通过 WSS 接入（v1.4.0 起）

1. 在已有 HTTPS 站点上单独代理 `/varco/ws` 到后台 HTTP 端口，保留原路径和 WebSocket 升级头。下例只开放中继入口，管理页面可继续留在内网。
2. 将后台的「对外地址」设为 `wss://vpn.example.com/varco/ws`，非默认端口可写 `wss://vpn.example.com:9443/varco/ws`。中继监听地址仍填 TCP 监听地址。
3. 重新复制 Code 或下载协助端、控制端。已发出的 TCP Code 仍走原端口。协议 v3 要求同步更新客户端。

```nginx
location = /varco/ws {
    proxy_pass http://127.0.0.1:8444;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 90s;
}
```

独立服务端仍监听 `/varco/ws`。嵌入 `varco-core` 的服务可以在 Code 和文件名票据中指定项目路径，例如 `wss://vpn.example.com/demo/-/assist/ws`。自定义路径需要使用支持该功能的新版客户端，v1.4.0 仅识别 `/varco/ws`。更换主机或端口时，客户端保留原路径。

客户端先用系统信任的根证书校验 HTTPS 站点，再通过二进制 WebSocket 建立 Varco 的 TLS 1.3 连接，校验中继公钥后才发送票据或凭证。校验失败时不会改走直连。精简 Linux 系统需要安装 CA 证书。

独立服务端按实际连接对端记录地址，不读取客户端提供的 `X-Forwarded-For`。经反代时，连接记录和 IP 封禁看到的是代理地址。封禁该地址会影响代理后的所有成员，单台设备可按设备标识处理。

### 工作区和权限

一个工作区就是一张组网，给一个团队用。不同工作区的成员互不可达、互相看不到，网段可以重叠。同一个程序可以直接发给不同团队，连到哪个工作区完全由 Code 决定。

| 身份 | 能做什么 |
|---|---|
| 超管（`root`） | 管理所有工作区；创建和删除工作区、改网段；全局黑名单和审计；服务设置；所有账号 |
| owner | 工作区内的所有操作，加上增删管理员、改角色、重置只属于本工作区的账号的密码 |
| 管理员 | 看成员和历史、踢人、拉黑、生成和删除 Code、管理 Token |

访问没有权限的工作区一律返回“不存在”。新账号首次登录必须改密码，同样没有限制。连续输错 5 次密码，这个账号要等 1 分钟才能再试，不影响其他账号。

### Code

| 类型 | 规则 |
|---|---|
| 一次性 | 被控端和普通入网共用 1 次，本身不会过期 |
| 限时 | 到期前不限次数，到期后不再接受新的使用 |
| 限时限次 | 两者都有，比如 7 天内最多 3 次 |
| 永久 | 没有限制，适合无人值守的机器 |

- **期限只限制开始使用。** 程序一直开着就不受影响，断线和服务端重启后都能自动重连。
- **被控端和普通入网按运行计次。** 退出或重启程序后再用，算新的一次。个人公钥快速援助也会占用次数。
- **已授权的托管控制端不占次数。** 即使被控端先用完次数，只要 Code 未过期且已有托管密钥，操作人员仍可下载控制端并通过设备授权连接。Code 过期或删除后，控制端也不能再下载或发起新连接。
- **网卡建好才算用掉。** 没有管理员权限、创建网卡失败都不会浪费次数。
- **可以随时再复制。** 在 Code 列表点“复制”，展开“高级选项”即可查看普通入网 Code 和你每个 SSH 公钥的联合 Code，每次复制都记入审计。
- 生成后可以修改备注和期限（不影响已连接的设备），类型和次数不能改。永久 Code 不能再加期限，请删除后重新生成。

### 管理操作

都立即生效，不用重启：

| 操作 | 效果 |
|---|---|
| 踢出 | 断开并结束这次运行，不再自动重连。对方重开程序后，只要 Code 还有效就能回来。记录保留 7 天，可以解除 |
| 拉黑设备 | 重开程序或换 Code 都进不来 |
| 拉黑 IP 或网段 | 断开匹配的连接并拒绝新连接，同一出口后的所有人都会受影响。可以设到期时间 |
| 删除 Code | 不再接受新连接，用它进来的设备也会被踢出，记录一并删除，不能恢复 |
| 改网段 | 所有成员断开，重连后拿到新地址 |
| 删除工作区 | 所有成员断开并停止重连，Code、记录和只属于它的账号一并删除 |

工作区的黑名单只在自己的工作区生效。超管的全局黑名单对所有工作区生效，其中的 IP 在 TLS 之前就被丢弃，对方只看到连不上。

**设备 ID 的限制：** 它来自操作系统的机器 ID（Linux 的 `/etc/machine-id`、macOS 的 `IOPlatformUUID`、Windows 的 `MachineGuid`），经哈希后上报。它由客户端自己上报，改过的客户端可以伪造；克隆的虚拟机或系统镜像可能共用同一个 ID，拉黑时会一起受影响；读不到时显示“未知设备”，不能按设备拉黑。要真正拦住一个人，还要删除 Code。

### 自动化

在后台创建 Token，用 `Authorization: Bearer <Token>` 调用和页面相同的 `/api/...` 接口。Token 可以在列表里随时再复制，每次都记入审计。工作区 Token 的权限等同这个工作区的普通管理员，超管 Token 等同超管。设备授权需要登录管理后台，不能用 API Token 审批。

| 地址 | 权限 | 内容 |
|---|---|---|
| `/healthz` | 无需登录 | 中继是否在监听 |
| `/metrics` | 超管 | Prometheus 格式：各工作区在线数、地址容量、收发字节，以及中继状态 |

### 运维

```sh
# 忘记 root 密码：恢复成 admin，并退出它的所有登录
runuser -u varco -- varco server --data-dir /var/lib/varco reset-root-password

# 服务日志
journalctl -u varco -f
```

- **备份数据目录**：`varco.db` 存工作区、账号、Code、Token 和黑名单，其中 Code 和 Token 可以直接使用，备份要同样妥善保管；`varco-server.key` 决定所有 Code 里的证书指纹，丢失后所有 Code 都要重发。文件损坏时服务端拒绝启动，不会当作空数据继续运行。
- **修改对外地址**：只影响之后生成或复制的 Code，已发出的 Code 仍指向旧地址。
- **IP 版 Code**：TCP 对外地址是域名时，复制 Code 的窗口可以切换到 IP，给 DNS 有故障的电脑用。IP 默认由服务端解析域名得到；如果服务器解析到的是内网地址，请在服务设置里填写对外 IP。服务器换 IP 后，发出的 IP 版 Code 会连不上。
- **修改中继监听地址**：已连接的成员不受影响。新地址绑定失败时保留旧地址。
- **历史保留**：连接历史和审计默认保留 30 天，可在服务设置里修改。审计的来源地址来自代理上报，仅供参考。

## 需要知道的

- **工作区内的可达范围**：普通组网成员之间可以互通。托管协助使用单独的角色，控制端可以与同一工作区的协助端通信，SSH 登录还需对应的密钥。
- **开启 SSH 等于交出这台电脑**：组网隔离的是网络，不限制你在对方机器上的操作。默认关闭，只给信任的公钥。
- **中继流量**在服务端终止 TLS，敏感内容请使用 SSH 等应用层加密。直连成功后，双方通过加密的 QUIC 传输数据，控制连接仍由服务端维护。
- **虚拟网卡使用 IPv4**。底层直连可以走 IPv4 或 IPv6。

## 开发

```sh
cargo test                # 单元测试和真实 TLS 上的集成测试，不需要 root
tests/e2e/run.sh          # Docker 内真实 TUN 的端到端测试，约 6 分钟
cargo run --features gui  # 带窗口运行（Linux 需要 libfontconfig1-dev）
scripts/package.sh        # 在 macOS 上本地构建发布产物到 dist/
```

### 构建 Windows 客户端

在 Windows 上安装 Python 3、Git、Rust 和对应架构的 MSVC 构建工具，在仓库根目录按需执行以下命令。

```sh
# x64 和 x86 使用 Windows 7 目标，从源码构建 Rust 标准库
rustup toolchain install 1.99.0 --profile minimal --component rust-src
python scripts/build-windows.py --arch x64
python scripts/build-windows.py --arch x86

# ARM64 使用常规 Windows 目标
rustup target add aarch64-pc-windows-msvc
python scripts/build-windows.py --arch arm64
```

产物默认在 `target/<目标三元组>/release/varco.exe`。x64 和 x86 构建会补充 WebPKI 公共根证书，并为旧版 Windows 处理套接字创建和 QUIC 的 ECN 选项。直接运行 `cargo build --features gui` 不包含这些兼容处理。

在 macOS 上安装 cargo-xwin 和 Homebrew LLVM 后，运行 `scripts/package.sh windows`。脚本会为上述命令添加 `--xwin`，将三种架构的程序写入 `dist/`。

### 构建 Web 控制台

在 `web/` 目录运行 `pnpm install --frozen-lockfile` 和 `pnpm build`。构建会先检查 TypeScript，再把管理后台和下载页的静态资源写入 `src/server/admin/ui/`。修改前端时一并提交生成的资源。Rust 会把这些文件嵌入服务端，部署时不需要 Node.js。

### 定制桌面界面

构建时设置 `VARCO_UI_DIR` 指向界面目录，`cargo build --features gui` 会以 `fluent-dark` 编译其中的 `app.slint`。可直接导入 `NotoSansSC-Subset.otf`。Windows 同时读取该目录的 `app.rc` 和图标资源。不设置此变量时沿用内置界面。

定制界面保留 `ui/app.slint` 中的 `App`、`Tray`、`MemberRow` 接口，并在 `App` 增加以下成员。

- `in-out property <string> search` 用于按主机名或 IP 筛选其他成员。搜索内容变化时和点击刷新时调用 `refresh-members()`。
- `out property <length> initial-width` 和 `initial-height` 指定当前角色的窗口尺寸。角色由服务端兑换票据的结果决定。
- 无边框窗口在标题栏按下时调用 `drag-window()`，窗口按钮分别调用 `minimize-window()`、`toggle-maximize()`、`close-window()`。关闭行为与内置界面一致。

### 在 Rust 服务中嵌入中继

```toml
[dependencies]
varco-core = { git = "https://github.com/tinymins/varco.git", tag = "v1.5.0" }
```

- 宿主实现 [`RelayStore`](crates/varco-core/src/store.rs)，负责准入、用量确认、票据角色和连接记录。独立服务端的 [SQLite 实现](src/server/store/relay.rs) 可供参考。核心库不依赖 SQLite、Slint 或虚拟网卡。
- 按工作区创建共享的 `hub::Hub`，用持久化的中继身份构建 `tls::server_config`。同一组工作区的所有入口共用一个 `relay::Relay`，成员和在线连接保存在当前进程中。
- TCP 连接直接交给 `Relay::serve_stream`。WebSocket 先限制帧和消息大小为 `ws::MAX_MESSAGE`，用 `ws::BinaryStream` 适配后交给同一方法。参考 [Axum 接入](src/server/admin/mod.rs)。
- 用 `credential::Credential` 和 `embed::encode_full_ticket` 生成 Code 和文件名票据。宿主保存新密钥后，调用 `Hub::notify_key_change` 通知对应工作区和 Code 的在线成员重新取密钥。

## CI / 发布

| 工作流 | 触发 | 内容 |
|---|---|---|
| CI | 推送到 main、Pull Request | fmt、clippy；Linux / macOS / Windows 测试；端到端测试 |
| Release | 推送 `v*` 标签 | 构建全部平台，附校验和发布到 Releases |
| Release（手动运行） | Actions 页面 | 只构建产物，不发布 |
| Docker Hub | 稳定版 Release 发布成功，或从 main 手动指定已有正式版标签 | 校验两个 Linux 服务端包，发布多架构镜像。仅最新正式版更新 `latest` |
| Website | `site/` 有改动并推送到 main | 部署官网到 GitHub Pages |

Docker Hub 发布使用仓库 Actions Secrets `DOCKERHUB_USERNAME` 和 `DOCKERHUB_TOKEN`，需要对 `vmins/varco` 有读写权限。手动补发镜像时选择 **Docker Hub** 工作流，输入带 `v` 的标签（例如 `v1.3.0`），镜像版本号去掉前缀 `v`。

发布新版本：同步修改根目录和 `crates/varco-core` 下的 `Cargo.toml` 版本号，提交后执行：

```sh
git tag v1.0.0 && git push origin v1.0.0
```

## 许可证

本项目代码采用 [MIT](LICENSE) 许可证。下列第三方组件各自遵循自己的许可证。

## 第三方组件

- [Slint](https://slint.dev)：Royalty-free License 2.0，程序内“关于”页显示其声明
- Noto Sans SC 子集：SIL OFL 1.1，见 `assets/fonts/OFL-LICENSE.txt`
- 官网字体 Instrument Serif、JetBrains Mono：SIL OFL 1.1，见 `site/fonts/`
- [russh](https://github.com/Eugeny/russh)、russh-sftp：Apache-2.0；[portable-pty](https://github.com/wezterm/wezterm)：MIT
- [Wintun](https://www.wintun.net)：内嵌对应架构（x64、x86、ARM64）未修改的官方签名 DLL，许可证见 `vendor/wintun/LICENSE.txt`
