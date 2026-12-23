# cpe-pocket

面向 **鸿蒙智选 Brovi 5G CPE 5s（H153-381，已验证固件 `4.0.0.5(H6619SP4C233)` / `4.0.0.5(H6623SP2C233)`）** 的超轻量、离线、按需启停第三方 Web 管理面板。

纯 Rust 同步架构，单个静态二进制：可放进 Magisk / KernelSU 模块在已 Root 的 Android 手机上运行，也支持 Windows / Linux / macOS 本地调试。

## 特性

- **适配 H153-381 SCRAM-SHA256 登录**：已处理 `SesTokInfo` 的 XML 实体转义（如 `&#x2F;`）、`SesInfo` 缺少 `SessionID=` 前缀、华为特有的 HMAC key/msg 顺序，以及 POST 响应滚动刷新 `__RequestVerificationToken`。
- **零外部依赖**：`tiny_http` + `ureq`（纯 HTTP，无 OpenSSL），无 async 运行时；前端单页 HTML 直接 `include_str!` 内嵌进二进制，零 CDN。
- **低功耗按需运行**：默认 600 秒无请求自动退出；也可在网页里点「停止本服务」立刻退出。
- **安全默认值**：默认只监听 `127.0.0.1:8088`；日志不打印密码、`clientproof`、Cookie 或 `__RequestVerificationToken`。
- **面板登录**：CPE 管理密码不写进 `config.toml`，打开面板在登录页输入；密码只留在面板进程内存，重启面板后需重输（不落盘）。
- **亮 / 暗双主题 UI**（右上角按钮切换，localStorage 记住）：按当前网络类型在 NR / LTE 字段间切换（5G 用 nrrsrp/nrsinr/nrrsrq，回落到 4G 用 rsrp/sinr/rsrq）；5G 信号（RSRP / SINR / RSRQ + 信号条 + 评级）、最近 60 秒 RSRP / SINR 趋势折线（带强度分级带、刻度与当前值）、实时速率、累计流量、频段 / ARFCN / 带宽 / PCI / CellID / 网络类型、设备信息（IMEI / ICCID / MAC 打码）、网络模式切换、重启与停止服务。
- **不提供短信功能**（受运营商 IMS 短信通道与 CPE 固件限制，实测联通/电信在 4G/5G 下均无法收发）。
- **5G 射频与设备字段**：5G RANK / CQI / 上下行 MCS、PLMN、蜂窝 WAN IPv4/IPv6、开机时长及默认打码的本机号码。

## 目录结构

```text
cpe-pocket/
├── LICENSE                     # MIT 协议
├── .gitignore                  # 忽略 target/、config.toml 等
├── .gitattributes              # 统一 LF 换行
├── .mise.toml                  # Rust 工具版本声明（rust = "stable"）
├── .prettierrc                 # Prettier 配置
├── .prettierignore             # Prettier 忽略规则
├── Cargo.toml                  # Rust 依赖与 release 优化配置
├── package.json                # Prettier 脚本与 devDependency
├── pnpm-lock.yaml              # pnpm 锁文件
├── README.md
├── config.example.toml         # 配置模板
├── update.json                 # KernelSU 模块更新清单（workflow 自动更新）
├── .github/workflows/release.yml  # 推 v* tag 自动构建并发布 Release
├── src/
│   ├── main.rs                 # HTTP 服务、路由、空闲退出看门狗
│   ├── config.rs               # 配置加载与校验
│   └── huawei.rs               # HiLink 客户端、SCRAM-SHA256 登录、XML 解析
├── web/
│   └── index.html              # 亮 / 暗双主题离线单页 UI（compile-time 嵌入）
└── magisk-module/
    ├── module.prop             # 模块元信息
    ├── action.sh               # LF 换行，0755，启停切换 + 拉起浏览器
    ├── config.toml             # 模块端配置模板
    ├── README.md               # 模块安装说明（随 zip 分发）
    ├── webroot/index.html      # KernelSU 内置 WebUI 入口（自动启动并跳转）
    └── bin/.gitkeep            # 放置交叉编译产物 cpe-pocket
```

## 1. 本地运行（Windows / Linux / macOS）

1. 复制 `config.example.toml` 为 `config.toml`（不用填密码）；启动后在面板登录页输入 CPE 管理密码。
2. 运行：

   ```powershell
   cargo run -- --config config.toml
   ```

3. 浏览器打开 `http://127.0.0.1:8088`，在登录页输入 CPE 管理密码。

> 工具版本由项目根目录的 `.mise.toml` 声明（`rust = "stable"`），首次使用先跑 `mise install`。
> 若 Windows 未安装 MSVC，可在项目根建 `.mise.local.toml` 覆盖 `RUSTUP_TOOLCHAIN` 为本机的 GNU host 工具链（该文件已在 `.gitignore` 中忽略）；或单次运行 `rustup run <gnu-toolchain> cargo test`。

### 配置项（config.toml）

| 字段                | 默认                 | 说明                                             |
| ------------------- | -------------------- | ------------------------------------------------ |
| `cpe_url`           | `http://192.168.8.1` | H153-381 管理后台地址，不要带末尾斜杠            |
| `username`          | `admin`              | 管理员账号                                       |
| `listen_addr`       | `127.0.0.1:8088`     | 本地面板监听地址（也兼容旧字段名 `listen`）      |
| `idle_timeout_secs` | `600`                | 无任何网页请求后自动退出的秒数，`0` = 不自动退出 |

> 密码不在配置文件里：打开面板后在登录页输入。密码只留在面板进程内存，不落盘、不写 localStorage；重启面板后需重输。

### 本地路由

| 路由             | 方法 | 功能                                                                     |
| ---------------- | ---- | ------------------------------------------------------------------------ |
| `/`              | GET  | 返回嵌入的 `web/index.html`                                              |
| `/api/dashboard` | GET  | 聚合设备信息、信号指标、实时速率、流量、网络模式与当前运营商             |
| `/api/net-mode`  | POST | 切换网络模式（JSON：`{"network_mode":"00"}`）                            |
| `/api/reboot`    | POST | 重启 CPE（前端有确认）                                                   |
| `/api/shutdown`  | POST | 主动优雅退出当前面板进程                                                 |
| `/api/session`   | GET  | 是否已登录（JSON：`{"authenticated":true}` / `{"authenticated":false}`） |
| `/api/login`     | POST | 用 CPE 管理密码登录（JSON：`{"password":"..."}`，密码只留内存）          |
| `/api/logout`    | POST | 退出登录并清掉内存里的密码                                               |

## 2. 测试

```powershell
cargo test
```

覆盖：SCRAM-SHA256 clientproof 与服务端 `serversignature` 已知向量（验证 swapped HMAC 顺序）、常量时间比较、`serversignature` 缺失或错误时拒绝、`TokInfo` 的 `&#x2F;` 实体解转义、
`SesInfo` 自动补全 `SessionID=` 前缀、`#` 分隔 `__RequestVerificationToken` 解析，以及会话错误码解析。

## 代码格式化（Prettier）

前端、JSON 和 Markdown 用 Prettier：配置在 `.prettierrc`，忽略规则在 `.prettierignore`。

```powershell
pnpm install
pnpm run format:check
pnpm run format
```

## 3. 交叉编译为 Android ARM64 静态二进制

无需 Android NDK，用 `zig` + `cargo-zigbuild` 最省事：

```powershell
rustup target add aarch64-unknown-linux-musl
cargo install cargo-zigbuild
# 确保已安装 zig（如 winget install zig.zig 或 pipx install ziglang）
cargo zigbuild --release --target aarch64-unknown-linux-musl
```

产物：`target/aarch64-unknown-linux-musl/release/cpe-pocket`（release profile 已开 `strip = true`、`opt-level = "z"`、`lto = true`）。
可再用 `llvm-strip` / `strip` 处理，并用 `file` 确认是 `statically linked`（无动态依赖）。
把产物复制为 `magisk-module/bin/cpe-pocket`。

## 4. 打包成 Magisk / KernelSU 模块

1. 把交叉编译出的 `cpe-pocket` 复制到 `magisk-module/bin/cpe-pocket`。
2. `magisk-module/config.toml` 里没有 `password` 字段（不用改）：刷入后面板登录页会要 CPE 管理密码。
3. 把 `magisk-module/` 目录内的所有文件打包成一个 `.zip`（确保 `module.prop` 与 `action.sh` 在 zip 根目录），在 Magisk / KernelSU 中刷入并重启。
4. 在管理器里点模块旁的 **操作（Action）** 按钮：未运行时会在后台启动并自动用浏览器打开 `http://127.0.0.1:8088`；再点一次即停止服务。

## 5. GitHub Releases（自动发布）

推 `v*` tag 会触发 [.github/workflows/release.yml](.github/workflows/release.yml)：跑测试、用 `cargo zigbuild` 编译 `aarch64-unknown-linux-musl` 静态二进制，并发布 GitHub Release。Release 附带一个可刷机的资产（源码用 GitHub 自动的 Source code zip/tar.gz）：

| 文件                                | 内容                                      |
| ----------------------------------- | ----------------------------------------- |
| `cpe-pocket-<tag>-arm64-magisk.zip` | 可直接刷入的 ARM64 Magisk / KernelSU 模块 |

`cpe-pocket-<tag>-arm64-magisk.zip` 解压后的目录（zip 根目录 = 模块目录）：

```text
cpe-pocket-<tag>-arm64-magisk.zip
├── module.prop
├── action.sh
├── config.toml        # 不含密码；登录页输入
├── README.md
├── webroot/
│   └── index.html     # KernelSU 内置 WebUI 入口
└── bin/
    └── cpe-pocket     # aarch64 静态二进制
```

在 Magisk / KernelSU 刷入后，模块目录是 `/data/adb/modules/cpe_pocket/`：

```text
/data/adb/modules/cpe_pocket/
├── module.prop
├── action.sh
├── config.toml
├── README.md
├── webroot/index.html
├── bin/cpe-pocket
├── cpe-pocket.pid     # 运行后生成
└── cpe-pocket.log     # 运行后生成
```

安装：下载 `cpe-pocket-<tag>-arm64-magisk.zip` → 刷入 → 重启。**KernelSU** 用户优先点模块详情里的 **WebUI**：内置 WebView 加载 `webroot/index.html`，自动 `action.sh --start` 后跳到面板登录页（不拉起外部浏览器）。**Magisk** 用户点 **操作（Action）** → 外部浏览器 → 在登录页输入 CPE 管理密码（密码只在面板进程内存，重启面板后需重输）。

### KernelSU 模块内更新

`magisk-module/module.prop` 里有 `updateJson=https://raw.githubusercontent.com/Cyanix-0721/cpe-pocket/main/update.json`。KernelSU 的模块页会读取它，比较 `versionCode`：有更新的版本时会出现更新按钮，点击后下载 `zipUrl` 里的模块 zip 并直接安装。

`update.json` 每次 Release 后由 workflow 自动写成该 tag 的 `version` / `versionCode` / `zipUrl` / `changelog` 并提交回 main。发新版时记得把 `magisk-module/module.prop` 的 `versionCode` 加 1——只有它决定新旧。 提交身份为仓库维护者（release workflow 的 git 用户/邮箱）。 `changelog` 指向仓库根目录 `CHANGELOG.md` 的 raw 文本地址（KernelSU 需要可读的 Markdown，不能直接给 GitHub Release 的 HTML 页）。

发布：`git tag v0.1.0 && git push origin v0.1.0`。

## 已知限制

- 不提供短信功能（受运营商 IMS 短信通道与 CPE 固件限制，实测联通/电信在 4G/5G 下均无法收发）。

## 安全说明

- `config.toml` 已列入 `.gitignore`；仓库模板 `config.example.toml` 与 `magisk-module/config.toml` 都不含 `password` 字段（旧配置里的该字段会被忽略并警告）。
- 默认只监听 `127.0.0.1`。改成 `0.0.0.0` 会把登录页暴露给局域网，请自行评估。
- 日志只打印启动地址与超时信息，不打印密码、`clientproof`、Cookie 或 `__RequestVerificationToken`。

## 致谢

- [Salamek/huawei-lte-api](https://github.com/Salamek/huawei-lte-api) —— 华为 HiLink 设备的 Python API 库（支持列表含 H153-381），本项目的接口字段与 SCRAM-SHA256 登录流程设计参考了其协议说明。

> 本项目为独立 Rust 实现的非官方开源工具，与华为或 Brovi 无任何关联。

## License

[MIT](./LICENSE)
