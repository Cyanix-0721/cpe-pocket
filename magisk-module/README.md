# cpe-pocket Magisk / KernelSU 模块

`cpe-pocket-<tag>-arm64-magisk.zip` 的根目录就是本模块目录。

## zip 文件目录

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

## 安装

1. 解压 zip，确认 `config.toml` 里没有 `password` 字段（模板已无）；刷入后面板会弹登录页。
2. 重新压缩这些文件，确保 `module.prop` 和 `action.sh` 在 zip 根目录。
3. Magisk / KernelSU 管理器 → 安装模块 → 选择这个 zip → 重启手机。
4. 重启后：**KernelSU** 用户优先点模块详情里的 **WebUI**（内置 WebView 的 `webroot/index.html` 会执行 `action.sh --start` 后跳到 `http://127.0.0.1:8088`，不拉起外部浏览器）；**Magisk** 用户点 **操作（Action）** 用外部浏览器打开。在登录页输入 CPE 管理密码（密码只在面板进程内存，重启面板后需重输）。

刷入后如需改配置，编辑 `/data/adb/modules/cpe_pocket/config.toml`（`cpe_url` 等；没有 `password`）；密码在登录页输入。

## 安装后的目录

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
