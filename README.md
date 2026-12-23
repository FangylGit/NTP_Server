# NTP_Server

工业级 NTP 授时服务器，支持 NTP v4 授时、Web 监控面板（HTTPS）、Modbus TCP 时间转发、SNMP 代理、PTP、GPS/北斗串口参考源、上游同步校准、Holdover 保持、双机冗余、客户端集中管理/OTA、授权激活、SQLite 统计日志；提供 Windows（32 位交付）与 Linux（x86_64 / glibc ≥ 2.28 / systemd）两个版本。

当前版本：`2.0.4`（定版）

> **Windows 程序架构：统一 32 位（x86）**。可执行文件与授权工具架构一致，32/64 位 Windows 均可运行。构建脚本固定按架构挑选解释器，并在打包后自动复核 PE 架构与版本资源、校验交付配置与源码默认值一致、校验客户端安装包与升级包版本一致且均不早于客户端源码、二进制不早于源码 —— 任一不通过即判定构建失败。

## 目录结构

项目按用途分为六部分：系统源码、Windows 程序、Linux 程序、授权工具、开发文档记录、GitHub 上库资料包。

```
NTP_Server
├── 01_系统源码/               # 源码（服务端 + 客户端 + 测试 + 构建脚本）
│   ├── ntp_server.py          # 服务主模块 = 组合根（命令行/启动编排/路由鉴权表/共享运行态/授时时间基）
│   ├── _frontend_gen.py       # 面板前端生成物（tools/embed_frontend.py 由 frontend/*.html 内嵌生成，勿手改）
│   ├── 域模块（同一进程内的域，不是独立服务）：
│   │   ntp_udp.py / upstream.py / holdover.py / modbus.py / relay.py / clients.py /
│   │   storage.py / report.py / adminops.py / alarm.py / licensing.py / webauth.py /
│   │   instance.py / web.py / config.py / winlog.py / tamper.py / redundancy.py /
│   │   snmp.py / ptp.py / refclock.py / syslog_fwd.py / netdisc.py / win_version.py /
│   │   defaults.py / util_time.py / ini_util.py / license_crypto.py ...
│   ├── install_service.py     # Windows 安装/卸载工具源码
│   ├── ntp_service.py         # Windows Service 封装（pywin32）
│   ├── build_release.py       # Windows 发布构建脚本（固定 32 位 + 升版 + 版本资源 + 打包 + 签名 + 发版前校验 + 出 zip）
│   ├── sign_config.example.json  # 签名配置模板（真实 sign_config.json 与 dev_codesign.pfx 本机保存，不入库）
│   ├── frontend/              # 面板前端源（login/activation/change_password/dashboard.html + parts/）
│   ├── e2e/                   # 端到端验证脚本（见下方“运行测试”）
│   ├── tools/                 # 开发期辅助工具（embed_frontend / check_undefined / gen_snmp_mib / verify_acceptance 等）
│   ├── tests/                 # 服务端 pytest 单元测试
│   ├── 客户端/                # 客户端源码：ntp_client.py、build_client.py
│   └── 客户端测试/            # 客户端单测与探针：test_client_center.py / test_client_slew.py / probe_client.py
├── 02_win系统程序/
│   ├── 服务端/                # 交付运行文件模板（config.ini、*.bat、使用手册.md、功能清单.md、README.md、MIB、升级包/NTPClient.exe）
│   ├── 客户端/                # 客户端成品：NTPClient.exe / NTPClient.zip
│   └── 发布包/                # 发布包与 zip（当前 2.0.4；历史 2.0.1 / 2.0.2 可作回滚）
│       ├── NTP_Server_2.0.4/
│       │   ├── README.md / release_notes.txt
│       │   └── 客户端文件/     # 运行程序 + 客户端工具/NTPClient.zip + 升级包/NTPClient.exe + MIB + 文档
│       ├── NTP_Server_2.0.4.zip   # 客户交付 zip（只含版本目录与客户端文件，严格不含授权工具）
│       ├── NTP_Server_2.0.1/ / 2.0.2/ 及对应 zip   # 历史回滚版本
│       └── 授权工具/           # license_tool.exe（最新签名版；在版本目录之外单独存放，不随客户 zip 发放）
├── 03_linux系统程序/
│   ├── NTP_Server_2.0.4_linux/ + .tar.gz   # 当前 Linux 交付物（app/ 内含客户端工具与升级包）
│   ├── NTP_Server_2.0.1_linux/ / 2.0.2_linux/ + 对应 .tar.gz   # 历史回滚版本
│   ├── _pkg_src/              # Linux 打包脚本 build_linux.py、安装/启停模板、离线依赖 wheels/
│   └── 说明.md
├── 04_授权工具/               # 授权签发工具：license_tool.py / license_tool.exe / license_data.db
│                              # 签发私钥 license_signing_key.pem 仅本机保存（已 .gitignore，不入库）
├── 05_开发文档记录/           # 文档（教程/规范/计划/评审）与 设计规范（界面规范/原型/令牌）
├── 06_GITHUB/                 # GitHub 上库资料包（说明/清单/推送命令/Release 模板，不是运行代码）
├── .github/workflows/ci.yml   # CI：Windows 全量测试 + Linux 静态检查
├── build/                     # 【纯临时目录，可随时整个清空】
├── build_release.bat          # Windows 一键构建入口（使用 PATH 中的 python）
└── version.txt                # 版本号（2.0.4）
```

> 注意：交付包内「客户端文件/」**不包含** `license_tool.exe`，授权工具有独立的「04_授权工具/」目录与发布包内「授权工具/」目录。
> 注意：`build/` 只放可再生的中间产物，清空不影响任何东西；签名证书已在 `01_系统源码/`。

## 快速构建

**若本次改动了客户端（`01_系统源码/客户端/ntp_client.py` 或 `build_client.py`），必须先打包客户端** ——
它负责写入 exe 版本资源（服务端识别 OTA 升级包的唯一依据）、回读校验版本号、
投放 `02_win系统程序/客户端/NTPClient.exe`、`02_win系统程序/服务端/升级包/NTPClient.exe`、组装 `NTPClient.zip`：

```cmd
"C:\Program Files (x86)\Python314-32\python.exe" 01_系统源码\客户端\build_client.py
```

> 客户端打包必须用**自带 tkinter 的完整 32 位 Python 官方安装版**，并已安装 PyInstaller / pywin32。

再构建服务端发布包，在项目根目录执行：

```cmd
build_release.bat
```

或（构建解释器由脚本自动挑选并**强制为 32 位**，用哪个 Python 启动本命令都可以）：

```cmd
python 01_系统源码\build_release.py patch
```

> 构建前确认 `04_授权工具/license_signing_key.pem` 存在（离线备份恢复，不入库）；缺少时构建脚本直接报错退出。
> 签名证书路径由 `01_系统源码/sign_config.json` 指定（支持相对 `01_系统源码/` 的路径）；离线/时间戳服务器不可达时回退为无时间戳签名并给出告警。

构建结束会打印 `[verify]` 段落，给出**发版前机械校验**结果（架构 32 位一致 / 各 exe 版本资源与版本号一致 / 配置开关与源码默认值一致 / 客户端安装包与升级包就绪 / 二进制新于源码）。任一项不通过即**判定构建失败且不产出 zip**。

构建 Linux 运行包（需要先生成客户端交付物）：

```cmd
python 03_linux系统程序\_pkg_src\build_linux.py
```

输出 `03_linux系统程序/NTP_Server_<版本>_linux/` 与同名 `.tar.gz`，`app/` 内已包含 `客户端工具/NTPClient.zip` 与 `升级包/NTPClient.exe`。

## 运行测试

单元测试（服务端 pytest，**1496 项通过 / 2 项跳过**，需 32 位解释器）：

```cmd
"C:/Program Files (x86)/Python314-32/python.exe" -m pytest 01_系统源码/tests -q
```

客户端独立单测（**必须用 32 位解释器**，因为客户端源码依赖 tkinter）：

```cmd
"C:/Program Files (x86)/Python314-32/python.exe" 01_系统源码/客户端测试/test_client_center.py
"C:/Program Files (x86)/Python314-32/python.exe" 01_系统源码/客户端测试/test_client_slew.py
```

端到端验证（`01_系统源码/e2e/`，均自带临时配置与日志，不依赖外网；本地验证脚本的临时配置显式关闭 HTTPS）：

```cmd
:: 面板内嵌 JS 语法检查（py_compile 查不出 JS 语法错误，必须单独查）
python 01_系统源码/e2e/check_js.py

:: 图形化拓扑前端逻辑校验（Node 侧最小 DOM 桩）
python 01_系统源码/e2e/e2e_topo_graph.py

:: 网络结构面板端到端（默认用发布包最新正式 exe；加 E2E_SRC=1 改用源码）
python 01_系统源码/e2e/e2e_topology.py

:: NTP 测试面板端到端（本地 UDP 应答器 + 黑洞口）
python 01_系统源码/e2e/e2e_ntp_test.py

:: 设备访问控制与纯授时设备台账端到端
python 01_系统源码/e2e/e2e_device_acl.py

:: 客户端远程升级端到端（中心侧）：真实交付升级包全链路
python 01_系统源码/e2e/e2e_client_ota.py

:: 客户端升级替换端到端（终端侧）：真实执行升级批处理与回滚
::   ⚠️ 会短暂启动一个真实客户端实例（--silent）；授时服务器指向保留网段 192.0.2.1
python 01_系统源码/e2e/e2e_client_upgrade.py

:: 客户端下载端到端；加 E2E_EXE=1 则整目录复制最新发布包后再跑
python 01_系统源码/e2e/e2e_client_download.py

:: 客户端托盘「退出」端到端（必须用 32 位解释器）
"C:/Program Files (x86)/Python314-32/python.exe" 01_系统源码/e2e/e2e_tray_exit.py
```

客户端行为探针（零系统副作用）：

```cmd
"C:/Program Files (x86)/Python314-32/python.exe" 01_系统源码/客户端测试/probe_client.py
```

> E2E 脚本会自动选取 `02_win系统程序/发布包/` 下版本号最高的 exe，不要写死版本号。
> 也不要在发布包目录内就地运行 exe —— 会残留 `.grace.json`（含开发机机器码）等文件污染交付包。

## 部署说明

### Windows

把 `02_win系统程序/发布包/NTP_Server_2.0.4.zip` 或 `客户端文件/` 整体复制到目标机器，按 `客户端文件/使用手册.md` 部署即可。

- 首次启动会随机生成管理员初始口令，写入部署目录 `admin_initial_password.txt`（仅本机可读，首次登录强制改密成功后自动删除）；默认用户名 `admin`。
- 面板默认启用 HTTPS（`tls_enabled = true`，自签证书，首次访问需确认信任）。
- 客户端集中管理预共享密钥（`[client_mgmt] psk`）出厂为空，首次运行随机生成并持久化；请从面板「客户端下载」获取客户端包（会自动写入密钥）。

### Linux

把 `03_linux系统程序/NTP_Server_2.0.4_linux.tar.gz` 复制到目标机解压，执行 `sudo sh install.sh`（升级安装会保留已有 `config.ini`），详见包内 `使用手册_Linux.md`。
Linux 包已内置 Windows 客户端下载包与升级包，面板「客户端下载」与 OTA 可直接使用；VIP 漂移使用 `ip addr add/del`。

## 上库到 GitHub

见 `06_GITHUB/README.md` 与 `06_GITHUB/上库资料/`。仓库建议设为 **Private**（`04_授权工具/license_tool.py` 已不再内置私钥，但真实私钥文件 `license_signing_key.pem` 与签名证书、数据库等仍应保持忽略），推送前请按清单自查。
