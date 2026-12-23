# 06_GITHUB — GitHub 上库资料包

本文件夹**不是运行代码**，不参与程序运行、打包或测试；它只存放把本项目上传到 GitHub 时需要的说明、清单、命令示例和模板。

> GitHub Actions 的 CI 配置必须放在仓库根目录的 `.github/workflows/` 下才会生效，因此根目录 `.github/` 保持原样，没有移动到本文件夹。

## 上库前必读（重要）

### 1. 授权签发私钥已移出源码（不再硬编码）

`04_授权工具/license_tool.py` 已改为运行时加载私钥：
1. 环境变量 `WIN_NTP_SIGNING_KEY_PEM`；
2. 环境变量 `WIN_NTP_SIGNING_KEY_FILE`；
3. 同目录 `license_signing_key.pem`（本机签发用）；
4. 发布用 `license_tool.exe` 打包时由 `build_release.py` 注入的内置模块（仅 exe 内）。

源码仓库里**不包含私钥明文**；真实的 `04_授权工具/license_signing_key.pem` 已加入根目录 `.gitignore`，不会提交。
发布用 `license_tool.exe` 内含私钥（设计如此，仅厂商/授权管理员保管，不随客户交付包发放），因此仓库仍建议保持 **Private**。

### 2. 其他敏感文件（根目录 `.gitignore` 已忽略，不要强制 add）

- `01_系统源码/dev_codesign.pfx`（代码签名证书）
- `01_系统源码/sign_config.json`（含 PFX 口令；`pfx_path` 已改为相对 `01_系统源码/` 的 `dev_codesign.pfx`，模板见 `sign_config.example.json`）
- `01_系统源码/tests/_super_admin_local.py`（测试用超管明文）
- `04_授权工具/license_signing_key.pem`（授权签发私钥）
- `04_授权工具/license_data.db`（签发记录，被 `*.db` 规则忽略）
- `01_系统源码/config.ini`（开发机运行配置）
- `*.exe` / `*.zip` / `*.db` / `logs/` / `build/` 等
- `admin_initial_password.txt`（运行时随机生成的初始管理员口令，用后自动删除）

### 3. 生成物与过程记录（根目录 `.gitignore` 已忽略）

- `02_win系统程序/发布包/`（交付 zip 与解压目录）
- `03_linux系统程序/NTP_Server_*_linux/` 与 `03_linux系统程序/*.tar.gz`（可由 `build_linux.py` 重建）
- `.workbuddy/`、`.screenshots/`
- `03_linux系统程序/_pkg_src/wheels/cryptography-48.0.1-*.whl`（约 4.7MB 离线依赖 wheel，仍建议入库以保证离线可构建；如不想入库可单独忽略或走 Release 附件）

### 4. 本机 Git 状态

当前开发机**未检测到 git 命令**（PATH 中没有，`C:\Program Files\Git\cmd\git.exe` 也不存在）；工作区根目录已有 `.git/` 目录。上库前需要先安装 Git for Windows，详见 `上库资料/推送命令示例.md`。

## 目录内容

```
06_GITHUB/
├── README.md                          # 本说明（先读这个）
├── push_to_github.ps1                 # 一键推送脚本（需先安装 Git，带敏感文件检查，不会删文件）
└── 上库资料/
    ├── 仓库结构清单.md                 # 目录树 + 哪些入库/哪些忽略 + 当前测试基线
    ├── 敏感文件清单.md                 # 不能入库的文件、原因与处理建议
    ├── 推送命令示例.md                 # 网页建仓库 → 本地提交 → push 的逐步命令
    ├── gitignore_参考.txt              # 根目录 .gitignore 的副本（权威以根目录文件为准）
    └── Release发布说明模板.md          # GitHub Release 说明模板
```

## 建议的仓库信息

| 项目 | 建议值 |
|---|---|
| 仓库名 | `NTP_Server` |
| 可见性 | **Private（私有）**（发布用 license_tool.exe 内含授权私钥） |
| 默认分支 | `main` |
| 描述 | 工业级 NTP 授时服务器（Windows / Linux，Python，Web 面板 / Modbus / SNMP / PTP / 授权） |
| 许可证 | 以根目录 `LICENSE` 为准（当前文本标注“待法务确认”，公开前请确认） |
| 当前版本 | `2.0.4`（CI：Windows 全量 pytest + Linux 静态检查） |
