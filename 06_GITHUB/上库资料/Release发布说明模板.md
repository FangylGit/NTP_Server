# NTP_Server vX.Y.Z 发布说明（GitHub Release 模板）

> 用法：在 GitHub 仓库 → Releases → Draft a new release；Tag 填 `vX.Y.Z`；把下面内容按实际修改后粘贴。

## 版本信息

- 版本号：`vX.Y.Z`
- 发布日期：`YYYY-MM-DD`
- 对应提交：`<短 commit id>`
- 构建环境：Windows + 32 位 Python 3.14 + PyInstaller 6.22.2

## 变更内容

### 新增
-

### 修复
-

### 优化 / 文档
-

## 交付物

| 文件 | 说明 | SHA256 |
|---|---|---|
| `NTP_Server_X.Y.Z.zip` | Windows 服务端交付包（含客户端工具与升级包） | `<填写>` |
| `NTPClient.zip` | Windows 授时客户端安装包 | `<填写>` |
| `NTP_Server_X.Y.Z_linux.tar.gz` | Linux 源码运行包（systemd x86_64） | `<填写>` |

> 当前交付包生成在 `02_win系统程序/发布包/`（Windows）与 `03_linux系统程序/`（Linux）；上传前请重新构建并核对版本资源。

## 验证结果

- [ ] 服务端单元测试：`pytest tests -q` → `__ passed / __ failed / __ skipped`
- [ ] 客户端单测：`test_client_center.py` / `test_client_slew.py` 全部通过
- [ ] 前端同步：`tools/embed_frontend.py --check` 通过
- [ ] JS 语法：`e2e/check_js.py` 通过
- [ ] 静态未定义名：`tools/check_undefined.py --all` 通过
- [ ] 发版门禁：`build_release.py` 的 `[verify]` 全部通过

## 升级说明

- Windows：解压覆盖后运行 `install.bat`（保留现场 `config.ini`）。
- Linux：解压后执行 `sudo sh install.sh`（升级安装会保留已有 `config.ini`）。
- 客户端 OTA：确认升级包 `NTPClient.exe` 版本资源与客户端源码 `CLIENT_VERSION` 一致。

## 已知问题

-
