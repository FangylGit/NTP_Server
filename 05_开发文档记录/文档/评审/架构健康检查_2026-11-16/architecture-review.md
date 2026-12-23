# NTP_Server 架构健康检查报告

- **日期**：2026-11-16
- **基线**：v1.6.6（tag）+ 未提交工作区改动（2026-11-15 安全修复批次）
- **方法**：`risk-quality-reviewer`（主）+ `system-modeler`（结构证据）；图源 `graphviz` / `c4model`
- **受众**：项目维护者；决策问题 =「当前架构是否足够健康，风险在哪，先修什么」
- **证据形态**：全部结论引用01_系统源码/配置/git/实跑结果；推断项单独标注置信度

---

## 1. 系统结构速览（现状，高置信）

单进程 Python 服务（PyInstaller onefile，统一 32 位），「组合根 + 21 个域模块」扁平分层：

- **组合根** `01_系统源码/ntp_server.py`（2485 行）：启动编排、共享运行态 `ns.cfg`、路由鉴权声明表、跨域编排器。
- **域模块**（同进程平级，经 `import ntp_server as ns` 属性访问共享态）：
  - 授时链路：ntp_udp · upstream · holdover · refclock · ptp
  - 转发链路：relay · modbus · snmp · syslog_fwd
  - 数据链路：storage（SQLite 唯一所有者）· report · clients
  - 面板链路：web · webauth · adminops · config
  - 运行保障：alarm · licensing · instance · tamper · winlog · redundancy
- **自包含工具模块**（不进 DOMAIN_MODULES，刻意设计）：netdisc · winlog · net · ini_util · util_time · defaults · ziputil。
- **前端**：原生 HTML/JS 内嵌（dashboard.html 3536 行 + parts 分部），构建期生成 `_frontend_gen.py`，工作区已改为 gzip+base64 压缩嵌入（未提交）。
- **交付**：ntp_server.exe / ntp_service.exe / install_service.exe / license_tool.exe / NTPClient.exe（独立版本轴 1.3.2）。

结构视图见 `system-overview.dsl`（Structurizr C4 容器级）。

## 2. 实跑验证结果（本次检查的直接证据）

| 项 | 结果 | 证据 |
|---|---|---|
| 全量测试（服务端 tests + 01_系统源码/客户端测试） | **1500 passed / 2 failed / 2 skipped**，105.7s | 本次实跑（python 3.14-32 + pytest 9.1.1） |
| 失败① `test_startup_validation.py::test_preflight_license_missing_is_warning_not_block` | **环境性**：本机有 ntp_server.exe 服务在运行（PID 8144/16320，onefile 父子双进程），真实端口探测报「NTP 端口已被占用」 | tasklist 实证；该用例走 `test=False` 真实探测路径 |
| 失败② `test_client_heartbeat_mac.py::test_client_center_tests_pass` | **环境性**：客户端自测实际 **110 通过 / 0 失败**，但子进程 GBK 控制台输出被按 utf-8 解码（tests/test_client_heartbeat_mac.py:47），中文断言串「失败 0 项」变乱码 | 输出乱码 + 计数行可辨 |
| 布局守门（别名守卫/域归属/反向验证） | 通过（含在 1500 内） | 01_系统源码/tests/test_module_layout.py（1361 行，21 域全覆盖） |
| 发版门禁 | 9 类机械校验，fail-closed | 01_系统源码/build_release.py:948-1002 `verify_delivery` |
| 合规整改 | 37/37 + 后续 5 项全部记录为已修复 | 合规整改进度追踪.md（R1/R2/R3 + §四之一） |

## 3. 发现（按优先级）

### F1【高·已确认】安全修复批次未提交、未发版 —— 现场 1.6.6 仍带已知缺陷
- **证据**：`git status` 21 个文件改动（+425/−6061）；合规整改进度追踪.md §四之一（2026-11-15）记录 5 项修复：
  1. CSRF：会话写接口缺 Origin/Referer 头时放行（绕过隐患）→ 已收紧；
  2. POST 无 body 上限（内存耗尽 DoS）→ 已加 413 关卡；
  3. NTP MAC 用 `==` 比较（时序侧信道）→ 已改 `hmac.compare_digest`；
  4. 初始口令清单落盘无 ACL、改密后不删 → 已收紧 DACL + 改密即删；
  5. 端口探测 `shell=True` + f-string 拼接 → 已改列表式。
  另有 alarm 浮点常量命名撞车修复、前端 gzip 压缩嵌入重构。
- **影响**：`release/` 最新为 1.6.6，**不含以上任何一项**。已交付现场若运行 1.6.6，上述攻击面仍在。
- **置信度**：高（git diff + 追踪文档 + release 目录三方一致）。
- **处置**：见 remediation-plan.md P1。

### F2【中·已确认】初始口令清单文件在 git 版本库中
- **证据**：`git ls-files` 命中 `admin_initial_password.txt`（根目录）与 `01_系统源码/admin_initial_password.txt` 两处；工作区该文件仍有改动。`sign_config.json` / `dev_codesign.pfx` 已被 .gitignore 正确排除（对照良好）。
- **影响**：运行时 ACL 收紧 + 改密后删除（F1-4）只解决磁盘侧；**git 历史里仍留有初始口令**。任何拿到仓库的人可读到首部署口令（若现场尚未改密即被接管）。
- **置信度**：高（入库事实）；实际危害取决于现场是否已完成首次改密（未知，需现场确认）。
- **处置**：移出版本控制 + .gitignore + 评估历史清理与口令轮换。

### F3【中·已确认】两个测试对环境敏感，门禁结果跨机器不可复现
- **证据**：见 §2 两个失败。本机运行着生产形态服务（ntp_server.exe ×2，Services 会话）；客户端自测输出编码随控制台代码页变化。
- **影响**：与项目自己的「门禁自身有效性铁律」同源风险——全绿/非绿取决于环境而非代码，久了会侵蚀「见红才修」的纪律；编码断言在另一台机器上可能把真实失败掩盖成乱码巧合。
- **置信度**：高（两个根因均实证）。
- **处置**：preflight 用例对端口探测打桩（或走隔离端口）；客户端自测子进程强制 `PYTHONIOENCODING=utf-8`（或改断言数字计数）。验收 = 本机服务运行中也能全绿。

### F4【中·已确认】发版门禁不含 pytest/e2e，无 CI，测试执行靠人工纪律
- **证据**：`verify_delivery` 9 类校验（架构/版本资源/配置开关/客户端包/OTA 包/二进制新旧/前端同步/静态未定义名）均为静态机械检查，不调 pytest；仓库无 `.github/` 等 CI 配置；16 个 e2e 脚本独立手动运行。
- **影响**：「构建成功」≠「测试通过」。当前靠流程文档与自觉（追踪文档每轮记录 pytest 结果），与本项目「没有机械强制手段的规则等于没有规则」（架构设计规范 §0.1）的自设标准存在一处落差。
- **置信度**：高。
- **处置**：把「全量 pytest 通过」纳入 build_release 前置关卡（或发版清单强制签核项）。

### F5【低·已确认】大文件残留（可维护性债，已有守门缓解）
- **证据**：ntp_server.py 2485 行、web.py 1901 行（do_POST 单分发器约 1000 行）、dashboard.html 3536 行。
- **缓解**：路由显式登记 + 机械守门（test_route_auth）、check_js 前端语法门禁、静态未定义名扫描、域归属测试。
- **置信度**：高（规模事实）；风险等级低（守门在位）。
- **处置**：不紧急；dashboard.html 可沿用 parts 分部机制继续拆。

### F6【低·已确认事实 + 中置信推断】Holdover 漂移样本纯内存，进程重启后丢失
- **证据**：holdover.py:186 `_drift_samples = []`，全模块无持久化调用（grep 无 save/dump）。
- **推断**：服务崩溃/重启后（服务封装会自动拉起），漂移率估算从零开始，须重新积累 ≥2 个同步样本才能再进 holdover 外推——重启窗口内若上游恰好也断，时间质量无兜底。
- **置信度**：内存事实高；现场影响中（取决于重启频率与上游可用性，无运行数据）。
- **处置**：评估把漂移样本落盘（小 JSON/SQLite 均可），重启即恢复外推能力。

### F7【接受的设计约束·非缺陷】冗余 ≠ 高可用集群
- **证据**：架构设计规范 §0.2 明示：不做 VIP/ARP 漂移、fencing、quorum；提供协议层质量信号、上游见证防双主、监控告警。redundancy.py 1216 行 + 演练 e2e/测试在位。
- **结论**：对外表述必须停留在「双机互检 + 热备接管」，不得宣称 HA 集群。这是已拍板的边界，不是待修项。

## 4. 质量属性评估（证据支撑）

| 属性 | 评级 | 依据 |
|---|---|---|
| 可维护性 | **强** | 组合根+域拆分、别名守卫双向断言+反向验证（test_module_layout.py）、单一真源收敛（defaults/net/util_time/ini_util/ziputil/restart）各有机械护栏 |
| 安全性 | **强（但 F1/F2 未闭环）** | fail-closed 路由鉴权表（ntp_server.py:1617-1760）+ 登记守门；RBAC/CSRF/TOTP/TLS 默认/DPAPI/PBKDF2/非对称授权/审计链/防篡改；37+5 项整改闭环记录 |
| 可测试性 | **强** | 1500+ 测试、16 e2e、守门测试自带反向验证（守卫去掉必须红）；扣分项 F3/F4 |
| 可靠性/可用性 | **良** | holdover 外推、双机互检、单实例保护、优雅停机、服务/计划任务双方案、写库攒批+队列；扣分项 F6、F7 边界 |
| 可观测性 | **强** | /metrics /health /ready、SNMP 代理+Trap、syslog 转发、审计链校验、告警多通道、异常不再静默（M2/M12 整改） |
| 可交付性 | **强** | 9 类 fail-closed 发版门禁、32 位一致性、版本资源三处同读法、二进制新旧校验、交付清单 16 条目铁律 |

## 5. 未知项（需现场/后续验证）

- 现场已部署版本分布（是否已有 1.6.6 在跑、是否完成首次改密）——决定 F1/F2 的实际紧迫度。
- 重启频率与上游断链并发概率——决定 F6 是否值得做。
- e2e 16 脚本最近一次全量实跑时间（本次检查未实跑 e2e，仅核对了存在性与守门接线）。

## 6. 工件清单

| 文件 | 内容 |
|---|---|
| architecture-review.md | 本报告 |
| risk-map.dot | 风险→模块→质量属性关系图（Graphviz，rankdir=TB） |
| system-overview.dsl | C4 容器级结构视图（Structurizr DSL） |
| remediation-plan.md | 整改优先级与验收标准 |

> 维护说明：本报告是 2026-11-16 的快照。F1/F2 闭环后应更新 §3 状态；结构变化（域新增/删除）以 test_module_layout.py 的 DOMAIN_MODULES 为准。