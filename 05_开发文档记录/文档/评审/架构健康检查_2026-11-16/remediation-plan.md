# 整改优先级计划（2026-11-16 架构健康检查）

配套：architecture-review.md §3。每项含验收标准；owner 默认项目维护者（单人项目）。

## P1 —— 立即（发版闭环）

### P1-1 提交并发版安全修复批次（对应 F1）
- **动作**：把工作区 21 个文件的改动（5 项安全修复 + alarm 命名修复 + 前端 gzip 嵌入）按发版流程提交，发 1.6.7。
  - 先预写 `release/1.6.7/release_notes.txt`（列明 5 项安全修复，提示现场升级）。
  - 跑 `build_release.py patch`，9 类门禁全绿；exe 冒烟用 `taskkill /F /IM /T` 杀整棵树。
  - 前端 gzip 重构重点回归：`verify_frontend_sync` + `test_frontend_sync` + 面板实际打开（内容逐字节不变是设计目标，须实证）。
- **验收**：tag v1.6.7 指向发版提交；`verify_delivery` 对封版目录复检通过；面板登录/配置/下载/客户端 OTA 冒烟通过。
- **注意**：`admin_initial_password.txt` 的处置（P1-2）先于本次提交，避免把新口令再次入库。

### P1-2 初始口令清单移出版本库（对应 F2）
- **动作**：`git rm --cached admin_initial_password.txt 01_系统源码/admin_initial_password.txt`，两处加入 .gitignore；确认运行时生成路径不受影响（webauth 写清单逻辑）。
- **验收**：`git ls-files | grep admin_initial_password` 为空；全新部署仍能生成清单并首登强制改密；改密后清单被删除（既有回归测试通过）。
- **决策点（用户拍板）**：git 历史清理（filter-repo）是否执行——单人仓库、无远端共享时收益低风险低，可只轮换现场口令；若仓库曾外发则必须清理历史。

## P2 —— 本迭代内（门禁可信度）

### P2-1 消除两个环境敏感测试（对应 F3）
- **动作**：
  - `test_preflight_license_missing_is_warning_not_block`：对端口探测打桩（monkeypatch `net.is_port_listening` 或 instance 委托壳），使授权告警断言与真实端口状态解耦。
  - `test_client_heartbeat_mac.py:47`：子进程环境加 `PYTHONIOENCODING=utf-8`，或把断言改为匹配数字计数（不依赖中文文案编码）。
- **验收**：本机 ntp_server.exe 服务**保持运行**的状态下全量 pytest 全绿；反向验证——故意让客户端自测失败一项，该测试必须红。

### P2-2 把全量测试纳入发版机械关卡（对应 F4）
- **动作**：build_release.py 在打包前增加「pytest 全量通过」前置关卡（失败即不产出 zip，与既有 9 类同级 fail-closed）；或最低限度在发版清单加强制签核字段。e2e 至少把关键路径（route_auth / redundancy_drill / ntp_test）纳入。
- **验收**：注入一个必失败测试后跑构建，构建必须失败且无 zip 产出（反向验证，遵循门禁自身有效性铁律）。

## P3 —— 排期评估（非紧急）

### P3-1 Holdover 漂移样本持久化（对应 F6）
- **动作**：`_drift_samples` 落盘（SQLite 或 JSON），启动时恢复；注意时钟被外部改动后的样本有效性（与 tamper 域联动重锚）。
- **验收**：进程重启后上游全断场景，holdover 能立即用历史漂移率外推（新增回归测试）。
- **先决**：确认现场重启频率与上游断链并发概率，值得做再动手。

### P3-2 dashboard.html 继续分部（对应 F5）
- **动作**：沿用 frontend/parts @include 机制把 dashboard 按页签拆分；check_js 与前端同步门禁保持覆盖。
- **验收**：拆分后 `verify_frontend_sync` 逐字节一致；e2e_topo_graph 等面板行为测试全绿。

## 不做（已拍板边界）
- F7：不引入 VIP/fencing/quorum；对外表述维持「双机互检 + 热备接管」。