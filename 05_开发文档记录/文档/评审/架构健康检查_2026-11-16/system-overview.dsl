// NTP_Server C4 容器级结构视图（现状，2026-11-16）
// 产出：system-modeler + c4model。证据：架构设计规范.md §1、代码 import 图、build_release.py 交付清单。
// 注：域模块不是独立服务，全部在 ntp_server.exe 单进程内（此处按 C4 容器粒度只画可部署单元）。
workspace "NTP_Server" "工业 NTP 授时服务器 + Web 监控面板（单进程 Python，PyInstaller onefile，统一 32 位）" {

  model {
    ops = person "现场运维/管理员" "浏览器访问 Web 面板（HTTPS 18080，RBAC + TOTP）"
    terminal = person "工业终端/设备" "NTP 校时请求方（UDP 123，可选对称密钥/ACL）"

    ntpSystem = softwareSystem "NTP_Server" "局域网授时与时间管理平台" {
      serverExe = container "ntp_server.exe" "主服务：组合根 ntp_server.py + 21 域模块（授时/转发/数据/面板/保障/冗余），内嵌前端" "Python 3.14-32 / PyInstaller onefile"
      serviceExe = container "ntp_service.exe" "Windows 服务封装（方案 B，开机触发）" "pywin32"
      installerExe = container "install_service.exe" "计划任务安装器（方案 A，登录触发）" "Python"
      clientExe = container "NTPClient.exe" "配套授时客户端 v1.3.2：心跳自报 MAC / OTA / 托盘" "独立版本轴"
      licenseTool = container "license_tool.exe" "授权工具：非对称签发 .lic（不进客户端交付包）" "Python + cryptography"
      db = container "SQLite 数据库" "偏移历史/同步审计/请求日志/客户端台账/用户与令牌；storage 域唯一所有者，后台攒批 flush" "单文件"
    }

    upstreamNtp = softwareSystem "上游 NTP 时钟源" "每行一个源，并行采样滤波；全断时进 holdover 外推" "external"
    refclockSrc = softwareSystem "GPS/北斗参考源" "NMEA 串口，Stratum-1 直接授时（可选）" "external"
    plc = softwareSystem "PLC / SCADA" "Modbus TCP 功能码 03 读时间寄存器（默认关闭，端口 5020）" "external"
    nms = softwareSystem "网管系统" "SNMP 只读代理 + Trap 告警上报" "external"
    syslogCollector = softwareSystem "Syslog 收集端" "日志集中留存（可选转发）" "external"
    notifyChannels = softwareSystem "告警/报表通道" "邮件 / Webhook / 企微 / 钉钉" "external"
    peerServer = softwareSystem "对端 NTP 服务器" "双机互检 + 热备接管（无 VIP/fencing/quorum，非 HA 集群）" "external"

    ops -> ntpSystem "管理面板 HTTPS"
    terminal -> serverExe "NTP UDP 123"
    serverExe -> upstreamNtp "NTP 采样（sync_loop）"
    serverExe -> refclockSrc "串口 NMEA（可选）"
    serverExe -> db "读写（storage 域）"
    serverExe -> plc "Modbus TCP 时间转发"
    serverExe -> nms "SNMP 响应 / Trap"
    serverExe -> syslogCollector "Syslog 转发"
    serverExe -> notifyChannels "告警 / 定时报表"
    serverExe -> peerServer "冗余互检（redundancy 域）"
    clientExe -> serverExe "心跳(PSK)/配置拉取/OTA（HTTP）"
    serviceExe -> serverExe "拉起/监控"
    installerExe -> serverExe "计划任务拉起"
    licenseTool -> serverExe ".lic 激活（非对称签名校验）"
  }

  views {
    systemContext ntpSystem "Context" "系统上下文：谁在用、与谁集成" {
      include *
      autoLayout
    }
    container ntpSystem "Containers" "可部署单元（全部 32 位 exe + 单文件 SQLite）" {
      include *
      autoLayout
    }
    theme default
  }
}