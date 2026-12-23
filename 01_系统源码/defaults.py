# -*- coding: utf-8 -*-
"""端口与开关的出厂默认值——ntp_server.DEFAULTS 与安装器 install_service 的唯一真相源。

历史事故（整改报告 M3）：安装器里把 NTP/HTTP/Modbus 端口与开关各写一份字面量默认值，
和 ntp_server.DEFAULTS 重复；改一处漏改另一处，就会出现"防火墙规则允许了 18080、
程序实际监听 8080"这类现场对不上的问题。

把这几项抽到本模块后：
  - 安装器 install_service.read_config_ports() 从这里取值；
  - 主程序 ntp_server.DEFAULTS 也从这里取值；
  - build_release.verify_config_switches 会比对交付 config.ini 与这里的默认值，从源头杜绝漂移。

注意：本模块是纯数据，**不 import ntp_server**，故可安全被安装器与构建脚本直接引用。
"""


# 端口/开关出厂默认。新增可调端口或开关时，只在此处登记一处即可。
PORT_DEFAULTS = {
    "ntp_port": 123,          # NTP 服务监听端口（RFC 5905 标准，需管理员权限绑定）
    "http_port": 18080,       # Web 监控面板端口
    "modbus_enabled": False,  # 是否启用 Modbus TCP 时间转发服务（默认关闭）
    "modbus_port": 5020,      # Modbus TCP 监听端口（避开特权端口，无需管理员即可监听）
    "modbus_unit_id": 1,      # 从站地址（Unit ID，报文中的单元标识；Modbus 约定默认 1）
    "modbus_base_addr": 0,    # 保持寄存器起始地址（40001 对应偏移 0）
}
