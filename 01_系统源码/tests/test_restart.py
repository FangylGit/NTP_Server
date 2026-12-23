# -*- coding: utf-8 -*-
"""面板重启辅助 PowerShell 脚本生成器（build_restart_script）单元测试。

重点覆盖 v1.2.1 修复：
- 拉起新实例必须走 cmd /c start（Start-Process 会被连带终止）；
- 拉起后必须停留 3 秒并校验新进程，再去自删退出；
- 无参数时不得产生空参数串（历史 PS 解析失败 bug）；
- 三种运行模式（服务/计划任务/独立）各自的分支正确。
"""
import ntp_server as ns  # 导入被测模块
import adminops  # 域模块：符号已从主模块搬到这里


def test_restart_script_no_args_has_no_empty_argumentlist():
    """回归：无命令行参数时不得输出空参数串（旧 bug：PS 解析失败、重启链路中断）。"""
    script = adminops.build_restart_script(1234, "C:\\NTP_Server\\ntp_server.exe", [],
                                     "C:\\Windows\\Temp\\ntp_restart_1234.ps1", False, False)
    assert "-ArgumentList" not in script  # 无参数时不得出现旧式空开关
    assert 'cmd /c start "" /B' in script  # 必须走 cmd /c start 拉起（已验证写法）
    assert '"C:\\NTP_Server\\ntp_server.exe"' in script  # exe 路径以双引号包裹
    assert "$pidToWait = 1234" in script  # 等待旧进程退出
    assert "schtasks" not in script  # 非任务模式


def test_restart_script_uses_cmd_start_not_start_process():
    """核心修复：不得使用 Start-Process（实测其拉起的子进程会随 helper 退出被终止）。"""
    for task_mode in (False, True):
        script = adminops.build_restart_script(1, "C:\\x\\ntp_server.exe", [],
                                         "C:\\t\\r.ps1", False, task_mode)
        assert "Start-Process" not in script  # 任何非服务模式都不得使用 Start-Process


def test_restart_script_lingers_and_verifies_new_process():
    """核心修复：拉起必须重定向到真实文件（不可用 NUL）、停留校验并最多重试 3 次。"""
    script = adminops.build_restart_script(1, "C:\\x\\ntp_server.exe", [],
                                     "C:\\t\\r.ps1", False, False,
                                     log_path="D:\\NTP\\logs\\restart_helper.log")
    assert "> NUL" not in script  # PS 的 > NUL 句柄不可继承，会导致新实例崩
    assert '> "D:\\NTP\\logs\\restart_console.log" 2>&1' in script  # 重定向到真实文件
    assert "Get-Process -Name $procName" in script  # 校验新进程是否在运行
    assert "for ($i = 1; $i -le 3" in script  # 最多重试 3 次
    assert "Start-Sleep -Seconds 4" in script  # 每次拉起后停留
    assert "拉起结果" in script  # 结果写日志


def test_restart_script_uses_resident_batch_wrapper():
    """核心修复：新实例必须经常驻批处理拉起。

    PyInstaller onefile 启动器要求「父进程存活」，直接 `cmd /c start "<exe>"` 时
    其父进程 cmd 会立刻退出，exe 会报 Security validation failure 而拒绝启动。
    批处理里的 cmd.exe 会存活到新实例退出，正好满足该校验。
    """
    script = adminops.build_restart_script(1, "C:\\x\\ntp_server.exe", [],
                                     "C:\\t\\r.ps1", False, False)
    assert "$batLines = @(" in script  # 生成常驻批处理
    assert "-Encoding Default" in script  # 批处理按 ANSI 写入，cmd 才能正确读中文路径
    assert 'cmd /c start "" /B "C:\\t\\r.bat"' in script  # 启动的是批处理，不是 exe
    assert "del \"%~f0\"" in script  # 批处理自删


def test_restart_script_clears_pyinstaller_env():
    """核心修复：必须清空 PyInstaller 的 _PYI_* 状态变量。

    onefile 用 _PYI_PARENT_PROCESS_LEVEL / _PYI_APPLICATION_HOME_DIR 传递「父/子进程」状态。
    这两个变量若被 helper 链路继承给新实例，新实例会误判自己是子进程、转去校验父进程，
    报 Security validation failure 而拒绝启动（"点了重启再也起不来"的隐藏根因）。
    """
    script = adminops.build_restart_script(1, "C:\\x\\ntp_server.exe", [],
                                     "C:\\t\\r.ps1", False, False)
    assert "set _PYI_PARENT_PROCESS_LEVEL=" in script
    assert "set _PYI_APPLICATION_HOME_DIR=" in script


def test_restart_script_with_args_quotes_them():
    """有命令行参数时应各自加双引号透传给 cmd /c start。"""
    script = adminops.build_restart_script(1, "C:\\x\\ntp_server.exe", ["--test", "--port 123"],
                                     "C:\\t\\r.ps1", False, False)
    assert '"--test" "--port 123"' in script


def test_restart_script_service_mode_uses_scm():
    """SCM 服务模式：用 Stop-Service/Start-Service 重启，不直接拉起进程。"""
    script = adminops.build_restart_script(1, "C:\\x\\ntp_service.exe", [],
                                     "C:\\t\\r.ps1", True, False)
    assert "Stop-Service -Name 'WinNTPServer'" in script
    assert "Start-Service -Name 'WinNTPServer'" in script
    assert "Start-Process" not in script  # 服务模式不直接拉进程
    assert "cmd /c start" not in script  # 服务模式不走命令行拉起
    assert "Get-Process" not in script  # 服务模式无需等待 PID（SCM 管理生命周期）


def test_restart_script_task_mode_uses_schtasks_with_fallback():
    """计划任务模式：优先 schtasks /run，并保留 cmd /c start 回退。"""
    script = adminops.build_restart_script(1, "C:\\x\\ntp_server.exe", [],
                                     "C:\\t\\r.ps1", False, True)
    assert 'schtasks /run /tn "LAN_NTP_Server"' in script
    assert 'cmd /c start "" /B' in script  # 任务计划未拉起时的回退
    assert "Start-Process" not in script  # 任务模式不直接 Start-Process


def test_restart_script_escapes_single_quotes():
    """路径/参数中的单引号必须转义为两个单引号，防止 PS 语法错误。"""
    script = adminops.build_restart_script(1, "C:\\it's here\\ntp_server.exe", ["a'b"],
                                     "C:\\t\\r.ps1", False, False)
    assert "C:\\it''s here\\ntp_server.exe" in script
    assert '"a\'\'b"' in script  # 参数加双引号透传，单引号在 PS 层被转义为两个


def test_restart_script_self_cleanup():
    """脚本末尾应自删除，避免临时目录残留。"""
    script = adminops.build_restart_script(1, "C:\\x\\ntp_server.exe", [],
                                     "C:\\t\\r.ps1", False, False)
    assert "Remove-Item -Path 'C:\\t\\r.ps1'" in script


def test_restart_script_uses_working_directory():
    """独立模式必须锁定新实例工作目录（经批处理 cd /d），避免配置读不到。"""
    script = adminops.build_restart_script(1, "D:\\NTP\\ntp_server.exe", [],
                                     "C:\\t\\r.ps1", False, False,
                                     work_dir="D:\\NTP")
    assert 'cd /d "D:\\NTP"' in script  # 批处理内切换工作目录（不用 start /D，后者会让 cmd 卡死）


def test_restart_script_writes_progress_log():
    """helper 必须写入进度日志（现场排障唯一抓手）。"""
    script = adminops.build_restart_script(1, "D:\\NTP\\ntp_server.exe", [],
                                     "C:\\t\\r.ps1", False, False,
                                     work_dir="D:\\NTP", log_path="D:\\NTP\\logs\\restart_helper.log")
    assert "Out-File -FilePath 'D:\\NTP\\logs\\restart_helper.log'" in script
    assert "helper 启动" in script
    assert "旧进程已退出" in script


def test_restart_script_log_first_line_truncates():
    """首行日志不得带 -Append（否则日志无限增长）。"""
    script = adminops.build_restart_script(1, "D:\\NTP\\ntp_server.exe", [],
                                     "C:\\t\\r.ps1", False, False,
                                     log_path="C:\\t\\r.log")
    first_line = script.splitlines()[0]
    assert "Out-File" in first_line and "-Append" not in first_line


def test_resolve_self_exe_returns_existing_abs_path():
    """resolve_self_exe 在非打包态应返回存在的绝对路径（供引擎自重启使用）。"""
    import os
    p = adminops.resolve_self_exe()
    assert os.path.isabs(p)
    assert os.path.isfile(p)
