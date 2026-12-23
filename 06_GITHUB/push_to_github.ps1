# ============================================================
# NTP_Server 一键推送 GitHub 脚本（Windows PowerShell）
#
# 用法：
#   .\06_GITHUB\push_to_github.ps1 -RemoteUrl "https://github.com/<用户名>/NTP_Server.git"
#   .\06_GITHUB\push_to_github.ps1 -RemoteUrl "..." -Message "chore: 首次导入" -Branch main
#
# 说明：
#   · 仅执行 git init（如未初始化）、add、commit、remote、push，不会删除任何文件；
#   · 推送前会打印敏感文件检查结果，若发现 license_tool.py 等会要求 -Force 才继续；
#   · 需先安装 Git for Windows（本开发机当前未安装 git，脚本未实跑）。
# ============================================================
param(
    [Parameter(Mandatory = $true)]
    [string]$RemoteUrl,
    [string]$Branch = "main",
    [string]$Message = "chore: 导入 NTP_Server 2.0.1 源码与文档",
    [switch]$Force
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Write-Host "[错误] 未找到 git 命令，请先安装 Git for Windows 并重开 PowerShell。" -ForegroundColor Red
    exit 1
}

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
Write-Host "[1/5] 工作区：$Root"

# 未初始化则初始化
git rev-parse --is-inside-work-tree *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[2/5] 初始化仓库"
    git init
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} else {
    Write-Host "[2/5] 已存在 git 仓库"
}

# 敏感文件检查
Write-Host "[3/5] 敏感文件检查（以下文件不应出现在提交中）"
$risk = git status --short | Select-String -Pattern "license_signing_key|pfx|sign_config|license_data|_super_admin_local|admin_initial_password|\.db$|\.exe$|\.zip$"
if ($risk) {
    $risk | ForEach-Object { Write-Host "  ! $($_.Line.Trim())" -ForegroundColor Yellow }
    if (-not $Force) {
        Write-Host "[停止] 检测到敏感文件。请确认仓库为 Private，或先处理这些文件；确认无误可加 -Force 参数重跑。" -ForegroundColor Red
        exit 1
    }
} else {
    Write-Host "  OK：未发现可疑敏感文件"
}

Write-Host "[4/5] 添加并提交"
git add .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
git diff --cached --quiet
if ($LASTEXITCODE -eq 0) {
    Write-Host "  没有新的改动可提交"
} else {
    git commit -m $Message
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "[5/5] 绑定远程并推送"
git branch -M $Branch
$existing = git remote
if ($existing -contains "origin") {
    git remote set-url origin $RemoteUrl
} else {
    git remote add origin $RemoteUrl
}
git push -u origin $Branch
if ($LASTEXITCODE -ne 0) {
    Write-Host "[失败] 推送失败，请检查网络/远程地址/登录凭据。" -ForegroundColor Red
    exit $LASTEXITCODE
}
Write-Host "[完成] 已推送到 $RemoteUrl ($Branch)" -ForegroundColor Green
