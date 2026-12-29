[CmdletBinding()]
param(
    [string] $Source = 'F:\moondrop-build-cache\easytier-src'
)
$ErrorActionPreference = 'Stop'
$baseline = '2d5d1c9ee8538dbed4e3111f4f19e73a279a7d3c'
$expectedTree = 'bdcad2484c61f7ca796c66e1e0f4b6bbe43a31b9'
$patch = Join-Path $PSScriptRoot '0001-moondrop-mesh-v2.7.2.patch'
$sha256 = '118CF1A6204EA6EC69C80433B1432A6C1CEF6024365DF7865CFEF3121522BF25'
$cache = 'F:\moondrop-build-cache\tmp-mesh'
if (!(Test-Path -LiteralPath $cache -PathType Container)) { throw '请先创建 F 盘隔离缓存目录 tmp-mesh。' }
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $patch).Hash -ne $sha256) { throw '补丁 SHA-256 不匹配。' }
$Source = (Resolve-Path -LiteralPath $Source).ProviderPath
if (!$Source.StartsWith('F:\moondrop-build-cache\', [StringComparison]::OrdinalIgnoreCase)) {
    throw '仅允许修改 F 盘构建缓存中的源码副本。'
}
if ($env:GIT_INDEX_FILE -or $env:GIT_WORK_TREE -or $env:GIT_DIR) { throw '请在未重定向 Git 工作树和索引的进程中运行。' }

function Invoke-MeshGit {
    & git -c core.autocrlf=false -C $Source @args
    if ($LASTEXITCODE -ne 0) { throw "Git 操作失败，退出码 $LASTEXITCODE。" }
}
$root = (Invoke-MeshGit rev-parse --show-toplevel).Replace('/', '\')
if ($root -ne $Source -or (Invoke-MeshGit rev-parse HEAD) -ne $baseline) {
    throw '源码目录或基线提交不正确。'
}
if (Invoke-MeshGit ls-files --others --exclude-standard) { throw '源码目录包含未跟踪文件。' }
Invoke-MeshGit diff --cached --quiet HEAD --
$index = Join-Path $cache ("mesh-verify-" + [guid]::NewGuid().ToString('N') + '.index')
try {
    # 用临时索引计算目标树，保留调用者的 Git 索引。
    $env:GIT_INDEX_FILE = $index
    Invoke-MeshGit read-tree HEAD
    Invoke-MeshGit apply --cached --check --whitespace=error $patch
    Invoke-MeshGit apply --cached --whitespace=error $patch
    if ((Invoke-MeshGit write-tree) -ne $expectedTree) { throw '目标树与已验证版本不符。' }
}
finally {
    $env:GIT_INDEX_FILE = $null
    if (Test-Path -LiteralPath $index) { Remove-Item -LiteralPath $index }
}
& git -c core.autocrlf=false -C $Source diff --quiet $expectedTree --
if ($LASTEXITCODE -eq 0) {
    Write-Output "已校验补丁，目标树 $expectedTree。"
    return
}
if ($LASTEXITCODE -ne 1) { throw '无法核对当前源码树。' }
# 除完整目标树外，只接受干净基线。禁止覆盖本地修改。
Invoke-MeshGit diff --quiet HEAD --
Invoke-MeshGit apply --check --whitespace=error $patch
Invoke-MeshGit apply --whitespace=error $patch
Invoke-MeshGit diff --quiet $expectedTree --
Write-Output "已应用并校验补丁，目标树 $expectedTree。"
