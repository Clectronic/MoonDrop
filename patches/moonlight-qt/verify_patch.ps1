[CmdletBinding()]
param([switch]$NativeCheck)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$UpstreamRepo = "https://github.com/moonlight-stream/moonlight-qt.git"
$UpstreamTag = "v6.2.0"
$UpstreamCommit = "de2467e433821664cdd2224aad8c89a625be1ad9"
$Patch = Join-Path $PSScriptRoot '0001-moondrop-sdl-dropfile-ipc.patch'
$TempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$Clone = Join-Path $TempRoot ("moondrop-ml-check-" + [guid]::NewGuid().ToString('N'))

function Invoke-CheckedGit {
    & git @args
    if ($LASTEXITCODE -ne 0) { throw "git $args failed ($LASTEXITCODE)" }
}

function Assert-Match([string]$Source, [string]$Pattern, [string]$Message) {
    if ($Source -cnotmatch $Pattern) { throw $Message }
}

try {
    Invoke-CheckedGit clone --depth 1 --branch $UpstreamTag -c core.autocrlf=false $UpstreamRepo $Clone
    $Head = Invoke-CheckedGit -C $Clone rev-parse HEAD
    if ($Head -ne $UpstreamCommit) { throw "Unexpected $UpstreamTag commit: $Head" }
    Invoke-CheckedGit -C $Clone apply --check --verbose --whitespace=error $Patch
    Invoke-CheckedGit -C $Clone apply --whitespace=error $Patch
    # Include new files in the unstaged diff, too.
    Invoke-CheckedGit -C $Clone add -N -- app/streaming/moondrop_ipc.cpp app/streaming/moondrop_ipc.h
    Invoke-CheckedGit -C $Clone diff --check
    Invoke-CheckedGit -C $Clone diff --stat

    $App = Join-Path $Clone 'app'
    $Project = Get-Content -Raw -LiteralPath (Join-Path $App 'app.pro')
    Assert-Match $Project '(?m)^QT\s*\+=.*\bnetwork\b' 'Qt Network missing'
    foreach ($Ext in 'cpp', 'h') {
        Assert-Match $Project "streaming/moondrop_ipc\.$Ext\b" "Missing qmake entry for .$Ext"
    }
    $Computer = Get-Content -Raw -LiteralPath (Join-Path $App 'backend/nvcomputer.h')
    $Address = Get-Content -Raw -LiteralPath (Join-Path $App 'backend/nvaddress.h')
    Assert-Match $Computer 'NvAddress\s+activeAddress;' 'NvComputer.activeAddress changed'
    Assert-Match $Computer 'QString\s+name;' 'NvComputer.name changed'
    Assert-Match $Address 'QString\s+address\(\)\s+const;' 'NvAddress::address() changed'

    # Check only added lines. Upstream already waits for SDL events and does unrelated I/O.
    $Diff = Invoke-CheckedGit -C $Clone diff --no-color -U0 -- app/streaming/session.cpp
    $Added = ($Diff | Where-Object { $_ -cmatch '^\+(?!\+\+)' } | ForEach-Object { $_.Substring(1) }) -join [Environment]::NewLine
    $Ipc = Get-Content -Raw -LiteralPath (Join-Path $App 'streaming/moondrop_ipc.cpp')
    $Dispatch = $Ipc.Substring($Ipc.IndexOf('void MoonDropIpc::dispatchDropAsync('))
    $Blocking = '\b(QFile\w*|QDir|QStandardPaths|Q\w*Socket|QNetwork\w*|QEventLoop|waitFor\w*|connectToHost|readCredentials|postDrop|fopen|open|read|write|connect|send|recv|sleep|join|SDL_Delay|SDL_Wait\w*)\b|ipc\.json'
    if ($Added -cmatch $Blocking -or $Dispatch -cmatch $Blocking) {
        throw "Potential blocking call in the SDL drop path: $($Matches[0])"
    }
    Assert-Match $Dispatch 'tryStart\(task\)' 'Expected non-queuing worker dispatch'
    Assert-Match $Dispatch 'setMaxThreadCount\(2\)' 'Worker limit missing'
    foreach ($Type in 'SDL_DROPFILE', 'SDL_DROPBEGIN', 'SDL_DROPCOMPLETE') {
        Assert-Match $Added "SDL_EventState\($Type,\s*SDL_ENABLE\)" "$Type is disabled"
    }
    foreach ($Type in 'SDL_DROPFILE', 'SDL_DROPTEXT') {
        $Case = [regex]::Match($Added, "(?s)case $Type\:(.*?)(?=break;|case |$)").Groups[1].Value
        Assert-Match $Case '(?m)^ {12}SDL_free\(event\.drop\.file\);' "$Type must free the SDL allocation unconditionally"
    }
    if ([regex]::Matches($Added, 'MoonDropIpc::dispatchDropAsync\(droppedPaths, activeHostHint\);').Count -ne 2) {
        throw 'Expected standalone and batched drop dispatch'
    }
    $Hint = [regex]::Match($Added, '(?s)const QString address = .*?const QString activeHostHint = .*?;').Value
    Assert-Match $Hint 'm_Computer->activeAddress\.address\(\)' 'Missing active address'
    Assert-Match $Hint 'address\.isEmpty\(\) \? m_Computer->name : address' 'Missing host fallback'

    if ($NativeCheck) {
        # Compile the actual hint expression and IPC implementation without Moonlight submodules.
        Push-Location -LiteralPath $Clone
        try {
            @"
#include "backend/nvaddress.h"
#include "streaming/moondrop_ipc.h"
struct Computer { NvAddress activeAddress; QString name; };
QString hint(const Computer* m_Computer) {
    $Hint
    return activeHostHint;
}
int main() {
    Computer pc{NvAddress(), "desktop"};
    if (hint(&pc) != pc.name) return 1;
    pc.activeAddress.setAddress(QStringLiteral("2001:db8::1"));
    return hint(&pc) == "2001:db8::1" ? 0 : 2;
}
"@ | Set-Content -LiteralPath check.cpp -Encoding ASCII
            $Sources = 'check.cpp', 'app/backend/nvaddress.cpp', 'app/streaming/moondrop_ipc.cpp'
            if ($env:OS -eq 'Windows_NT') {
                & cl.exe /nologo /std:c++17 /Zc:__cplusplus /permissive- /utf-8 /MD /EHsc /Iapp @Sources Qt6Network.lib Qt6Core.lib SDL2.lib
            } else {
                $Flags = pkg-config --cflags --libs Qt6Network Qt6Core sdl2
                if ($LASTEXITCODE) { throw 'Qt 6 and SDL2 development packages required' }
                $Flags = $Flags.Trim() -split '\s+'
                & c++ -std=c++17 -fPIC -Iapp @Sources @Flags -o check
            }
            if ($LASTEXITCODE) { throw 'Native compilation failed' }
            & ./check
            if ($LASTEXITCODE) { throw 'Host hint test failed' }
        } finally {
            Pop-Location
        }
    }
    Write-Host "MoonDrop patch verified on $UpstreamTag ($Head)."
} finally {
    if (Test-Path -LiteralPath $Clone) {
        $Resolved = (Resolve-Path -LiteralPath $Clone).ProviderPath
        if ($Resolved -ne $Clone -or (Split-Path -Leaf $Resolved) -notmatch '^moondrop-ml-check-[0-9a-f]{32}$') {
            throw "Unexpected cleanup path: $Resolved"
        }
        Remove-Item -LiteralPath $Resolved -Recurse -Force
    }
}
