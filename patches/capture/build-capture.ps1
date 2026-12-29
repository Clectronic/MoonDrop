#requires -Version 5.1
# Run in a dedicated powershell.exe process. No service, installer or remote execution.
[CmdletBinding()]
param([string]$Rustc="$env:USERPROFILE\.rustup\toolchains\stable-x86_64-pc-windows-msvc\bin\rustc.exe")
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$B='F:\moondrop-build-cache'
if (!(Test-Path -LiteralPath $B -PathType Container)) { throw 'F: cache root missing' }
if ([IO.DriveInfo]::new('F').AvailableFreeSpace -lt 20GB) {throw 'Insufficient F: cache space'}
foreach ($path in @($B,"$B\msys64","$B\apollo-src","$B\tmp-capture","$B\build","$B\build\capture",
    "$B\build\capture\x64-Release","$B\stage","$B\stage\capture","$B\deps","$B\deps\branding")){
    if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)){
        throw "Unexpected redirect $path"
    }
}
$before=[IO.DriveInfo]::new('C').AvailableFreeSpace
$pythonPath=(Get-Command python.exe).Source
$P=$PSScriptRoot
$T="$B\tmp-capture"
$S="$B\apollo-src"
$M="$B\msys64"
$O="$B\build\capture\x64-Release"
$D="$B\stage\capture"
$V='0cd32abaaa141d262477d039ac447b38fe99c394'
$env:MSYSTEM='UCRT64'
$env:CHERE_INVOKING='1'
$env:MSYS2_PATH_TYPE='strict'
$env:GIT_CONFIG_NOSYSTEM='1'
$env:GIT_CONFIG_GLOBAL='NUL'
$env:GIT_TERMINAL_PROMPT='0'
$env:HOME="$T\home"
$env:PYTHONDONTWRITEBYTECODE='1'
$env:MSYS2_ARG_CONV_EXCL=''
$env:CARGO_INCREMENTAL='0'
$env:VCPKG_DISABLE_METRICS='1'
$env:CARGO_NET_GIT_FETCH_WITH_CLI='true'
$env:PROTOC="$B\deps\protoc\bin\protoc.exe"
$env:PROTOC_INCLUDE="$B\deps\protoc\include"
foreach($k in 'TEMP','TMP','TMPDIR','CARGO_HOME','CARGO_TARGET_DIR','VCPKG_ROOT','VCPKG_DOWNLOADS','VCPKG_DEFAULT_BINARY_CACHE','npm_config_cache','XDG_CACHE_HOME','XDG_CONFIG_HOME','XDG_DATA_HOME','SCCACHE_DIR','PIP_CACHE_DIR','NUGET_PACKAGES','LOCALAPPDATA','APPDATA','USERPROFILE','GNUPGHOME','CMAKE_INSTALL_PREFIX'){
    $directory=if($k -in 'TEMP','TMP','TMPDIR'){$T}elseif($k -eq 'CMAKE_INSTALL_PREFIX'){$D}else{"$T\$k"}
    [void][IO.Directory]::CreateDirectory($directory)
    [Environment]::SetEnvironmentVariable($k,$directory,'Process')
}
$utf8=[Text.UTF8Encoding]::new($false)
Set-Location -LiteralPath $T

[void][IO.Directory]::CreateDirectory("$B\deps\branding")
[void][IO.Directory]::CreateDirectory("$T\home")

function Invoke-GitStrict {
    & git.exe -c http.sslBackend=schannel -c http.version=HTTP/1.1 -c core.autocrlf=false @args
    if ($LASTEXITCODE) {throw "git $LASTEXITCODE $args"}
}

function Get-LockedArtifact([string]$target,[string]$sha,[string[]]$urls) {
    if (!(Test-Path -LiteralPath $target)) {
        foreach ($url in $urls) {
            & "$env:SystemRoot\System32\curl.exe" -fLsS --retry 2 --connect-timeout 20 --max-time 600 -o "$target.part" $url
            if ($LASTEXITCODE) {continue}
            if ((Get-FileHash -LiteralPath "$target.part").Hash -ne $sha) {throw "Digest mismatch $url"}
            Move-Item -LiteralPath "$target.part" -Destination $target
            break
        }
    }
    if ((Get-FileHash -LiteralPath $target).Hash -ne $sha) {throw "Missing or modified artifact $target"}
}

function Invoke-UcrtScript([string]$body) {
    $start = @'
set -euo pipefail
B=/f/moondrop-build-cache
T=$B/tmp-capture
export HOME="$T/home" TMP="$T" TEMP="$T" TMPDIR="$T" GIT_CONFIG_GLOBAL=/dev/null
cd "$T"
[[ "$MSYSTEM" == UCRT64 ]]
'@
    $oldPath=$env:PATH
    $oldGpg=$env:GNUPGHOME
    try {
        # Skip first-login creation of a profile outside this track's writable roots.
        $env:HOME="$T\home"
        $env:GNUPGHOME='/etc/pacman.d/gnupg'
        $env:PATH="$M\usr\bin;$env:SystemRoot\System32;$env:SystemRoot"
        [IO.File]::WriteAllText("$T\capture.sh",(($start+[char]10+$body+[char]10).Replace([string][char]13,'')),$utf8)
        & "$M\usr\bin\bash.exe" -l '/f/moondrop-build-cache/tmp-capture/capture.sh'
        if ($LASTEXITCODE) {throw "UCRT64 $LASTEXITCODE"}
    } finally {
        $env:PATH=$oldPath
        $env:GNUPGHOME=$oldGpg
        $env:HOME="$T\home"
    }
}

$base='msys2-base-x86_64-20261216.tar.xz'
Get-LockedArtifact "$T\$base" '4fc0648206189b7a97146dcd52ab305e26f64475910d7933f2e905d3d5c2b702' @(
    "https://github.com/msys2/msys2-installer/releases/download/2026-12-16/$base",
    "https://repo.msys2.org/distrib/x86_64/$base")
if (!(Test-Path -LiteralPath $M)) {
    tar.exe -xf "$T\$base" -C $B
    if ($LASTEXITCODE) {throw 'base extract'}
}
# Replay the signed update transaction. Never move the lock to a rolling mirror's current versions.
$cache="$M\var\cache\pacman\pkg"
$names=@()
foreach ($line in (Get-Content -LiteralPath "$P\ucrt64-cache.sha256" -Encoding UTF8)) {
    if ($line -notmatch '^([0-9a-f]{64})  ([a-zA-Z0-9._+~-]+\.pkg\.tar\.zst(?:\.sig)?)$') {throw "Invalid cache row $line"}
    $sha=$Matches[1]
    $file=$Matches[2]
    $repo=if($file.StartsWith('mingw-w64-ucrt-')){'mingw/ucrt64'}else{'msys/x86_64'}
    Get-LockedArtifact "$cache\$file" $sha @("https://mirrors.tuna.tsinghua.edu.cn/msys2/$repo/$file","https://repo.msys2.org/$repo/$file")
    if($file.EndsWith('.zst')){$names+=$file}
}
[IO.File]::WriteAllText("$T\package-list",(($names -join [char]10)+[char]10),$utf8)
$pacConf = @'
[options]
Architecture = auto
CheckSpace
SigLevel = Required
LocalFileSigLevel = Required
[msys]
Server = https://repo.msys2.org/msys/$arch/
[ucrt64]
Server = https://repo.msys2.org/mingw/$repo/
'@
[IO.File]::WriteAllText("$T\capture-pacman.conf",$pacConf.Replace([string][char]13,''),$utf8)
Copy-Item -LiteralPath "$P\ucrt64-packages.lock.txt" -Destination "$T\expected-packages.txt"
Invoke-UcrtScript @'
if [[ ! -f /etc/pacman.d/gnupg/trustdb.gpg ]]; then
  pacman-key --init
  pacman-key --populate msys2
fi
tr -d '\r' < expected-packages.txt > expected.lock
pacman --config "$T/capture-pacman.conf" -Q > installed.lock
if [[ "$(sha256sum < expected.lock)" != "$(sha256sum < installed.lock)" ]]; then
  cd /var/cache/pacman/pkg
  pacman --config "$T/capture-pacman.conf" -U --needed --noconfirm $(cat "$T/package-list")
  cd "$T"
fi
pacman --config "$T/capture-pacman.conf" -Q > installed.lock
if [[ "$(sha256sum < expected.lock)" != "$(sha256sum < installed.lock)" ]]; then
  git diff --no-index -- expected.lock installed.lock || true
  exit 1
fi
'@

if (!(Test-Path -LiteralPath $S)) {
    Invoke-GitStrict clone --no-checkout --depth=1 --branch v0.4.6 https://github.com/ClassicOldSong/Apollo.git $S
    Invoke-GitStrict -C $S checkout --detach $V
    Invoke-GitStrict -C $S submodule init
    $lib="$S\third-party\build-deps"
    Invoke-GitStrict -C $lib init
    Invoke-GitStrict -C $lib remote add origin https://github.com/LizardByte/build-deps.git
    Invoke-GitStrict -C $lib fetch --depth=1 origin cf5dffaf4c62a5e5e2949c37b642cfc5ad962b98
    Invoke-GitStrict -C $lib checkout --detach FETCH_HEAD
    Invoke-GitStrict -C $S submodule update --init --recursive --depth 1 --jobs 4
}
if ((Invoke-GitStrict -C $S rev-parse HEAD) -ne $V) {throw 'Unexpected baseline'}
$mods=Invoke-GitStrict -C $S submodule status --recursive
if (!$mods -or ($mods -match '^[^ ]')) {throw 'Submodule mismatch'}
$links=$mods|ForEach-Object {($_.Trim() -split ' ')[0..1] -join ' '}
if (Compare-Object (Get-Content -LiteralPath "$P\submodules.lock.txt") $links) {throw 'Submodule tree differs'}
Invoke-GitStrict -C $S submodule foreach --quiet --recursive 'git diff --quiet HEAD'
$paths=@(Get-ChildItem -LiteralPath $P -Filter '*.patch'|Sort-Object Name|ForEach-Object FullName)
if($paths.Count -ne 3){throw 'Expected three patches'}
if (!(Invoke-GitStrict -C $S diff --name-only HEAD)) {
    Invoke-GitStrict -C $S apply --check --whitespace=error-all $paths
    Invoke-GitStrict -C $S apply --whitespace=error-all $paths
}
# Compare every tracked file with a separately patched index at the locked revision.
$env:GIT_INDEX_FILE="$T\expected-$PID.index"
try {
    Invoke-GitStrict -C $S read-tree $V
    Invoke-GitStrict -C $S apply --cached --check --whitespace=error-all $paths
    Invoke-GitStrict -C $S apply --cached --whitespace=error-all $paths
    Invoke-GitStrict -C $S diff --exit-code --quiet
} finally {
    Remove-Item Env:GIT_INDEX_FILE -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath "$T\expected-$PID.index" -ErrorAction SilentlyContinue
}
if (Invoke-GitStrict -C $S ls-files --others --exclude-standard) {throw 'Unexpected untracked inputs'}

$boost='boost-1.88.0-cmake.tar.xz'
Get-LockedArtifact "$T\$boost" 'f48b48390380cfb94a629872346e3a81370dc498896f16019ade727ab72eb1ec' @(
    "https://github.com/boostorg/boost/releases/download/boost-1.88.0/$boost")
$boostRoot="$B\build\capture\boost"
if (!(Test-Path -LiteralPath "$boostRoot\CMakeLists.txt")) {
    [void][IO.Directory]::CreateDirectory($boostRoot)
    tar.exe -xf "$T\$boost" --strip-components 1 -C $boostRoot
    if ($LASTEXITCODE) {throw 'boost extract'}
}

# Reuse the UI's four DIB entries directly. Do not run Cargo or the UI build.
$r=Join-Path $P '..\..\crates\moondrop-ui\build.rs'
$code=[IO.File]::ReadAllText($r)
if($code -notmatch '(?m)^const ICON_SIZES:.*;' -or !$code.Contains('fn lerp_rgb(')){throw 'UI icon source has changed'}
$icon=$Matches[0]+"`n"+$code.Substring($code.IndexOf('fn lerp_rgb('))+'fn main(){std::fs::write(std::env::args().nth(1).unwrap(),build_moondrop_ico(&ICON_SIZES)).unwrap();}'
[IO.File]::WriteAllText("$T\icon.rs",$icon,$utf8)
$rust=$Rustc
& $rust --edition=2021 "$T\icon.rs" -o "$T\icon.exe"
if($LASTEXITCODE){throw 'rustc'}
& "$T\icon.exe" "$B\deps\branding\MoonDrop.ico"
if($LASTEXITCODE){throw 'icon'}
Get-FileHash "$B\deps\branding\MoonDrop.ico"
if ((Get-FileHash "$B\deps\branding\MoonDrop.ico").Hash -ne '9815c0033d3cc9d455f35145b857e97a7e19cd36c7e781ae0a6f38e7b61fe9b3') {throw 'Unexpected UI icon'}

Invoke-UcrtScript @'
O=$B/build/capture/x64-Release
S=$B/apollo-src
for tool in gcc g++ ninja cmake windres pkg-config; do
  location=$(which "$tool")
  echo "$tool $location"
  [[ "$location" == /ucrt64/bin/* ]]
done
test -f "$(gcc -print-file-name=libssp.a)"
test -f /ucrt64/lib/libMinHook.a
pkg-config --static --libs openssl opus libcurl miniupnpc
for lib in avcodec avutil cbs swscale hdr10plus SvtAv1Enc x264 x265; do
 test -f "$S/third-party/build-deps/dist/Windows-AMD64/lib/lib$lib.a"
done
# CMake 4.5 validates TREE boundaries even for Ninja. Include locale.hpp.
sed -i 's@/include/boost/locale" PREFIX "headers"@/include/boost" PREFIX "headers"@' "$B/build/capture/boost/libs/locale/CMakeLists.txt"
cd "$S"
cmake -S "$S" -B "$O" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
  -DCMAKE_C_COMPILER=gcc -DCMAKE_CXX_COMPILER=g++ -DCMAKE_RC_COMPILER=windres \
  -DBUILD_TESTS=OFF -DBUILD_DOCS=OFF -DBUILD_WERROR=OFF \
  -DSUNSHINE_ENABLE_TRAY=OFF -DSUNSHINE_CONFIGURE_ONLY=OFF \
  -DSUNSHINE_PUBLISHER_NAME=MoonDrop -DSUNSHINE_ASSETS_DIR=assets \
  -DPROJECT_ICON_PATH=F:/moondrop-build-cache/deps/branding/MoonDrop.ico \
  -DFETCHCONTENT_SOURCE_DIR_BOOST=F:/moondrop-build-cache/build/capture/boost \
  -DFETCHCONTENT_BASE_DIR=F:/moondrop-build-cache/build/capture/third-party \
  -DCMAKE_INSTALL_PREFIX=F:/moondrop-build-cache/stage/capture \
  -DCMAKE_CXX_FLAGS_RELEASE="-O2 -DNDEBUG" -DBOOST_USE_STATIC=ON -DBOOST_LOCALE_ENABLE_ICONV=OFF -DBOOST_LOCALE_ENABLE_ICU=OFF \
  -DCMAKE_EXPORT_NO_PACKAGE_REGISTRY=ON -DCMAKE_FIND_USE_PACKAGE_REGISTRY=OFF
cmake --build "$O" --target sunshine --parallel 4
'@

# Only Windows OS imports are expected at this revision.
$exe="$O\moondrop-capture.exe"
$dump=(Get-ChildItem -Path 'C:\Program Files*\Microsoft Visual Studio\*\*\VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe'|Sort-Object FullName -Descending|Select-Object -First 1).FullName
if(!$dump){throw 'dumpbin not found'}
$deps = & $dump /nologo /dependents $exe
if($LASTEXITCODE){throw 'dumpbin'}
$imports=@($deps|ForEach-Object {if($_ -match '^\s+([\w.-]+\.dll)\s*$'){$Matches[1]}})
if(!$imports.Count){throw 'empty imports'}
foreach($lib in $imports){
  if($lib -notmatch '^api-ms-win-' -and !(Test-Path -LiteralPath "$env:SystemRoot\System32\$lib" -PathType Leaf)){throw "Unexpected runtime $lib"}
}
[IO.File]::WriteAllLines("$T\dumpbin.txt",[string[]]$deps,$utf8)
$assets="$S\src_assets\windows\assets"
[void][IO.Directory]::CreateDirectory("$D\assets\shaders\directx\include")
Copy-Item -LiteralPath $exe -Destination $D
Copy-Item -LiteralPath "$assets\apps.json" -Destination "$D\assets"
$shaders=Get-ChildItem -LiteralPath "$assets\shaders\directx" -File -Recurse -Filter '*.hlsl'
if($shaders.Count -ne 34){throw 'Shader inventory'}
foreach($shader in $shaders){$dest=$shader.FullName.Substring($assets.Length);Copy-Item -LiteralPath $shader.FullName -Destination "$D\assets$dest"}
$expected=@('moondrop-capture.exe','assets\apps.json','assets','assets\shaders','assets\shaders\directx','assets\shaders\directx\include')+@($shaders|ForEach-Object {'assets'+$_.FullName.Substring($assets.Length)})
$actual=@(Get-ChildItem -LiteralPath $D -Recurse -Force|ForEach-Object {if($_.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link'};$_.FullName.Substring($D.Length+1)})
if(Compare-Object $expected $actual -CaseSensitive){throw 'Unexpected stage contents'}
$staged="$D\moondrop-capture.exe"
$v=[Diagnostics.FileVersionInfo]::GetVersionInfo($staged)
if ($v.ProductName -cne 'MoonDrop' -or $v.CompanyName -cne 'MoonDrop' -or $v.OriginalFilename -cne 'moondrop-capture.exe' -or $v.InternalName -cne 'moondrop-capture' -or $v.FileDescription -cne 'MoonDrop 捕获引擎' -or $v.ProductVersion -cne '3.0.0.0' -or $v.FileVersion -cne '3.0.0.0' -or "$($v.FileMajorPart).$($v.FileMinorPart).$($v.FileBuildPart).$($v.FilePrivatePart)" -ne '3.0.0.0' -or "$($v.ProductMajorPart).$($v.ProductMinorPart).$($v.ProductBuildPart).$($v.ProductPrivatePart)" -ne '3.0.0.0'){throw 'version resource'}
if((Get-FileHash $staged).Hash -ne (Get-FileHash $exe).Hash){throw 'stage mismatch'}
$v|Select-Object ProductName,CompanyName,FileDescription,OriginalFilename,InternalName,FileVersion,ProductVersion|Format-List
Get-FileHash $staged
"Imports $($imports.Count), packaged DLLs 0"
& $pythonPath -B -X utf8 "$P\verify-capture.py"
if ($LASTEXITCODE) {throw 'Capture acceptance failed'}
"Free bytes on C before $before after $([IO.DriveInfo]::new('C').AvailableFreeSpace)"
