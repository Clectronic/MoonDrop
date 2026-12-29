#Requires -Version 5.1
[CmdletBinding(DefaultParameterSetName = 'Scan')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Scan')][string[]]$Root,
    [Parameter(Mandatory = $true, ParameterSetName = 'Scan')][string]$Inventory,
    [Parameter(Mandatory = $true, ParameterSetName = 'Scan')][string]$RunId,
    [Parameter(Mandatory = $true, ParameterSetName = 'SelfTest')][switch]$SelfTest
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false) } catch {}
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$badText = [regex]::new(
    '(?i)moonlight|apollo|sunshine|easytier|rustdesk|Qt6(?:[\w.-]*\.dll|Core|Gui|Widgets|Qml|Quick|Network|Svg|OpenGL|Sql|Concurrent|Multimedia|WebEngine|Platform)|\bQt6[\w.-]*|Packet\.dll|WinDivert|备用应急通道',
    [Text.RegularExpressions.RegexOptions]::Compiled
)
$badBinary = [regex]::new(
    '(?i)moonlight|apollo|sunshine|easytier|rustdesk|Qt6(?:[\w.-]*\.dll|Core|Gui|Widgets|Qml|Quick|Network|Svg|OpenGL|Sql|Concurrent|Multimedia|WebEngine|Platform)|(?<=^|[\x00\t\r\n "''/\\(\[{,:;=-])Qt6(?=$|[\x00\t\r\n "''/\\)\]},:;=-])|Packet\.dll|WinDivert|备用应急通道',
    [Text.RegularExpressions.RegexOptions]::Compiled
)
$nonAsciiTokenEntries = @(
    foreach ($tok in @('备用应急通道')) {
        [pscustomobject]@{
            Token = $tok
            Bytes = [Text.Encoding]::UTF8.GetBytes($tok)
        }
    }
)
$hits = [Collections.Generic.List[object]]::new()

$textExtPattern = '^\.(ps1|psm1|psd1|toml|json|manifest|xml|txt|rs|yml|yaml|ini|conf|log|html|js|rc|md|service|example|hlsl|cfg|cmd|bat|sh)$'
$psExtPattern = '^\.(ps1|psm1|psd1)$'
$chunkSize = 1048576
$carrySize = 512
$zipTailWindow = 65564
$maxZipDepth = 4
$maxZipEntries = 10000
$maxZipUncompressedBytes = 2147483648L
$maxInMemoryZipSpool = 33554432L
$maxTextCaptureBytes = 67108864L

function Normalize-BrandValue([string]$value) {
    if ([string]::IsNullOrEmpty($value)) { return '' }
    try {
        $normalized = $value.Normalize([Text.NormalizationForm]::FormKC)
    } catch [ArgumentException] {
        $normalized = $value
    }
    return ($normalized -replace '\p{Cf}', '')
}

function Test-BrandText(
    [string]$source,
    [string]$value,
    [string]$encoding,
    [long]$baseOffset,
    [int]$stride,
    [regex]$pattern = $badText
) {
    if ([string]::IsNullOrEmpty($value)) { return }
    foreach ($m in $pattern.Matches($value)) {
        $hits.Add([pscustomobject]@{
            source   = $source
            encoding = $encoding
            offset   = ($baseOffset + [long]$m.Index * [long]$stride)
            token    = $m.Value
        })
    }
}

function Test-BrandNormalizedString(
    [string]$source,
    [string]$value,
    [string]$rawEncoding,
    [string]$normEncoding,
    [long]$baseOffset = 0
) {
    Test-BrandText $source $value $rawEncoding $baseOffset 1 $badText
    $norm = Normalize-BrandValue $value
    if ($norm -cne $value) {
        Test-BrandText $source $norm $normEncoding $baseOffset 1 $badText
    }
}

function Test-BrandUtf8NonAscii([string]$source, [byte[]]$buffer, [int]$count, [long]$baseOffset) {
    foreach ($entry in $nonAsciiTokenEntries) {
        $needle = $entry.Bytes
        $nLen = $needle.Length
        if ($nLen -eq 0 -or $count -lt $nLen) { continue }
        $first = $needle[0]
        $lastStart = $count - $nLen
        $pos = 0
        while ($pos -le $lastStart) {
            $idx = [Array]::IndexOf($buffer, $first, $pos, ($lastStart - $pos + 1))
            if ($idx -lt 0) { break }
            $matched = $true
            for ($j = 1; $j -lt $nLen; $j++) {
                if ($buffer[$idx + $j] -ne $needle[$j]) {
                    $matched = $false
                    break
                }
            }
            if ($matched) {
                $hits.Add([pscustomobject]@{
                    source   = $source
                    encoding = 'utf8'
                    offset   = ($baseOffset + [long]$idx)
                    token    = $entry.Token
                })
                $pos = $idx + $nLen
            } else {
                $pos = $idx + 1
            }
        }
    }
}

function Get-StaticStringValue($astNode) {
    if ($astNode -is [Management.Automation.Language.StringConstantExpressionAst]) {
        return $astNode.Value
    }
    if ($astNode -is [Management.Automation.Language.ExpandableStringExpressionAst]) {
        if ($astNode.NestedExpressions.Count -eq 0) {
            return $astNode.Value
        }
        return $null
    }
    if ($astNode -is [Management.Automation.Language.ParenExpressionAst]) {
        $pipe = $astNode.Pipeline
        if ($pipe -is [Management.Automation.Language.PipelineAst] -and
            $pipe.PipelineElements.Count -eq 1 -and
            $pipe.PipelineElements[0] -is [Management.Automation.Language.CommandExpressionAst]) {
            return Get-StaticStringValue $pipe.PipelineElements[0].Expression
        }
        return $null
    }
    if ($astNode -is [Management.Automation.Language.BinaryExpressionAst] -and
        $astNode.Operator -eq [Management.Automation.Language.TokenKind]::Plus) {
        $left = Get-StaticStringValue $astNode.Left
        $right = Get-StaticStringValue $astNode.Right
        if ($null -ne $left -and $null -ne $right) {
            return ($left + $right)
        }
    }
    return $null
}

function Test-BrandTextBytes([string]$source, [byte[]]$bytes, [string]$extension) {
    if ($null -eq $bytes -or $bytes.Length -eq 0) { return }
    $strictUtf8 = [Text.UTF8Encoding]::new($false, $true)
    $raw = $null
    $utf8Valid = $true
    try {
        $raw = $strictUtf8.GetString($bytes)
    } catch [Text.DecoderFallbackException] {
        $utf8Valid = $false
        $raw = [Text.UTF8Encoding]::new($false, $false).GetString($bytes)
    }
    if ($raw.Length -gt 0 -and [int]$raw[0] -eq 0xFEFF) {
        $raw = $raw.Substring(1)
    }
    $norm = Normalize-BrandValue $raw
    Test-BrandText $source $norm 'normalized' 0 1 $badText

    if (-not $utf8Valid) {
        if ($bytes.Length -ge 2) {
            if ($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) {
                $even = ($bytes.Length - 2) -band (-2)
                if ($even -gt 0) {
                    $u16 = Normalize-BrandValue ([Text.Encoding]::Unicode.GetString($bytes, 2, $even))
                    Test-BrandText $source $u16 'normalized-utf16le' 0 1 $badText
                }
            } elseif ($bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) {
                $even = ($bytes.Length - 2) -band (-2)
                if ($even -gt 0) {
                    $u16be = Normalize-BrandValue ([Text.Encoding]::BigEndianUnicode.GetString($bytes, 2, $even))
                    Test-BrandText $source $u16be 'normalized-utf16be' 0 1 $badText
                }
            }
        }
        $fallbackEncodings = [Collections.Generic.List[Text.Encoding]]::new()
        try { $fallbackEncodings.Add([Text.Encoding]::GetEncoding(936)) } catch {}
        try {
            $defEnc = [Text.Encoding]::Default
            if ($defEnc.CodePage -ne 65001 -and $defEnc.CodePage -ne 936) {
                $fallbackEncodings.Add($defEnc)
            }
        } catch {}
        foreach ($enc in $fallbackEncodings) {
            try {
                $altNorm = Normalize-BrandValue ($enc.GetString($bytes))
                Test-BrandText $source $altNorm ("fallback-cp$($enc.CodePage)") 0 1 $badText
            } catch {}
        }
    }

    if ($extension -match $psExtPattern) {
        $tok = $null
        $err = $null
        $ast = [Management.Automation.Language.Parser]::ParseInput($raw, [ref]$tok, [ref]$err)
        if ($err.Count) {
            throw "PowerShell 解析失败 $source"
        }
        $strings = $ast.FindAll({
            param($a)
            $a -is [Management.Automation.Language.StringConstantExpressionAst] -or
            $a -is [Management.Automation.Language.ExpandableStringExpressionAst]
        }, $true)
        foreach ($str in $strings) {
            Test-BrandNormalizedString $source $str.Value 'ast' 'ast-normalized' $str.Extent.StartOffset
        }
        $concatNodes = $ast.FindAll({
            param($a)
            $a -is [Management.Automation.Language.BinaryExpressionAst] -and
            $a.Operator -eq [Management.Automation.Language.TokenKind]::Plus
        }, $true)
        foreach ($node in $concatNodes) {
            $folded = Get-StaticStringValue $node
            if ($null -ne $folded) {
                Test-BrandNormalizedString $source $folded 'ast-concat' 'ast-concat-normalized' $node.Extent.StartOffset
            }
        }
        $joined = $norm -replace '[''"\s+()`]', ''
        Test-BrandText $source $joined 'joined' 0 1 $badText
    }
}

function Test-BrandStreamBytes(
    [string]$source,
    [IO.Stream]$stream,
    [hashtable]$zipBudget = $null,
    [bool]$captureHeadAndTail = $false,
    [bool]$captureAllBytes = $false
) {
    $buf = [byte[]]::new($chunkSize + $carrySize)
    $carry = 0
    $totalRead = 0L
    $crc = [uint32]0
    $head = [byte[]]::new(4)
    $headLen = 0
    $tailRing = if ($captureHeadAndTail) { ,([byte[]]::new($zipTailWindow)) } else { $null }
    $tailCount = 0
    $allMem = if ($captureAllBytes) { [IO.MemoryStream]::new() } else { $null }
    $allOverflowed = $false

    try {
        while (($len = $stream.Read($buf, $carry, $chunkSize)) -gt 0) {
            if ($null -ne $zipBudget) {
                $zipBudget.UncompressedBytes += [long]$len
                $crc = [MoonDrop.BrandZipView]::Crc($crc, $buf, $carry, $len)
                if ($zipBudget.UncompressedBytes -gt $maxZipUncompressedBytes) {
                    throw "ZIP 解压总大小超限 (> 2 GiB): $source"
                }
            }
            if ($captureHeadAndTail) {
                if ($headLen -lt 4) {
                    $take = [Math]::Min(4 - $headLen, $len)
                    [Array]::Copy($buf, $carry, $head, $headLen, $take)
                    $headLen += $take
                }
                if ($len -ge $zipTailWindow) {
                    [Array]::Copy($buf, $carry + $len - $zipTailWindow, $tailRing, 0, $zipTailWindow)
                    $tailCount = $zipTailWindow
                } elseif (($tailCount + $len) -le $zipTailWindow) {
                    [Array]::Copy($buf, $carry, $tailRing, $tailCount, $len)
                    $tailCount += $len
                } else {
                    $keep = $zipTailWindow - $len
                    [Array]::Copy($tailRing, $tailCount - $keep, $tailRing, 0, $keep)
                    [Array]::Copy($buf, $carry, $tailRing, $keep, $len)
                    $tailCount = $zipTailWindow
                }
            }
            if ($null -ne $allMem -and -not $allOverflowed) {
                if (($allMem.Length + [long]$len) -le $maxTextCaptureBytes) {
                    $allMem.Write($buf, $carry, $len)
                } else {
                    $allOverflowed = $true
                }
            }

            $totalRead += [long]$len
            $used = $carry + $len
            $origin = $totalRead - [long]$used
            Test-BrandText $source ([Text.Encoding]::ASCII.GetString($buf, 0, $used)) 'ascii' $origin 1 $badBinary
            Test-BrandUtf8NonAscii $source $buf $used $origin
            foreach ($i in 0, 1) {
                $even = ($used - $i) -band (-2)
                if ($even -gt 0) {
                    Test-BrandText $source ([Text.Encoding]::Unicode.GetString($buf, $i, $even)) 'utf16le' ($origin + $i) 2 $badBinary
                    Test-BrandText $source ([Text.Encoding]::BigEndianUnicode.GetString($buf, $i, $even)) 'utf16be' ($origin + $i) 2 $badBinary
                }
            }
            $carry = [Math]::Min($carrySize, $used)
            [Array]::Copy($buf, $used - $carry, $buf, 0, $carry)
        }

        $headOut = [byte[]]::new($headLen)
        if ($headLen -gt 0) { [Array]::Copy($head, 0, $headOut, 0, $headLen) }
        $tailOut = [byte[]]::new($tailCount)
        if ($tailCount -gt 0) { [Array]::Copy($tailRing, 0, $tailOut, 0, $tailCount) }
        $bytesOut = if ($null -ne $allMem -and -not $allOverflowed) { ,$allMem.ToArray() } else { $null }
        return [pscustomobject]@{
            Length   = $totalRead
            Crc      = $crc
            Head     = $headOut
            Tail     = $tailOut
            AllBytes = $bytesOut
        }
    } finally {
        if ($null -ne $allMem) { $allMem.Dispose() }
    }
}

function Read-ExactBytes([IO.Stream]$stream, [long]$offset, [int]$count) {
    $stream.Position = $offset
    $buf = [byte[]]::new($count)
    $read = 0
    while ($read -lt $count) {
        $n = $stream.Read($buf, $read, $count - $read)
        if ($n -le 0) { break }
        $read += $n
    }
    if ($read -lt $count) {
        $trimmed = [byte[]]::new($read)
        [Array]::Copy($buf, 0, $trimmed, 0, $read)
        return ,$trimmed
    }
    return ,$buf
}

function Find-ZipEocd([byte[]]$tail, [long]$totalLen, [bool]$allowPadding = $false) {
    $tailLen = $tail.Length
    if ($tailLen -lt 22) { return $null }
    $tailStart = $totalLen - [long]$tailLen
    for ($i = $tailLen - 22; $i -ge 0; $i--) {
        if ($tail[$i] -eq 0x50 -and $tail[$i + 1] -eq 0x4B -and $tail[$i + 2] -eq 0x05 -and $tail[$i + 3] -eq 0x06) {
            $commentLen = [BitConverter]::ToUInt16($tail, $i + 20)
            $eocdOffset = $tailStart + [long]$i
            $padding = $totalLen - ($eocdOffset + 22L + [long]$commentLen)
            if ($allowPadding -and $padding -gt 0 -and $padding -le 7) {
                for ($j = $tailLen - $padding; $j -lt $tailLen; $j++) {
                    if ($tail[$j] -ne 0) { throw 'ZIP 证书对齐区域含未知数据' }
                }
            }
            if ($padding -eq 0 -or ($allowPadding -and $padding -ge 1 -and $padding -le 7)) {
                return [pscustomobject]@{
                    EocdOffset   = $eocdOffset
                    Disk = [BitConverter]::ToUInt32($tail, $i + 4)
                    DiskEntries  = [BitConverter]::ToUInt16($tail, $i + 8)
                    TotalEntries = [BitConverter]::ToUInt16($tail, $i + 10)
                    CdSize       = [BitConverter]::ToUInt32($tail, $i + 12)
                    CdOffset     = [BitConverter]::ToUInt32($tail, $i + 16)
                    CommentLen   = $commentLen
                }
            }
        }
    }
    return $null
}

function Test-HasZipLocalHeaderPrefix([byte[]]$head) {
    return ($head.Length -ge 4 -and $head[0] -eq 0x50 -and $head[1] -eq 0x4B -and
        (($head[2] -eq 0x03 -and $head[3] -eq 0x04) -or ($head[2] -eq 0x05 -and $head[3] -eq 0x06)))
}

# ZipArchive needs logical offsets from the start of the archive, and must
# never seek into the certificate table. The caller retains the file handle.
if (-not ('MoonDrop.BrandZipView' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
namespace MoonDrop {
    public sealed class BrandZipView : Stream {
        readonly Stream file;
        readonly long start, length;
        long pos;
        public BrandZipView(Stream file, long start, long length) {
            if (start < 0 || length < 0 || start > file.Length - length)
                throw new InvalidDataException("Invalid ZIP bounds");
            this.file = file;
            this.start = start;
            this.length = length;
        }
        public override bool CanRead { get { return true; } }
        public override bool CanSeek { get { return true; } }
        public override bool CanWrite { get { return false; } }
        public override long Length { get { return length; } }
        public override long Position {
            get { return pos; }
            set {
                if (value < 0 || value > length) throw new IOException("Seek outside ZIP");
                pos = value;
            }
        }
        public override long Seek(long offset, SeekOrigin origin) {
            Position = checked(offset + (origin == SeekOrigin.Begin ? 0 :
                      origin == SeekOrigin.Current ? pos : length));
            return pos;
        }
        public override int Read(byte[] buf, int off, int count) {
            file.Position = start + pos;
            int n = file.Read(buf, off, (int)Math.Min(count, length - pos));
            pos += n;
            return n;
        }
        public override void Flush() {}
        public override void SetLength(long n) { throw new NotSupportedException(); }
        public override void Write(byte[] b, int o, int n) { throw new NotSupportedException(); }

        static readonly uint[] Table = new uint[256];
        static BrandZipView() {
            for (uint i = 0; i < 256; i++) {
                uint x = i;
                for (int j = 0; j < 8; j++) x = (x >> 1) ^ ((x & 1) == 0 ? 0 : 0xedb88320u);
                Table[i] = x;
            }
        }
        public static uint Crc(uint previous, byte[] buf, int off, int count) {
            uint x = ~previous;
            for (int i = off; i < off + count; ++i)
                x = Table[(x ^ buf[i]) & 255] ^ (x >> 8);
            return ~x;
        }
        public static bool HasLocalRecord(Stream file, long end) {
            byte[] buf = new byte[65536];
            file.Position = 0;
            uint word = 0;
            while (file.Position < end) {
                int n = file.Read(buf, 0, (int)Math.Min(buf.Length, end - file.Position));
                if (n <= 0) throw new EndOfStreamException();
                for (int i = 0; i < n; i++) {
                    word = (word << 8) | buf[i];
                    if (word == 0x504b0304) return true;
                }
            }
            return false;
        }
    }
}
'@
}

function Get-PeCertificateOffset([IO.Stream]$stream) {
    if ($stream.Length -lt 64) { return 0L }
    $dos = Read-ExactBytes $stream 0 64
    $pe = [long][BitConverter]::ToUInt32($dos, 60)
    if ($pe -lt 64 -or ($pe + 24) -gt $stream.Length) { return 0L }
    $coff = Read-ExactBytes $stream $pe 24
    if ([BitConverter]::ToUInt32($coff, 0) -ne 0x4550) { return 0L }
    $size = [int][BitConverter]::ToUInt16($coff, 20)
    if ($size -lt 2 -or ($pe + 24 + $size) -gt $stream.Length) { throw 'PE 可选头损坏' }
    $opt = Read-ExactBytes $stream ($pe + 24) $size
    $dir = switch ([BitConverter]::ToUInt16($opt, 0)) {
        0x10B { 96 }
        0x20B { 112 }
        default { return 0L }
    }
    if ($size -lt ($dir + 40)) { return 0L }
    # IMAGE_DIRECTORY_ENTRY_SECURITY uses a physical file offset, not an RVA.
    $off = [long][BitConverter]::ToUInt32($opt, ($dir + 32))
    $len = [long][BitConverter]::ToUInt32($opt, ($dir + 36))
    if ($off -eq 0 -and $len -eq 0) { return 0L }
    if ($off -lt ($pe + 24 + $size) -or $len -lt 8 -or ($off + $len) -ne $stream.Length) {
        throw 'PE 证书目录越界或尾部数据未知'
    }
    return $off
}

function Get-ZipArchiveInfo([IO.Stream]$stream, [string]$source) {
    $head = Read-ExactBytes $stream 0 4
    $isPe = $head.Length -ge 2 -and $head[0] -eq 77 -and $head[1] -eq 90
    $cert = if ($isPe) { Get-PeCertificateOffset $stream } else { 0L }
    $end = if ($cert) { $cert } else { $stream.Length }
    $tailLen = [int][Math]::Min([long]$zipTailWindow, $end)
    $tail = Read-ExactBytes $stream ($end - $tailLen) $tailLen
    $eocd = Find-ZipEocd $tail $end ($cert -gt 0)
    if ($null -eq $eocd) {
        if ((Test-HasZipLocalHeaderPrefix $head) -or $source -match '\.(zip|zipx|jar|nupkg)$' -or
            ($isPe -and [MoonDrop.BrandZipView]::HasLocalRecord($stream, $end))) {
            throw "ZIP 结构损坏或被截断 $source"
        }
        return $null
    }
    $cdEnd = $eocd.EocdOffset
    $cdSize = [long]$eocd.CdSize
    $cdOffset = [long]$eocd.CdOffset
    $count = [long]$eocd.TotalEntries
    if ($eocd.Disk -ne 0 -or $eocd.DiskEntries -ne $count) { throw "不支持分卷 ZIP $source" }
    if ($cdSize -eq 4294967295L -or $cdOffset -eq 4294967295L -or $count -eq 65535) {
        if ($cdEnd -lt 76) { throw "ZIP64 目录被截断 $source" }
        $loc = Read-ExactBytes $stream ($cdEnd - 20) 20
        if ([BitConverter]::ToUInt32($loc, 0) -ne 0x07064B50) { throw "ZIP64 定位器无效 $source" }
        $relative = [BitConverter]::ToInt64($loc, 8)
        $cdEnd -= 76
        $record = Read-ExactBytes $stream $cdEnd 56
        if ([BitConverter]::ToUInt32($record, 0) -ne 0x06064B50 -or [BitConverter]::ToInt64($record, 4) -ne 44) {
            throw "ZIP64 记录无效或含不支持的扩展 $source"
        }
        $count = [BitConverter]::ToInt64($record, 32)
        $cdSize = [BitConverter]::ToInt64($record, 40)
        $cdOffset = [BitConverter]::ToInt64($record, 48)
        if ($relative -ne ($cdSize + $cdOffset)) { throw "ZIP64 目录偏移无效 $source" }
    }
    $cdStart = $cdEnd - $cdSize
    $origin = $cdStart - $cdOffset
    if ($cdSize -lt 0 -or $cdOffset -lt 0 -or $origin -lt 0 -or $count -lt 0 -or
        $count -gt $maxZipEntries -or (($count -eq 0) -ne ($cdSize -eq 0))) {
        throw "ZIP 中央目录越界 $source"
    }
    return [pscustomobject]@{
        CdStart = $cdStart
        CdSize = $cdSize
        Origin = $origin
        Length = $eocd.EocdOffset + 22L + $eocd.CommentLen - $origin
        Entries = $count
        Checksums = [Collections.Generic.List[uint32]]::new()
    }
}

function Assert-ZipCentralDirectorySafe([IO.Stream]$stream, [string]$source, [pscustomobject]$zipInfo) {
    if ($zipInfo.CdSize -le 0) { return }
    if ($zipInfo.CdSize -gt 134217728L) {
        throw "ZIP 中央目录异常过大: $source"
    }
    $cdBuf = Read-ExactBytes $stream $zipInfo.CdStart ([int]$zipInfo.CdSize)
    if ($cdBuf.Length -ne [int]$zipInfo.CdSize) {
        throw "ZIP 中央目录读取不完整: $source"
    }
    $pos = 0
    while ($pos -lt $cdBuf.Length) {
        if (($pos + 46) -gt $cdBuf.Length -or
            $cdBuf[$pos] -ne 0x50 -or $cdBuf[$pos + 1] -ne 0x4B -or
            $cdBuf[$pos + 2] -ne 0x01 -or $cdBuf[$pos + 3] -ne 0x02) {
            throw "ZIP 中央目录签名无效: $source"
        }
        $gpFlag = [BitConverter]::ToUInt16($cdBuf, $pos + 8)
        $method = [BitConverter]::ToUInt16($cdBuf, $pos + 10)
        $nameLen = [BitConverter]::ToUInt16($cdBuf, $pos + 28)
        $extraLen = [BitConverter]::ToUInt16($cdBuf, $pos + 30)
        $commentLen = [BitConverter]::ToUInt16($cdBuf, $pos + 32)
        $nextPos = $pos + 46 + $nameLen + $extraLen + $commentLen
        if ($nextPos -gt $cdBuf.Length) {
            throw "ZIP 中央目录条目越界: $source"
        }
        $entryName = [Text.Encoding]::UTF8.GetString($cdBuf, $pos + 46, $nameLen)
        if ((($gpFlag -band 0x2041) -ne 0) -or $method -eq 99) {
            throw "ZIP 含加密条目，拒绝跳过审计: $source!$entryName"
        }
        $zipInfo.Checksums.Add([BitConverter]::ToUInt32($cdBuf, $pos + 16))
        if ($zipInfo.Checksums.Count -gt $maxZipEntries) { throw "ZIP 条目过多 $source" }
        $pos = $nextPos
    }
    if ($zipInfo.Checksums.Count -ne $zipInfo.Entries) { throw "ZIP 条目数不符 $source" }
}

function Assert-ZipEntryPathSafe([string]$source, [string]$fullName, [int]$externalAttributes) {
    if ([string]::IsNullOrWhiteSpace($fullName)) {
        throw "ZIP 条目路径为空: $source"
    }
    if ($fullName -match '[\x00-\x1f]') {
        throw "ZIP 条目路径含控制字符: $source!$fullName"
    }
    $unixMode = (($externalAttributes -shr 16) -band 0xF000)
    if ($unixMode -eq 0xA000) {
        throw "ZIP 含符号链接条目: $source!$fullName"
    }
    $normPath = $fullName.Replace('\', '/')
    if ($normPath.StartsWith('/') -or $normPath -match '^[a-zA-Z]:' -or $normPath -match '(^|/)\.\.(/|$)') {
        throw "ZIP 条目路径越界: $source!$fullName"
    }
}

function Test-LargeZipText($entry, [string]$source, [string]$extension) {
    # StreamReader keeps partial UTF-8 / UTF-16 code units across reads.
    # Carry normalized characters, so even long runs of Cf cannot split a token.
    $encodings = @([Text.UTF8Encoding]::new($false, $true))
    $encodings += [Text.Encoding]::GetEncoding(936)
    if ([Text.Encoding]::Default.CodePage -notin 936,65001) {
        $encodings += [Text.Encoding]::Default
    }
    $chars = [char[]]::new(131072)
    foreach ($enc in $encodings) {
        $reader = [IO.StreamReader]::new($entry.Open(), $enc, $true, 65536)
        $offset = 0L
        $suffix = ''
        $joinedSuffix = ''
        $pending = ''
        try {
            while (($n = $reader.Read($chars, 0, $chars.Length)) -gt 0) {
                $value = $pending + [string]::new($chars, 0, $n)
                $pending = ''
                if ([char]::IsHighSurrogate($value[$value.Length - 1])) {
                    $pending = $value.Substring($value.Length - 1)
                    $value = $value.Substring(0, $value.Length - 1)
                }
                $norm = Normalize-BrandValue $value
                $part = $suffix + $norm
                Test-BrandText $source $part 'normalized-stream' ($offset - $suffix.Length) 1
                $suffix = $part.Substring([Math]::Max(0, $part.Length - $carrySize))
                if ($extension -match $psExtPattern) {
                    $joined = $joinedSuffix + ($norm -replace '[''"\s+()`]', '')
                    Test-BrandText $source $joined 'joined-stream' $offset 1
                    $joinedSuffix = $joined.Substring([Math]::Max(0, $joined.Length - $carrySize))
                }
                $offset += $norm.Length
            }
            if ($enc.CodePage -eq 65001) { return }
        } catch [Text.DecoderFallbackException] {
            if ($enc.CodePage -ne 65001) { throw }
        } finally {
            $reader.Dispose()
        }
    }
}

function Test-BrandZipStream([IO.Stream]$stream, [string]$source, [int]$depth, [hashtable]$budget) {
    if ($depth -gt $maxZipDepth) {
        throw "ZIP 嵌套深度超限 (> $maxZipDepth): $source"
    }
    $zipInfo = Get-ZipArchiveInfo $stream $source
    if ($null -eq $zipInfo) { return }
    Assert-ZipCentralDirectorySafe $stream $source $zipInfo

    $view = [MoonDrop.BrandZipView]::new($stream, $zipInfo.Origin, $zipInfo.Length)
    $index = 0
    $archive = [IO.Compression.ZipArchive]::new($view, [IO.Compression.ZipArchiveMode]::Read, $true)
    try {
        if ($archive.Entries.Count -ne $zipInfo.Entries) { throw "ZIP 读取不完整 $source" }
        $budget.Entries += $archive.Entries.Count
        if ($budget.Entries -gt $maxZipEntries) {
            throw "ZIP 条目数量超限 (> $maxZipEntries): $source"
        }
        foreach ($entry in $archive.Entries) {
            $expectedCrc = $zipInfo.Checksums[$index]
            $index++
            Assert-ZipEntryPathSafe $source $entry.FullName $entry.ExternalAttributes
            $entrySource = "$source!$($entry.FullName)"
            Test-BrandNormalizedString $entrySource $entry.FullName 'zip-name' 'zip-name-normalized'
            if ($entry.FullName.EndsWith('/') -or $entry.FullName.EndsWith('\')) {
                if ($entry.Length -ne 0 -or $expectedCrc -ne 0) { throw "ZIP 目录含数据 $entrySource" }
                continue
            }
            if ($entry.Length -lt 0 -or ($budget.UncompressedBytes + $entry.Length) -gt $maxZipUncompressedBytes) {
                throw "ZIP 解压总大小超限 (> 2 GiB): $entrySource"
            }

            $entryExt = [IO.Path]::GetExtension($entry.Name)
            $isText = ($entryExt -match $textExtPattern)
            $es = $entry.Open()
            try {
                $capture = $isText -and $entry.Length -le $maxTextCaptureBytes
                $scan = Test-BrandStreamBytes $entrySource $es $budget $true $capture
                if ($scan.Length -ne $entry.Length -or $scan.Crc -ne $expectedCrc) {
                    throw "ZIP 条目长度或 CRC 校验失败 $entrySource"
                }
            } finally {
                $es.Dispose()
            }
            if ($isText -and $null -ne $scan.AllBytes) {
                Test-BrandTextBytes $entrySource $scan.AllBytes $entryExt
            } elseif ($isText) {
                Test-LargeZipText $entry $entrySource $entryExt
            }

            $entryStartsZip = Test-HasZipLocalHeaderPrefix $scan.Head
            $entryEocd = if ($scan.Tail.Length -ge 22) { Find-ZipEocd $scan.Tail $scan.Length } else { $null }
            $entryIsPe = $scan.Head.Length -ge 2 -and $scan.Head[0] -eq 77 -and $scan.Head[1] -eq 90
            if ($entryStartsZip -or $entryIsPe -or $null -ne $entryEocd -or $entryExt -match '^\.(zip|zipx|jar|nupkg)$') {
                if (($depth + 1) -gt $maxZipDepth) {
                    throw "ZIP 嵌套深度超限 (> $maxZipDepth): $entrySource"
                }
                $tempSpoolPath = $null
                $spoolStream = $null
                try {
                    if ($scan.Length -le $maxInMemoryZipSpool) {
                        $spoolStream = [IO.MemoryStream]::new([int]$scan.Length)
                    } else {
                        $tempSpoolPath = Join-Path ([IO.Path]::GetTempPath()) ("moondrop-brand-zip-" + [Guid]::NewGuid().ToString('N') + '.tmp')
                        $spoolStream = [IO.File]::Open($tempSpoolPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
                    }
                    $es2 = $entry.Open()
                    try {
                        $copyBuf = [byte[]]::new(65536)
                        $copied = 0L
                        while (($n = $es2.Read($copyBuf, 0, $copyBuf.Length)) -gt 0) {
                            $copied += [long]$n
                            if ($copied -gt $maxZipUncompressedBytes) {
                                throw "ZIP 解压总大小超限 (> 2 GiB): $entrySource"
                            }
                            $spoolStream.Write($copyBuf, 0, $n)
                        }
                    } finally {
                        $es2.Dispose()
                    }
                    $spoolStream.Position = 0
                    Test-BrandZipStream $spoolStream $entrySource ($depth + 1) $budget
                } finally {
                    if ($null -ne $spoolStream) { $spoolStream.Dispose() }
                    if ($tempSpoolPath -and [IO.File]::Exists($tempSpoolPath)) {
                        try { [IO.File]::Delete($tempSpoolPath) } catch {}
                    }
                }
            }
        }
    } finally {
        $archive.Dispose()
    }
}

function Invoke-BrandZipSelfTest {
    function New-BrandFixture([bool]$large) {
        $data = [IO.MemoryStream]::new()
        $zip = [IO.Compression.ZipArchive]::new($data, [IO.Compression.ZipArchiveMode]::Create, $true)
        $writer = $zip.CreateEntry('sample.txt').Open()
        if ($large) {
            $block = [Text.Encoding]::UTF8.GetBytes(('x' * 1048576))
            for ($i = 0; $i -lt 64; $i++) { $writer.Write($block, 0, $block.Length) }
            # Split the normalized token at a reader boundary after 64 MiB.
            $writer.Write($block, 0, (131072 - 4))
        }
        $value = [Text.Encoding]::UTF8.GetBytes("ＭＯＯＮ$([char]0x200B)ＬＩＧＨＴ")
        $writer.Write($value, 0, $value.Length)
        $writer.Dispose()
        $zip.Dispose()
        $data.Position = 0
        return $data
    }
    function Test-Fixture([IO.Stream]$data, [string]$name, [string]$errorPattern) {
        $hits.Clear()
        $caught = ''
        try {
            Test-BrandZipStream $data $name 1 @{ Entries = 0; UncompressedBytes = 0L }
        } catch {
            if (-not $errorPattern) { throw }
            $caught = $_.Exception.Message
        } finally {
            $data.Dispose()
        }
        if ($errorPattern) {
            if ($caught -notmatch $errorPattern) { throw "$name 未按预期拒绝归档 $caught" }
        } else {
            $found = @($hits | Where-Object { $_.source -like '*!sample.txt' -and $_.token -ieq 'moonlight' })
            if (-not $found.Count) { throw "未检出压缩成员中的品牌词 $name" }
            if ($name -eq 'large.zip' -and ($found[0].offset -le 64MB -or $found[0].encoding -ne 'normalized-stream')) {
                throw '大文件未通过流式规范化检测'
            }
        }
        Write-Output "$name PASS"
    }

    $zip = New-BrandFixture $false
    $bytes = $zip.ToArray()
    Test-Fixture $zip 'plain.zip' ''
    foreach ($magic in 0x10b,0x20b) {
        # PE32 / PE32+ with an aligned synthetic WIN_CERTIFICATE larger than
        # the EOCD search window. ZIP offsets are relative to the payload.
        $certStart = (512 + $bytes.Length + 7) -band (-8)
        $pe = [byte[]]::new(($certStart + 81920))
        $pe[0] = 77
        $pe[1] = 90
        $pe[60] = 128
        $pe[128] = 80
        $pe[129] = 69
        $pe[148] = 240
        [BitConverter]::GetBytes([uint16]$magic).CopyTo($pe,152)
        $dir = if ($magic -eq 0x10b) { 248 } else { 264 }
        $pe[$dir - 4] = 16
        [BitConverter]::GetBytes([int]$certStart).CopyTo($pe,($dir + 32))
        [BitConverter]::GetBytes(81920).CopyTo($pe,($dir + 36))
        [BitConverter]::GetBytes(81920).CopyTo($pe,$certStart)
        $pe[$certStart + 5] = 2
        $pe[$certStart + 6] = 2
        $bytes.CopyTo($pe,512)
        Test-Fixture ([IO.MemoryStream]::new($pe)) "signed-$magic.exe" ''
        $pe[512 + $bytes.Length - 22] = 0
        Test-Fixture ([IO.MemoryStream]::new($pe)) "broken-$magic.exe" 'ZIP.*截断'
    }
    Test-Fixture ([IO.MemoryStream]::new([byte[]]@(80,75,3,4))) 'truncated.bin' 'ZIP.*截断'
    $cd = [BitConverter]::ToUInt32($bytes, ($bytes.Length - 6))
    $bytes[$cd+16] = $bytes[$cd+16] -bxor 1
    Test-Fixture ([IO.MemoryStream]::new($bytes)) 'badcrc.zip' 'CRC'
    $bytes[$cd] = 0
    Test-Fixture ([IO.MemoryStream]::new($bytes)) 'badcentral.zip' 'ZIP.*签名'
    Test-Fixture (New-BrandFixture $true) 'large.zip' ''
}

if ($PSCmdlet.ParameterSetName -eq 'SelfTest') {
    if (-not $SelfTest) { throw '请指定 -SelfTest 或提供完整清单参数' }
    Invoke-BrandZipSelfTest
    return
}

$report = Get-Content -LiteralPath $Inventory -Raw -Encoding UTF8 | ConvertFrom-Json
if (-not $report.PSObject.Properties['runId'] -or $report.runId -cne $RunId) {
    throw '快照批次不匹配'
}
if (-not $report.PSObject.Properties['surfaces']) {
    throw '清单缺少 surfaces 字段'
}
foreach ($n in 1..12) {
    $id = 'B{0:D2}' -f $n
    $part = @($report.surfaces | Where-Object { $_.id -ceq $id })
    if ($part.Count -ne 1 -or $part[0].complete -ne $true -or @($part[0].records).Count -eq 0) {
        throw "缺少表面 $id"
    }
    foreach ($v in $part[0].records) {
        $rec = [string]$v
        if ([string]::IsNullOrWhiteSpace($rec)) {
            throw "空记录 $id"
        }
        Test-BrandNormalizedString $id $rec 'surface' 'surface-normalized'
    }
}

if (-not $report.PSObject.Properties['files']) {
    throw '清单缺少 files 字段'
}
$expected = @{}
foreach ($row in $report.files) {
    if (-not $row.PSObject.Properties['path'] -or -not $row.PSObject.Properties['sha256']) {
        throw '清单文件项缺少 path 或 sha256'
    }
    $rowPath = [string]$row.path
    $rowHash = [string]$row.sha256
    if ([string]::IsNullOrWhiteSpace($rowPath) -or $rowHash -notmatch '^[0-9a-fA-F]{64}$') {
        throw "清单文件项无效 $rowPath"
    }
    if ($expected.ContainsKey($rowPath)) {
        throw '重复路径'
    }
    $expected.Add($rowPath, $rowHash)
}

$total = 0

foreach ($r in $Root) {
    $dir = Get-Item -Force -LiteralPath $r
    if (-not $dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "无效根 $r"
    }
    $count = 0
    $stack = [Collections.Generic.Stack[string]]::new()
    $stack.Push($dir.FullName)

    while ($stack.Count -gt 0) {
        $currentDir = $stack.Pop()
        foreach ($f in Get-ChildItem -LiteralPath $currentDir -Force) {
            $p = $f.FullName
            if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "重解析点 $p"
            }
            Test-BrandNormalizedString $p $f.Name 'name' 'name-normalized'
            if ($f.PSIsContainer) {
                $stack.Push($p)
                continue
            }
            $count++
            $total++
            if (-not $expected.ContainsKey($p) -or (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash -ne $expected[$p]) {
                throw "清单不符 $p"
            }
            $expected.Remove($p)

            $stream = [IO.File]::OpenRead($p)
            try {
                [void](Test-BrandStreamBytes $p $stream $null $false $false)
                $zipBudget = @{ Entries = 0; UncompressedBytes = 0L }
                Test-BrandZipStream $stream $p 1 $zipBudget
            } finally {
                $stream.Dispose()
            }

            if ($f.Extension -match $textExtPattern) {
                $textBytes = [IO.File]::ReadAllBytes($p)
                Test-BrandTextBytes $p $textBytes $f.Extension
            }
        }
    }

    if ($count -eq 0) {
        throw "空扫描根 $r"
    }
}

if ($total -eq 0 -or $expected.Count) {
    throw '清单未覆盖'
}

if ($hits.Count) {
    $uniqueHits = @($hits | Sort-Object source, encoding, offset, token -Unique)
    ConvertTo-Json -InputObject ([object[]]$uniqueHits) -Depth 5
    exit 1
}

[pscustomobject]@{
    runId    = $RunId
    files    = $total
    surfaces = 12
    hits     = 0
} | ConvertTo-Json
exit 0
