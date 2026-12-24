#Requires -Version 5
# Download and install a prebuilt dtssh binary from GitHub Releases.
# No build tools required — the release binary is a self-contained NativeAOT exe.
# Works in Windows PowerShell 5.1 (Desktop) and in PowerShell 7+ (Core) on
# Windows, macOS, and Linux.
#
# Quick install (PowerShell):
#   irm https://raw.githubusercontent.com/bmiddha/devtunnel-ssh/main/scripts/install-release.ps1 | iex
#
# Overrides (params or env vars): -Version/$env:VERSION (default latest),
#   -Rid/$env:RID, -Prefix/$env:PREFIX, -Repo/$env:REPO, $env:BASE_URL (mirror).
param(
    [string]$Version = $(if ($env:VERSION) { $env:VERSION } else { 'latest' }),
    [string]$Rid     = $env:RID,
    [string]$Prefix  = $env:PREFIX,
    [string]$Repo    = $(if ($env:REPO) { $env:REPO } else { 'bmiddha/devtunnel-ssh' })
)
$ErrorActionPreference = 'Stop'
# Windows PowerShell 5.1 shows a progress UI that cripples Invoke-WebRequest
# throughput; silence it. (No effect on PowerShell 7+.)
$ProgressPreference = 'SilentlyContinue'
# Windows PowerShell 5.1 defaults to TLS 1.0; GitHub requires 1.2+. Enable 1.2
# (and 1.3 where the .NET version exposes it) without dropping existing flags.
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls13 } catch { }

# Detect the OS. $IsWindows/$IsMacOS/$IsLinux are automatic vars in PS 7+; in
# Windows PowerShell 5.1 they don't exist, so a null $IsWindows means Windows.
$onWindows = if ($null -ne $IsWindows) { $IsWindows } else { $true }
$onMac     = [bool]$IsMacOS
$onLinux   = [bool]$IsLinux

if (-not $Rid) {
    # RuntimeInformation reports the true OS arch even from an x64-emulated
    # process on ARM64 (where $env:PROCESSOR_ARCHITECTURE lies).
    $arch = $null
    try { $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() } catch { }
    if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
    switch -Regex ($arch) {
        'Arm64'     { $cpu = 'arm64' }
        'X64|AMD64' { $cpu = 'x64' }
        default     { $cpu = 'x64' }
    }
    if     ($onMac)   { $os = 'osx' }
    elseif ($onLinux) { $os = 'linux' }
    else              { $os = 'win' }
    $Rid = "$os-$cpu"
}

# Releases ship osx-arm64 only (no osx-x64).
if ($Rid -eq 'osx-x64') {
    throw "No prebuilt binary for osx-x64. Build from source (see the README) or use an arm64 build."
}

$exeSuffix = if ($Rid -like 'win-*') { '.exe' } else { '' }
$binName   = "dtssh$exeSuffix"
$asset     = "dtssh-$Rid$exeSuffix"

# Resolve "latest" ourselves. GitHub's /releases/latest (and its download
# shortcut) only point at the newest *stable* release and skip pre-releases, so
# resolve the newest published tag from the releases list, which includes
# pre-releases. Then always download from the explicit per-tag asset URL.
if (-not $env:BASE_URL -and $Version -eq 'latest') {
    Write-Host "Resolving latest release of $Repo..."
    $headers = @{ 'User-Agent' = 'dtssh-installer'; 'Accept' = 'application/vnd.github+json' }
    if ($env:GITHUB_TOKEN) { $headers['Authorization'] = "Bearer $($env:GITHUB_TOKEN)" }
    try {
        $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases?per_page=1" -Headers $headers -UseBasicParsing
    } catch {
        throw "Could not query releases for $Repo`: $($_.Exception.Message). Set -Version vX.Y.Z explicitly."
    }
    $Version = @($rel)[0].tag_name
    if (-not $Version) { throw "Could not resolve the latest release tag for $Repo. Set -Version vX.Y.Z explicitly." }
}

$base  = if ($env:BASE_URL) {
    $env:BASE_URL
} else {
    "https://github.com/$Repo/releases/download/$Version"
}

$dest = if ($Prefix) {
    $Prefix
} elseif ($onWindows) {
    Join-Path $env:LOCALAPPDATA 'dtssh\bin'
} else {
    Join-Path $HOME '.local/bin'
}
# A full path, since .NET's methods don't follow PowerShell's current folder.
$dest = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($dest)
New-Item -ItemType Directory -Force -Path $dest | Out-Null

$tmp = (New-Item -ItemType Directory -Path (Join-Path ([System.IO.Path]::GetTempPath()) ("dtssh-" + [guid]::NewGuid()))).FullName
try {
    $bin = Join-Path $tmp $asset
    Write-Host "Downloading $asset ($Version) from $Repo..."
    try {
        Invoke-WebRequest -Uri "$base/$asset" -OutFile $bin -UseBasicParsing
    } catch {
        throw "Could not download $base/$asset (does that release/asset exist?): $($_.Exception.Message)"
    }

    $sums = Join-Path $tmp 'SHA256SUMS.txt'
    try {
        Invoke-WebRequest -Uri "$base/SHA256SUMS.txt" -OutFile $sums -UseBasicParsing
    } catch {
        throw "Could not download $base/SHA256SUMS.txt`: $($_.Exception.Message)"
    }
    $pattern = '^\s*([0-9a-fA-F]{64})\s+\*?' + [regex]::Escape($asset) + '\s*$'
    $lines = @(Select-String -LiteralPath $sums -CaseSensitive -Pattern $pattern)
    if ($lines.Count -ne 1) {
        throw "Expected exactly one SHA-256 checksum for $asset in SHA256SUMS.txt."
    }
    $want = $lines[0].Matches[0].Groups[1].Value
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $bin).Hash
    if ($want -ne $got) {
        throw "Checksum mismatch for $asset (want $want, got $got)."
    }
    Write-Host 'Checksum OK.'

    $target = Join-Path $dest $binName
    if ($onWindows) {
        # There's always a whole dtssh.exe, even if this install is killed or another one runs at the
        # same time, because it's only ever replaced, in one step. Windows lets a rename replace a
        # running exe only while its file has another name, so the old file gets a .old one first,
        # which running processes keep.
        #
        # PowerShell has no command for that rename: Move-Item -Force leaves a moment with no
        # dtssh.exe, and so does .NET's File.Replace. In PowerShell 7, .NET's File.Move does it. In
        # Windows PowerShell that can't overwrite a file, but Visual Basic's MoveFile can. Add-Type
        # only loads the assembly it's in, which every Windows has.
        if ($PSVersionTable.PSEdition -eq 'Core') {
            $replace = { [IO.File]::Move($staged, $target, $true) }
        } else {
            Add-Type -AssemblyName Microsoft.VisualBasic
            $replace = { [Microsoft.VisualBasic.FileIO.FileSystem]::MoveFile($staged, $target, $true) }
        }
        $staged = Join-Path $dest "$binName.$([guid]::NewGuid().ToString('N')).new"
        try {
            Copy-Item -LiteralPath $bin -Destination $staged
            # Windows doesn't replace a read-only file.
            try { Set-ItemProperty -LiteralPath $target -Name IsReadOnly -Value $false } catch { }
            for ($attempt = 1; ; $attempt++) {
                # A new name each time: another install can replace dtssh.exe between attempts.
                $old = Join-Path $dest "$binName.$([guid]::NewGuid().ToString('N')).old"
                # -Target is a wildcard pattern before PowerShell 7.6 and a plain path since, which
                # matters if the folder's name has brackets. Escaped ones only work in a pattern with
                # a real wildcard too, hence [d]. A first install has nothing to link, so both fail.
                foreach ($path in "$([WildcardPattern]::Escape($dest))\[d]tssh.exe", $target) {
                    try { New-Item -ItemType HardLink -Path $old -Target $path | Out-Null; break } catch { }
                }
                try {
                    & $replace
                    break
                } catch {
                    try { Remove-Item -LiteralPath $old } catch { }
                    # Windows refuses while anything has the file open, if only for a moment. A dtssh
                    # that's running from a FAT drive or a network share can't be replaced at all.
                    if ($attempt -eq 10) {
                        throw "Could not replace $target`: $($_.Exception.GetBaseException().Message) " +
                            'The previous version is still there. Close whatever is using it, such as a running dtssh, and try again.'
                    }
                    Start-Sleep -Milliseconds 500
                }
            }
        } finally {
            Remove-Item -LiteralPath $staged -ErrorAction SilentlyContinue
        }
        # A running dtssh keeps its .old until a later install. A recent .new may be another install's.
        $leftovers = @(Get-ChildItem -LiteralPath $dest -File -Filter 'dtssh.exe.*' |
            Where-Object { $_.Name -match '^dtssh\.exe\.[0-9a-f]{32}\.(old|new)$' } |
            Where-Object { $_.Extension -eq '.old' -or $_.CreationTimeUtc -lt [DateTime]::UtcNow.AddHours(-1) })
        foreach ($file in $leftovers) {
            # Another install can delete it first, and then Remove-Item can throw in PowerShell 7,
            # whatever its -ErrorAction.
            try { Remove-Item -LiteralPath $file.FullName } catch { }
        }
        if ($leftovers | Where-Object { $_.Extension -eq '.old' -and (Test-Path -LiteralPath $_.FullName) }) {
            Write-Host 'note: running dtssh processes keep the previous version until they restart.'
        }

        # Clear the mark-of-the-web so the downloaded exe runs without prompts.
        try { Unblock-File -LiteralPath $target } catch { }
    } else {
        Copy-Item -Force $bin $target
        # Copy-Item doesn't preserve the exec bit on Unix; set it explicitly.
        try { & chmod 755 $target } catch { }
    }
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

$target = Join-Path $dest $binName
Write-Host "Installed: $target"
if ($onWindows) {
    try {
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        if ($userPath -notlike "*$dest*") {
            Write-Host "note: add '$dest' to your PATH, e.g.:"
            Write-Host "  [Environment]::SetEnvironmentVariable('Path', `"$dest;`$env:Path`", 'User')"
        }
    } catch { }
} else {
    $pathParts = ($env:PATH -split ':')
    if ($pathParts -notcontains $dest) {
        Write-Host "note: add '$dest' to your PATH, e.g.:"
        Write-Host "  echo 'export PATH=`"$dest`:`$PATH`"' >> ~/.profile"
    }
}

Write-Host ''
& $target version
Write-Host ''
# doctor exits 1 when it reports a problem, as on a new machine before `dtssh login`.
& {
    $ErrorActionPreference = 'Continue'
    $PSNativeCommandUseErrorActionPreference = $false
    & $target doctor
}
$global:LASTEXITCODE = 0
Write-Host ''
Write-Host 'Next:'
Write-Host '  1. Sign in (once):  dtssh login'
Write-Host '  2. Client:          dtssh discover; ssh <alias>'
Write-Host '     Hosting:         dtssh host'
Write-Host ''
Write-Host "Run 'dtssh login' before 'dtssh host'/'dtssh discover' - both need a signed-in devtunnel session."
