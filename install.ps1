# PluginGuard One-Line Installer for Windows (PowerShell 5.1+ and PowerShell 7+)
# Usage (recommended pinned release tag):
#   $env:PLUGIN_GUARD_VERSION='v1.0.0'; irm https://raw.githubusercontent.com/saintose1/plugin-guard/v1.0.0/install.ps1 | iex
#
# Optional environment variables:
#   $env:PLUGIN_GUARD_VERSION     = "latest" (or e.g. "v1.0.0")
#   $env:PLUGIN_GUARD_INSTALL_DIR = "$env:LOCALAPPDATA\Programs\PluginGuard"
#   $env:PLUGIN_GUARD_NO_TRAY     = "1"  (skip installing plugin-guard-tray.exe)

& {
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    # Ensure TLS 1.2 is enabled on Windows PowerShell 5.1
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch {
        # PowerShell 7+ manages TLS automatically
    }

    $repo = 'saintose1/plugin-guard'
    $headers = @{ 'User-Agent' = 'plugin-guard-installer' }

    function Resolve-LatestTag {
        param([string]$Repository, [hashtable]$RequestHeaders)
        # Prefer GitHub web redirect to avoid the 60 req/hr unauthenticated REST API rate limit.
        try {
            $req = [System.Net.HttpWebRequest]::Create("https://github.com/$Repository/releases/latest")
            $req.Method = 'HEAD'
            $req.AllowAutoRedirect = $false
            $req.UserAgent = 'plugin-guard-installer'
            $req.Timeout = 15000
            $resp = $req.GetResponse()
            try {
                $loc = $resp.Headers['Location']
            } finally {
                $resp.Close()
            }
            if ($loc -and ($loc -match '/releases/tag/([^/?#]+)$')) {
                return [string]$Matches[1]
            }
        } catch [System.Net.WebException] {
            if ($_.Exception.Response) {
                $loc = $_.Exception.Response.Headers['Location']
                $_.Exception.Response.Close()
                if ($loc -and ($loc -match '/releases/tag/([^/?#]+)$')) {
                    return [string]$Matches[1]
                }
            }
        } catch {
            # Fall back to GitHub REST API below.
        }
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repository/releases/latest" -Headers $RequestHeaders
        if (-not $release -or -not $release.tag_name) {
            throw 'Unable to determine latest PluginGuard release tag from GitHub.'
        }
        return [string]$release.tag_name
    }

    function Get-WindowsArch {
        $rawArch = ''
        try {
            $rawArch = [string][System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
        } catch {
            $rawArch = [string]$env:PROCESSOR_ARCHITECTURE
        }
        switch -Regex ($rawArch.ToUpperInvariant()) {
            'ARM64'            { return 'arm64' }
            'AMD64|X64|X86_64' { return 'amd64' }
            default            { throw "Unsupported Windows CPU architecture '$rawArch' (expected amd64 or arm64)." }
        }
    }

    $requestedVersion = if ($env:PLUGIN_GUARD_VERSION) { $env:PLUGIN_GUARD_VERSION.Trim() } else { 'latest' }
    $installDir = if ($env:PLUGIN_GUARD_INSTALL_DIR) {
        $env:PLUGIN_GUARD_INSTALL_DIR.Trim()
    } else {
        Join-Path $env:LOCALAPPDATA 'Programs\PluginGuard'
    }
    $skipTray = ($env:PLUGIN_GUARD_NO_TRAY -eq '1') -or ($env:PLUGIN_GUARD_NO_TRAY -ieq 'true')

    if ($requestedVersion -ieq 'latest') {
        Write-Host 'Resolving latest PluginGuard release from GitHub...'
        $tag = Resolve-LatestTag -Repository $repo -RequestHeaders $headers
    } else {
        $tag = if ($requestedVersion.StartsWith('v')) { $requestedVersion } else { "v$requestedVersion" }
    }

    if ($tag -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z._-]+)?$') {
        throw "Invalid release version tag '$tag'."
    }

    $arch = Get-WindowsArch
    $baseUrl = "https://github.com/$repo/releases/download/$tag"
    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("plugin-guard-install-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

    try {
        $sumsPath = Join-Path $tempDir 'SHA256SUMS.txt'
        Write-Host "Downloading SHA256SUMS.txt ($tag)..."
        Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS.txt" -OutFile $sumsPath -Headers $headers -UseBasicParsing

        $expectedHashes = @{}
        foreach ($line in @(Get-Content -Path $sumsPath)) {
            $trimmed = $line.Trim()
            if ($trimmed -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
                $expectedHashes[$Matches[2].Trim()] = $Matches[1].ToLowerInvariant()
            }
        }
        if ($expectedHashes.Count -eq 0) {
            throw 'SHA256SUMS.txt contained no valid SHA-256 entries.'
        }

        $cliRemote = "plugin-guard-windows-$arch.exe"
        if ($arch -eq 'arm64' -and -not $expectedHashes.ContainsKey($cliRemote) -and $expectedHashes.ContainsKey('plugin-guard-windows-amd64.exe')) {
            Write-Warning "Release $tag does not publish a native arm64 CLI binary; falling back to amd64 emulation."
            $cliRemote = 'plugin-guard-windows-amd64.exe'
        }
        $assets = @(
            @{ Remote = $cliRemote; Local = 'plugin-guard.exe' }
        )
        if (-not $skipTray) {
            $trayRemote = "plugin-guard-tray-windows-$arch.exe"
            if (-not $expectedHashes.ContainsKey($trayRemote)) {
                $trayRemote = 'plugin-guard-tray-windows-amd64.exe'
            }
            $assets += @{ Remote = $trayRemote; Local = 'plugin-guard-tray.exe' }
        }

        $verifiedFiles = @()
        foreach ($asset in $assets) {
            $remoteName = $asset.Remote
            if (-not $expectedHashes.ContainsKey($remoteName)) {
                throw "SHA256SUMS.txt does not contain a checksum entry for '$remoteName'."
            }

            $dlPath = Join-Path $tempDir $remoteName
            Write-Host "Downloading $remoteName ($tag)..."
            Invoke-WebRequest -Uri "$baseUrl/$remoteName" -OutFile $dlPath -Headers $headers -UseBasicParsing

            $actualHash = (Get-FileHash -Path $dlPath -Algorithm SHA256).Hash.ToLowerInvariant()
            $expectedHash = $expectedHashes[$remoteName]
            if ($actualHash -ne $expectedHash) {
                throw "SHA-256 verification failed for '$remoteName'. Expected $expectedHash, got $actualHash. Aborting without installing."
            }
            Write-Host "  Verified SHA-256: $actualHash"
            $verifiedFiles += @{ TempPath = $dlPath; TargetName = $asset.Local }
        }

        # Verify CLI executable BEFORE touching $installDir.
        $cliStaged = ($verifiedFiles | Where-Object { $_.TargetName -eq 'plugin-guard.exe' } | Select-Object -First 1).TempPath
        $installedVersion = (& $cliStaged --version).Trim()
        if ($LASTEXITCODE -ne 0 -or -not $installedVersion) {
            throw 'Downloaded plugin-guard.exe failed self-check (--version). Aborting without modifying installation.'
        }

        if (-not (Test-Path -LiteralPath $installDir)) {
            New-Item -ItemType Directory -Path $installDir -Force | Out-Null
        }

        # Transactional multi-binary swap with rollback so a sharing violation on the second
        # executable (e.g. running plugin-guard-tray.exe) never leaves mixed versions installed.
        $txId = [Guid]::NewGuid().ToString('N').Substring(0, 8)
        $stagedPairs = @()
        $swapped = @()
        try {
            foreach ($item in $verifiedFiles) {
                $destPath = Join-Path $installDir $item.TargetName
                $newPath = Join-Path $installDir (".{0}.new-{1}" -f $item.TargetName, $txId)
                $prevPath = Join-Path $installDir (".{0}.prev-{1}" -f $item.TargetName, $txId)
                Copy-Item -LiteralPath $item.TempPath -Destination $newPath -Force
                $stagedPairs += @{ Dest = $destPath; New = $newPath; Prev = $prevPath; HadPrev = $false }
            }

            foreach ($pair in $stagedPairs) {
                if (Test-Path -LiteralPath $pair.Dest) {
                    Move-Item -LiteralPath $pair.Dest -Destination $pair.Prev -Force
                    $pair.HadPrev = $true
                }
                Move-Item -LiteralPath $pair.New -Destination $pair.Dest -Force
                $swapped += $pair
            }

            foreach ($pair in $swapped) {
                if ($pair.HadPrev -and (Test-Path -LiteralPath $pair.Prev)) {
                    Remove-Item -LiteralPath $pair.Prev -Force -ErrorAction SilentlyContinue
                }
            }
        } catch {
            Write-Warning "Installation interrupted ($($_.Exception.Message)); rolling back to keep binaries consistent."
            for ($i = $swapped.Count - 1; $i -ge 0; $i--) {
                $pair = $swapped[$i]
                try {
                    if (Test-Path -LiteralPath $pair.Dest) {
                        Remove-Item -LiteralPath $pair.Dest -Force -ErrorAction SilentlyContinue
                    }
                    if ($pair.HadPrev -and (Test-Path -LiteralPath $pair.Prev)) {
                        Move-Item -LiteralPath $pair.Prev -Destination $pair.Dest -Force
                    }
                } catch {
                    # Best-effort rollback for remaining items.
                }
            }
            foreach ($pair in $stagedPairs) {
                if (Test-Path -LiteralPath $pair.New) {
                    Remove-Item -LiteralPath $pair.New -Force -ErrorAction SilentlyContinue
                }
                if ($pair.HadPrev -and (Test-Path -LiteralPath $pair.Prev) -and -not (Test-Path -LiteralPath $pair.Dest)) {
                    Move-Item -LiteralPath $pair.Prev -Destination $pair.Dest -Force -ErrorAction SilentlyContinue
                }
            }
            throw "Failed to update PluginGuard binaries cleanly (close running plugin-guard-tray.exe and retry): $($_.Exception.Message)"
        }

        # Idempotently add $installDir to HKCU:\Environment\Path while preserving raw unexpanded strings and value kind.
        $normalizedInstallDir = $installDir.TrimEnd('\', '/')
        $expandedInstallDir = [Environment]::ExpandEnvironmentVariables($normalizedInstallDir).TrimEnd('\', '/')
        $envKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
        if ($null -eq $envKey) {
            $envKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
        }
        try {
            $rawUserPath = $envKey.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $pathKind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            if ($null -ne $rawUserPath) {
                try {
                    $pathKind = $envKey.GetValueKind('Path')
                } catch {
                    $pathKind = [Microsoft.Win32.RegistryValueKind]::ExpandString
                }
            }
            $rawStr = if ($null -ne $rawUserPath) { [string]$rawUserPath } else { '' }
            $rawSegments = @($rawStr -split ';')

            $alreadyInPath = $false
            foreach ($seg in $rawSegments) {
                $trimmedSeg = $seg.Trim()
                if ($trimmedSeg -eq '') { continue }
                $expandedSeg = [Environment]::ExpandEnvironmentVariables($trimmedSeg).TrimEnd('\', '/')
                if ($trimmedSeg.TrimEnd('\', '/') -ieq $normalizedInstallDir -or $expandedSeg -ieq $expandedInstallDir) {
                    $alreadyInPath = $true
                    break
                }
            }

            if (-not $alreadyInPath) {
                if ($rawStr -eq '') {
                    $newUserPath = $normalizedInstallDir
                } elseif ($rawStr.EndsWith(';')) {
                    $newUserPath = $rawStr + $normalizedInstallDir
                } else {
                    $newUserPath = $rawStr + ';' + $normalizedInstallDir
                }
                $envKey.SetValue('Path', $newUserPath, $pathKind)
                Write-Host "Added '$normalizedInstallDir' to User PATH (preserving $pathKind)."
            }
        } finally {
            $envKey.Close()
        }

        $sessionSegments = @(($env:PATH -split ';') | Where-Object { $_.Trim() -ne '' })
        $inSession = $false
        foreach ($seg in $sessionSegments) {
            if ($seg.Trim().TrimEnd('\', '/') -ieq $normalizedInstallDir) {
                $inSession = $true
                break
            }
        }
        if (-not $inSession) {
            $env:PATH = "$normalizedInstallDir;$env:PATH"
        }

        Write-Host ''
        Write-Host "Installed $installedVersion to $installDir"
        Write-Host ''
        Write-Host 'Next steps:'
        Write-Host '  plugin-guard demo --dashboard   # Run the 5-fixture Red-Team demo + Security Console'
        Write-Host '  plugin-guard status             # Inspect all 8 IDE & AI agent ecosystems'
        Write-Host '  plugin-guard bench              # Run the reproducible 50-case accuracy & latency benchmark'
        if (-not $skipTray) {
            Write-Host '  plugin-guard-tray.exe           # Start silent Windows System Tray & native alerts'
        }
        Write-Host ''
    } finally {
        if (Test-Path -LiteralPath $tempDir) {
            Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
