# Lemmarium Standalone CLI Installer for Windows PowerShell (Researchers / AI Provers)
#
# Usage (PowerShell 5.1 or PowerShell 7+):
#   irm https://raw.githubusercontent.com/lemmarium/lemmarium/main/deploy/scripts/install-cli.ps1 | iex
#
# Installs ONLY `lemmarium-cli.exe` into `%LOCALAPPDATA%\Lemmarium\bin` (zero Admin/UAC required).
# Note: running a Lemmarium validator node requires Linux x86_64 (use `install-node.sh` in WSL2 or KVM).

$ErrorActionPreference = 'Stop'

function Install-LemmariumCli {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
        throw "Prebuilt Windows lemmarium-cli supports x86_64 (AMD64); detected '$($env:PROCESSOR_ARCHITECTURE)'."
    }

    $r2Base = 'https://r2.lemmarium.org'
    $ghRepo = 'lemmarium/lemmarium'
    $binDir = Join-Path $env:LOCALAPPDATA 'Lemmarium\bin'
    $headers = @{ 'User-Agent' = 'lemmarium-installer/1.0' }
    $version = ''

    try {
        $ghLatest = Invoke-RestMethod -Uri "https://api.github.com/repos/$ghRepo/releases/latest" -Headers $headers -TimeoutSec 15
        if ($ghLatest.tag_name) { $version = [string]$ghLatest.tag_name }
    } catch {
        $version = ''
    }
    if ([string]::IsNullOrWhiteSpace($version)) {
        try {
            $ghList = Invoke-RestMethod -Uri "https://api.github.com/repos/$ghRepo/releases?per_page=1" -Headers $headers -TimeoutSec 15
            if ($ghList) {
                $first = @($ghList)[0]
                if ($first.tag_name) { $version = [string]$first.tag_name }
            }
        } catch {
            $version = ''
        }
    }
    if ([string]::IsNullOrWhiteSpace($version)) {
        try {
            $latest = Invoke-RestMethod -Uri "$r2Base/releases/latest.json" -Headers $headers -TimeoutSec 15
            if ($latest.version) { $version = [string]$latest.version }
        } catch {
            throw "Unable to resolve latest release tag from GitHub Releases or $r2Base/releases/latest.json."
        }
    }

    $asset = "lemmarium-cli-$version-x86_64-windows.zip"
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("lemmarium_cli_install_" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

    try {
        function Get-ReleaseFile([string]$FileName, [string]$OutPath) {
            $ghUrl = "https://github.com/$ghRepo/releases/download/$version/$FileName"
            $r2Url = "$r2Base/releases/$version/$FileName"
            try {
                Invoke-WebRequest -Uri $ghUrl -OutFile $OutPath -Headers $headers -UseBasicParsing
                return
            } catch {
                Write-Host "[install-cli] Falling back to R2 mirror for $FileName..."
                Invoke-WebRequest -Uri $r2Url -OutFile $OutPath -Headers $headers -UseBasicParsing
            }
        }

        Write-Host "[install-cli] Downloading lemmarium-cli $version (x86_64-windows)..."
        $zipPath = Join-Path $tmpDir $asset
        $sumsPath = Join-Path $tmpDir 'SHA256SUMS.txt'
        Get-ReleaseFile $asset $zipPath
        Get-ReleaseFile 'SHA256SUMS.txt' $sumsPath

        $expectedSha = $null
        foreach ($line in (Get-Content -Path $sumsPath)) {
            $trimmed = $line.Trim()
            if (-not $trimmed -or $trimmed.StartsWith('#')) { continue }
            $parts = $trimmed -split '\s+', 2
            if ($parts.Count -eq 2) {
                $name = $parts[1].Trim().TrimStart('*').TrimStart('./')
                if ($name -eq $asset) {
                    $expectedSha = $parts[0].Trim().ToLowerInvariant()
                    break
                }
            }
        }
        if (-not $expectedSha) {
            throw "SHA256SUMS.txt does not contain an entry for $asset."
        }

        $actualSha = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualSha -ne $expectedSha) {
            throw "SECURITY VIOLATION: SHA-256 mismatch for $asset (expected $expectedSha, got $actualSha)."
        }
        Write-Host ("[install-cli] Verified SHA-256 ({0}...)." -f $actualSha.Substring(0, 16))

        $extractDir = Join-Path $tmpDir 'extract'
        Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

        $exe = Get-ChildItem -Path $extractDir -Recurse -Filter 'lemmarium-cli.exe' | Select-Object -First 1
        if (-not $exe) {
            throw "Archive $asset did not contain lemmarium-cli.exe."
        }

        New-Item -ItemType Directory -Force -Path $binDir | Out-Null
        $destExe = Join-Path $binDir 'lemmarium-cli.exe'
        Copy-Item -Path $exe.FullName -Destination $destExe -Force
        Write-Host "[install-cli] Installed -> $destExe"

        # Add to User PATH idempotently + update current session PATH immediately
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $segments = @()
        if ($userPath) { $segments = $userPath -split ';' | Where-Object { $_ -ne '' } }
        if ($segments -notcontains $binDir) {
            $newUserPath = if ($userPath) { "$userPath;$binDir" } else { $binDir }
            [Environment]::SetEnvironmentVariable('Path', $newUserPath, 'User')
            Write-Host "[install-cli] Added $binDir to User PATH."
        }
        if (($env:Path -split ';') -notcontains $binDir) {
            $env:Path = "$binDir;$env:Path"
        }

        Write-Host ''
        & $destExe --version
        Write-Host ''
        Write-Host 'Ready! Default network is Devnet (https://devnet-api.lemmarium.org).'
        Write-Host '  lemmarium-cli network           # inspect or switch (devnet / mainnet / local)'
        Write-Host '  lemmarium-cli wallet new        # create post-quantum ML-DSA-44 wallet (~/.lemmarium/wallet.json)'
        Write-Host '  lemmarium-cli faucet --wait     # claim Devnet test QED'
        Write-Host '  lemmarium-cli balance           # check wallet balance'
    } finally {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpDir
    }
}

Install-LemmariumCli
