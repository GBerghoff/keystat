# keystat Windows installer
# Usage: irm https://raw.githubusercontent.com/GBerghoff/keystat/main/install.ps1 | iex
# Optional env vars: $env:KEYSTAT_VERSION = "v0.1.0"; $env:KEYSTAT_INSTALL_DIR = "$HOME\.local\bin"; $env:KEYSTAT_NO_MODIFY_PATH = "1"
& {
    $ErrorActionPreference = "Stop"
    $ProgressPreference = "SilentlyContinue"
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $Repo = if ($env:KEYSTAT_GITHUB_REPO -and $env:KEYSTAT_GITHUB_REPO.Trim()) { $env:KEYSTAT_GITHUB_REPO.Trim() } else { "GBerghoff/keystat" }
    $BaseUrl = if ($env:KEYSTAT_BASE_URL -and $env:KEYSTAT_BASE_URL.Trim()) { $env:KEYSTAT_BASE_URL.Trim().TrimEnd('/') } else { "https://github.com/$Repo" }
    $ApiBaseUrl = if ($env:KEYSTAT_API_URL -and $env:KEYSTAT_API_URL.Trim()) { $env:KEYSTAT_API_URL.Trim().TrimEnd('/') } else { "https://api.github.com" }
    $AuthToken = if ($env:GITHUB_TOKEN -and $env:GITHUB_TOKEN.Trim()) { $env:GITHUB_TOKEN.Trim() } elseif ($env:GH_TOKEN -and $env:GH_TOKEN.Trim()) { $env:GH_TOKEN.Trim() } else { "" }

    $Binary = "keystat.exe"
    $RawVersion = if ($env:KEYSTAT_VERSION) { $env:KEYSTAT_VERSION.Trim() } elseif ($env:VERSION) { $env:VERSION.Trim() } else { "" }
    $Version = $RawVersion

    $rawInstallDir = if ($env:KEYSTAT_INSTALL_DIR -and $env:KEYSTAT_INSTALL_DIR.Trim()) {
        $env:KEYSTAT_INSTALL_DIR
    } elseif ($env:INSTALL_DIR -and $env:INSTALL_DIR.Trim()) {
        $env:INSTALL_DIR
    } elseif ($env:LOCALAPPDATA) {
        Join-Path $env:LOCALAPPDATA "keystat\bin"
    } elseif ($HOME) {
        Join-Path $HOME ".local\bin"
    } else {
        throw "Cannot determine default install directory: set `$env:KEYSTAT_INSTALL_DIR."
    }
    $InstallDir = $rawInstallDir.Trim().Trim('"').Trim()
    if ($InstallDir -eq "~") {
        if (-not $HOME) { throw "Cannot expand '~' in install directory: `$HOME is not set." }
        $InstallDir = $HOME
    } elseif ($InstallDir.StartsWith("~\") -or $InstallDir.StartsWith("~/")) {
        if (-not $HOME) { throw "Cannot expand '~' in install directory: `$HOME is not set." }
        $InstallDir = Join-Path $HOME $InstallDir.Substring(2)
    }
    $InstallDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallDir)
    if ($InstallDir.Length -gt 3 -or $InstallDir -notmatch '^[A-Za-z]:\\$') {
        $InstallDir = $InstallDir.TrimEnd('\', '/')
    }

    $archEnv = [Environment]::GetEnvironmentVariable("PROCESSOR_ARCHITECTURE", [EnvironmentVariableTarget]::Machine)
    if (-not $archEnv) {
        $archEnv = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    }
    switch ($archEnv.ToUpperInvariant()) {
        "AMD64" { $Arch = "amd64" }
        "ARM64" { $Arch = "arm64" }
        default { throw "Unsupported Windows architecture: $archEnv" }
    }

    if (-not $Version -or $Version -eq "latest") {
        # Resolve latest tag via HTTP 302 redirect to avoid 60/hr api.github.com rate limits.
        $req = [System.Net.HttpWebRequest]::Create("$BaseUrl/releases/latest")
        $req.AllowAutoRedirect = $false
        $req.UserAgent = "keystat-installer"
        $resp = $null
        try {
            $resp = $req.GetResponse()
        } catch [System.Net.WebException] {
            $resp = $_.Exception.Response
        }
        if ($resp -and $resp.Headers["Location"]) {
            $loc = $resp.Headers["Location"]
            $resp.Close()
            if ($loc -match "/releases/tag/([^/?#]+)") {
                $Version = $Matches[1]
            }
        } elseif ($resp) {
            $resp.Close()
        }
        if ((-not $Version -or $Version -eq "latest") -and $AuthToken) {
            $headers = @{
                "User-Agent"    = "keystat-installer"
                "Accept"        = "application/vnd.github+json"
                "Authorization" = "Bearer $AuthToken"
            }
            try {
                $release = Invoke-RestMethod -Uri "$ApiBaseUrl/repos/$Repo/releases/latest" -Headers $headers
                $Version = $release.tag_name
            } catch {
            }
        }
    }

    $Version = $Version -replace '^[vV]', ''
    if (-not $Version -or $Version -eq 'latest' -or $Version -notmatch '^[0-9A-Za-z._+-]+$') {
        if ($RawVersion -and $RawVersion -ne 'latest') {
            throw "Invalid keystat version '$RawVersion' (expected e.g. v0.1.0)."
        }
        throw "Failed to resolve latest keystat release tag (set `$env:KEYSTAT_VERSION to install a specific tag)."
    }

    $VerNoV = $Version
    $Tag = "v$VerNoV"
    $ArchiveName = "keystat_${VerNoV}_windows_${Arch}.zip"
    $DownloadBaseUrl = "$BaseUrl/releases/download/$Tag"

    $TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("keystat-install-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

    try {
        $ArchivePath = Join-Path $TempDir $ArchiveName
        $ChecksumsPath = Join-Path $TempDir "checksums.txt"
        $assetUrls = $null
        $downloadAsset = {
            param([string]$AssetUrl, [string]$OutFile)
            $aReq = [System.Net.HttpWebRequest]::Create($AssetUrl)
            $aReq.AllowAutoRedirect = $false
            $aReq.UserAgent = "keystat-installer"
            $aReq.Accept = "application/octet-stream"
            $aReq.Headers["Authorization"] = "Bearer $AuthToken"
            $aResp = $null
            try {
                $aResp = $aReq.GetResponse()
            } catch [System.Net.WebException] {
                $errResp = $_.Exception.Response
                if ($errResp -and [int]$errResp.StatusCode -ge 300 -and [int]$errResp.StatusCode -lt 400) {
                    $aResp = $errResp
                } else {
                    throw
                }
            }
            $redirectUrl = $null
            try {
                $code = [int]$aResp.StatusCode
                if ($code -ge 300 -and $code -lt 400 -and $aResp.Headers["Location"]) {
                    $locHeader = $aResp.Headers["Location"]
                    $redirectUri = $null
                    if ([System.Uri]::TryCreate([System.Uri]$AssetUrl, $locHeader, [ref]$redirectUri)) {
                        $redirectUrl = $redirectUri.AbsoluteUri
                    } else {
                        $redirectUrl = $locHeader
                    }
                } else {
                    $inStream = $aResp.GetResponseStream()
                    $outStream = [System.IO.File]::Create($OutFile)
                    try {
                        $inStream.CopyTo($outStream)
                    } finally {
                        $outStream.Dispose()
                    }
                }
            } finally {
                $aResp.Close()
            }
            if ($redirectUrl) {
                Invoke-WebRequest -Uri $redirectUrl -OutFile $OutFile -UseBasicParsing
            }
        }

        Write-Host "Downloading keystat $Tag (windows/$Arch)..."
        $downloaded = $false
        try {
            Invoke-WebRequest -Uri "$DownloadBaseUrl/$ArchiveName" -OutFile $ArchivePath -UseBasicParsing
            Invoke-WebRequest -Uri "$DownloadBaseUrl/checksums.txt" -OutFile $ChecksumsPath -UseBasicParsing
            $downloaded = $true
        } catch {
            $statusCode = $null
            if ($_.Exception -is [System.Net.WebException] -and $_.Exception.Response) {
                $statusCode = [int]$_.Exception.Response.StatusCode
            } elseif ($_.Exception.PSObject.Properties["Response"] -and $_.Exception.Response -and $_.Exception.Response.PSObject.Properties["StatusCode"]) {
                $statusCode = [int]$_.Exception.Response.StatusCode
            }
            if (-not ($AuthToken -and ($statusCode -eq 404 -or $statusCode -eq 401 -or $statusCode -eq 403))) {
                throw
            }
        }

        if (-not $downloaded) {
            $apiHeaders = @{
                "User-Agent"    = "keystat-installer"
                "Accept"        = "application/vnd.github+json"
                "Authorization" = "Bearer $AuthToken"
            }
            $relInfo = Invoke-RestMethod -Uri "$ApiBaseUrl/repos/$Repo/releases/tags/v$Version" -Headers $apiHeaders
            $assetUrls = @{}
            if ($relInfo -and $relInfo.assets) {
                foreach ($asset in $relInfo.assets) {
                    if ($asset.name -and $asset.url) {
                        $assetUrls[[string]$asset.name] = [string]$asset.url
                    }
                }
            }
            if (-not $assetUrls.ContainsKey($ArchiveName)) {
                throw "Release asset '$ArchiveName' not found in $Repo release $Tag."
            }
            if (-not $assetUrls.ContainsKey("checksums.txt")) {
                throw "Release asset 'checksums.txt' not found in $Repo release $Tag."
            }

            & $downloadAsset $assetUrls[$ArchiveName] $ArchivePath
            & $downloadAsset $assetUrls["checksums.txt"] $ChecksumsPath
        }

        if (Get-Command cosign -ErrorAction SilentlyContinue) {
            $BundleName = "checksums.txt.sigstore.json"
            $BundlePath = Join-Path $TempDir $BundleName
            $bundleFetched = $false
            try {
                Invoke-WebRequest -Uri "$DownloadBaseUrl/$BundleName" -OutFile $BundlePath -UseBasicParsing
                $bundleFetched = $true
            } catch {
                if ($AuthToken) {
                    if ($null -eq $assetUrls) {
                        $apiHeaders = @{
                            "User-Agent"    = "keystat-installer"
                            "Accept"        = "application/vnd.github+json"
                            "Authorization" = "Bearer $AuthToken"
                        }
                        try {
                            $relInfo = Invoke-RestMethod -Uri "$ApiBaseUrl/repos/$Repo/releases/tags/v$Version" -Headers $apiHeaders
                            $assetUrls = @{}
                            if ($relInfo -and $relInfo.assets) {
                                foreach ($asset in $relInfo.assets) {
                                    if ($asset.name -and $asset.url) {
                                        $assetUrls[[string]$asset.name] = [string]$asset.url
                                    }
                                }
                            }
                        } catch {
                        }
                    }
                    if ($assetUrls -and $assetUrls.ContainsKey($BundleName)) {
                        & $downloadAsset $assetUrls[$BundleName] $BundlePath
                        $bundleFetched = $true
                    }
                }
            }
            if ($bundleFetched) {
                Write-Host "Verifying checksums.txt signature with cosign..."
                $cosignArgs = @(
                    "verify-blob",
                    "--bundle", $BundlePath,
                    "--certificate-identity-regexp", '^https://github\.com/GBerghoff/keystat/\.github/workflows/release\.yml@refs/tags/v.*$',
                    "--certificate-oidc-issuer", 'https://token.actions.githubusercontent.com'
                )
                $cosignHelp = (& cosign verify-blob --help 2>&1 | Out-String)
                if ($cosignHelp -match "--new-bundle-format") {
                    $cosignArgs += "--new-bundle-format"
                }
                $cosignArgs += $ChecksumsPath
                & cosign @cosignArgs | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    throw "Cosign signature verification failed for checksums.txt."
                }
            } else {
                Write-Host "Note: $BundleName not found; skipping Cosign signature verification."
            }
        }

        $Expected = $null
        foreach ($line in Get-Content -LiteralPath $ChecksumsPath) {
            if ($line -match ("^\s*([0-9a-fA-F]{64})\s+\*?" + [regex]::Escape($ArchiveName) + "\s*$")) {
                $Expected = $Matches[1].ToLowerInvariant()
                break
            }
        }
        if (-not $Expected) {
            throw "Checksum entry for $ArchiveName not found in checksums.txt."
        }

        $Actual = (Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($Actual -ne $Expected) {
            throw "Checksum mismatch for $ArchiveName (expected $Expected, got $Actual)."
        }

        Expand-Archive -LiteralPath $ArchivePath -DestinationPath $TempDir -Force
        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        $SrcPath = Join-Path $TempDir $Binary
        $DestPath = Join-Path $InstallDir $Binary
        $OldPath = "$DestPath.old"
        if (Test-Path -LiteralPath $OldPath) {
            Remove-Item -Force -LiteralPath $OldPath -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $OldPath) {
                $OldPath = "$DestPath.old.$PID"
            }
        }
        $MovedExisting = $false
        if (Test-Path -LiteralPath $DestPath) {
            Move-Item -Force -LiteralPath $DestPath -Destination $OldPath
            $MovedExisting = $true
        }
        try {
            Copy-Item -LiteralPath $SrcPath -Destination $DestPath -Force
        } catch {
            if ($MovedExisting -and -not (Test-Path -LiteralPath $DestPath) -and (Test-Path -LiteralPath $OldPath)) {
                Move-Item -Force -LiteralPath $OldPath -Destination $DestPath -ErrorAction SilentlyContinue
            }
            throw
        }
        if ($MovedExisting) {
            Remove-Item -Force -LiteralPath $OldPath -ErrorAction SilentlyContinue
        }
        Unblock-File -LiteralPath $DestPath -ErrorAction SilentlyContinue

        $normalizePathEntry = {
            param([string]$Entry)
            if (-not $Entry) { return "" }
            $p = $Entry.Trim().Trim('"').Trim()
            if (-not $p) { return "" }
            $p = [Environment]::ExpandEnvironmentVariables($p)
            $p = $p.Trim().Trim('"').Trim()
            $p = $p -replace '/', '\'
            if ($p.Length -gt 3 -or $p -notmatch '^[A-Za-z]:\\$') {
                $p = $p.TrimEnd('\')
            }
            return $p
        }

        $normInstall = & $normalizePathEntry $InstallDir
        $noModifyPath = $env:KEYSTAT_NO_MODIFY_PATH -and ($env:KEYSTAT_NO_MODIFY_PATH.Trim() -match '^(1|true|yes)$')

        if (-not $noModifyPath) {
            $rawMachinePath = ""
            try {
                $machineKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SYSTEM\CurrentControlSet\Control\Session Manager\Environment", $false)
                if ($machineKey) {
                    try {
                        $mVal = $machineKey.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                        if ($null -ne $mVal) { $rawMachinePath = [string]$mVal }
                    } finally {
                        $machineKey.Dispose()
                    }
                }
            } catch {
            }

            $regKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
            try {
                $rawUserPath = ""
                if ($regKey) {
                    $val = $regKey.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    if ($null -ne $val) { $rawUserPath = [string]$val }
                }
                $userSegments = @($rawUserPath -split ';' | Where-Object { $_.Trim() -ne "" })
                $machineSegments = @($rawMachinePath -split ';' | Where-Object { $_.Trim() -ne "" })
                $alreadyPresent = $false
                foreach ($seg in (@($userSegments) + @($machineSegments))) {
                    $normSeg = & $normalizePathEntry $seg
                    if ($normSeg -and [string]::Equals($normSeg, $normInstall, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $alreadyPresent = $true
                        break
                    }
                }
                if (-not $alreadyPresent -and $regKey) {
                    $newSegments = @($userSegments) + @($InstallDir)
                    $newPath = ($newSegments -join ';')
                    $regKey.SetValue("Path", $newPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
                    try {
                        if (-not ("KeystatNative.EnvBroadcast" -as [type])) {
                            Add-Type -Namespace KeystatNative -Name EnvBroadcast -MemberDefinition '[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);'
                        }
                        $resPtr = [UIntPtr]::Zero
                        [void][KeystatNative.EnvBroadcast]::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, "Environment", 0x0002, 5000, [ref]$resPtr)
                    } catch {
                    }
                    Write-Host "Added $InstallDir to user PATH (open a new terminal to pick it up)."
                }
            } finally {
                if ($regKey) { $regKey.Dispose() }
            }
        }

        $procSegments = @($env:Path -split ';' | Where-Object { $_.Trim() -ne "" })
        $inProc = $false
        foreach ($seg in $procSegments) {
            $normSeg = & $normalizePathEntry $seg
            if ($normSeg -and [string]::Equals($normSeg, $normInstall, [System.StringComparison]::OrdinalIgnoreCase)) {
                $inProc = $true
                break
            }
        }
        if (-not $inProc) {
            $env:Path = if ($env:Path) { "$env:Path;$InstallDir" } else { $InstallDir }
        }
        if ($env:GITHUB_PATH) {
            [System.IO.File]::AppendAllLines($env:GITHUB_PATH, [string[]]@($InstallDir), (New-Object System.Text.UTF8Encoding($false)))
        }

        Write-Host "Installed keystat $Tag to $DestPath"
        Write-Host "Run 'keystat --help' to get started."
    } finally {
        Remove-Item -Recurse -Force -LiteralPath $TempDir -ErrorAction SilentlyContinue
    }
}
