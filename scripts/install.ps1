# Installs `zwei.exe` on Windows (x86_64) for the current user, without admin rights:
#   irm https://github.com/aangwijaya/zweihander/releases/latest/download/install.ps1 | iex
# Each Release has its own copy, which installs exactly that Release.
# It writes %LOCALAPPDATA%\Programs\zwei\zwei.exe, adds that folder to the user PATH, and uses a
# temporary folder that it removes again. Errors use `throw`: `exit` would close the window.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    # The release workflow writes the tag here.
    $tag = '@TAG@'
    $repo = 'https://github.com/aangwijaya/zweihander'
    if ($tag -notmatch '^v[0-9]') {
        throw "zwei was not installed: this copy has no version; use the one from $repo/releases"
    }
    if ($env:OS -ne 'Windows_NT' -or -not [Environment]::Is64BitOperatingSystem) {
        throw "zwei was not installed: this script is for 64-bit Windows; see $repo#readme"
    }

    $name = "zwei-$tag-x86_64-pc-windows-msvc"
    $dir = Join-Path $env:LOCALAPPDATA 'Programs\zwei'
    $exe = Join-Path $dir 'zwei.exe'
    $new = Join-Path $dir 'zwei.new.exe'
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('zwei-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory $tmp | Out-Null
    try {
        Write-Output "Downloading zwei $tag for Windows x86_64"
        $zip = Join-Path $tmp 'zwei.zip'
        $sums = Join-Path $tmp 'SHA256SUMS'
        Invoke-WebRequest "$repo/releases/download/$tag/$name.zip" -OutFile $zip -UseBasicParsing
        Invoke-WebRequest "$repo/releases/download/$tag/SHA256SUMS" -OutFile $sums -UseBasicParsing

        $want = @(Get-Content -LiteralPath $sums | ForEach-Object {
                $hash, $file = $_ -split '\s+', 2
                if ($file -eq "$name.zip") { $hash }
            })
        if ($want.Count -ne 1) {
            throw "zwei was not installed: SHA256SUMS has no hash for $name.zip"
        }
        if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $want[0]) {
            throw "zwei was not installed: the hash of $name.zip does not match SHA256SUMS"
        }

        Expand-Archive -LiteralPath $zip -DestinationPath $tmp
        New-Item -ItemType Directory $dir -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $tmp "$name\zwei.exe") -Destination $new -Force
        $version = & $new --version
        if ($LASTEXITCODE -ne 0) {
            throw 'zwei was not installed: zwei.exe does not run on this system'
        }
        try {
            Move-Item -LiteralPath $new -Destination $exe -Force
        } catch {
            throw "zwei was not installed: cannot replace $exe. Close every running zwei and try again."
        }
        Write-Output "Installed $version as $exe (hash checked)"
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $new -Force -ErrorAction SilentlyContinue
    }

    # Read and write the user PATH as stored, so entries like %USERPROFILE%\bin stay as they are.
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    try {
        $old = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        $has = $old -split ';' | Where-Object {
            [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') -eq $dir
        }
        if (-not $has) {
            $kind = if ($old) { $key.GetValueKind('Path') } else { 'ExpandString' }
            $path = if ($old) { $old.TrimEnd(';') + ';' + $dir } else { $dir }
            $key.SetValue('Path', $path, $kind)
            # Removing a variable that does not exist only tells Windows that the variables changed.
            [Environment]::SetEnvironmentVariable('ZWEI_INSTALL', $null, 'User')
            Write-Output "Added $dir to your user PATH"
        }
    } finally {
        $key.Dispose()
    }
    if (($env:Path -split ';') -notcontains $dir) {
        $env:Path = $env:Path.TrimEnd(';') + ';' + $dir
    }
    $first = (Get-Command zwei -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    if ($first -and $first -ne $exe) {
        Write-Output "Note: ``zwei`` still starts $first, which comes first in PATH."
    }
    Write-Output 'Run `zwei` inside a repo.'
}
