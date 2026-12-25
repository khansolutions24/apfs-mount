# Baut das Programm und daraus das Setup. Braucht Rust und Inno Setup 6.
param(
    # Ordner für Zwischendateien und das fertige Setup
    [string]$OutDir = (Join-Path $PSScriptRoot 'out')
)
$ErrorActionPreference = 'Stop'

$WinFspUrl = 'https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi'
$WinFspSha256 = '36CE01F9EEDBBE6842B7FB4BEDC79D7D4F71983E8ACEB6877B46A07B331C7E19'

function Invoke-Tool([string]$File, [string[]]$Arguments) {
    # Windows PowerShell hält Meldungen auf stderr sonst für Fehler.
    $ErrorActionPreference = 'Continue'
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$File endete mit Code $LASTEXITCODE" }
}

$root = Split-Path $PSScriptRoot
$manifest = Join-Path $root 'Cargo.toml'
New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

# Programm. Der Aufruf im Projektordner sorgt dafür, dass .cargo\config.toml gilt.
Push-Location $root
try {
    Invoke-Tool cargo @('build', '--release', '--locked')
    $metadata = Invoke-Tool cargo @('metadata', '--format-version', '1', '--locked') | Out-String | ConvertFrom-Json
    $used = Invoke-Tool cargo @('tree', '--locked', '-e', 'normal', '--target', 'x86_64-pc-windows-msvc', '--prefix', 'none', '--format', '{p}')
}
finally { Pop-Location }
$app = $metadata.packages | Where-Object { $_.manifest_path -eq $manifest }
$exe = Join-Path $metadata.target_directory 'release\apfs-mount.exe'

# Lizenztexte der eingebauten Bibliotheken
$names = $used | ForEach-Object { ($_ -split ' ')[0..1] -join ' ' } | Sort-Object -Unique
$text = New-Object Text.StringBuilder
[void]$text.AppendLine("apfs-mount enthält die folgenden Bibliotheken.`r`n")
foreach ($package in $metadata.packages | Sort-Object name, version) {
    if ($names -notcontains "$($package.name) v$($package.version)" -or $package.name -eq $app.name) { continue }
    [void]$text.AppendLine(('=' * 78))
    [void]$text.AppendLine("$($package.name) $($package.version) ($($package.license)) $($package.repository)`r`n")
    $files = Get-ChildItem (Split-Path $package.manifest_path) -File |
        Where-Object { $_.Name -match '^(LICEN[CS]E|COPYING|NOTICE|UNLICENSE)' }
    # Bei „MIT oder Apache-2.0“ genügt der kürzere MIT-Text.
    $mit = $files | Where-Object { $_.Name -match 'MIT' }
    if ($mit -and $package.license -match 'MIT') {
        $files = @($mit) + @($files | Where-Object { $_.Name -match 'UNICODE|NOTICE' })
    }
    if (-not $files) { Write-Warning "$($package.name): keine Lizenzdatei" }
    foreach ($file in $files) { [void]$text.AppendLine([IO.File]::ReadAllText($file.FullName)) }
}
$thirdParty = Join-Path $OutDir 'THIRD-PARTY.txt'
[IO.File]::WriteAllText($thirdParty, $text.ToString(), (New-Object Text.UTF8Encoding $true))

# WinFsp, unverändert wie vom Projekt veröffentlicht
$msi = Join-Path $OutDir (Split-Path $WinFspUrl -Leaf)
if (-not (Test-Path $msi)) {
    [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest $WinFspUrl -OutFile $msi -UseBasicParsing
}
if ((Get-FileHash $msi -Algorithm SHA256).Hash -ne $WinFspSha256) {
    throw "$msi hat nicht die erwartete Prüfsumme"
}

# Setup
$iscc = @(
    (Get-Command iscc -ErrorAction Ignore | ForEach-Object Source)
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 fehlt: winget install JRSoftware.InnoSetup' }
Invoke-Tool $iscc @(
    '/Qp', "/DAppVersion=$($app.version)", "/DExe=$exe", "/DWinFspMsi=$msi",
    "/DThirdParty=$thirdParty", "/DOutDir=$OutDir", (Join-Path $PSScriptRoot 'apfs-mount.iss')
) | Out-Host

$setup = Join-Path $OutDir "apfs-mount-$($app.version)-setup.exe"
"$((Get-FileHash $setup -Algorithm SHA256).Hash.ToLower())  $(Split-Path $setup -Leaf)" |
    Set-Content (Join-Path $OutDir 'SHA256SUMS.txt') -Encoding ascii
Get-Item $setup
