# Prüft das Setup von der Installation bis zur Deinstallation, mit virtuellen
# Platten statt echter. Nur für Wegwerf-Rechner wie die von GitHub Actions:
# Das Skript braucht Adminrechte und entfernt apfs-mount am Ende wieder.
param(
    [Parameter(Mandatory)] [string]$Setup,
    [string]$WorkDir = (Join-Path ([IO.Path]::GetTempPath()) 'apfs-mount-test')
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$root = Split-Path $PSScriptRoot
$images = Join-Path $root 'testdata\dfvfs'
$app = Join-Path $env:ProgramFiles 'apfs-mount\apfs-mount.exe'
New-Item -ItemType Directory -Force $WorkDir | Out-Null

function Assert($Condition, [string]$What) {
    if (-not $Condition) { throw "Fehlgeschlagen: $What" }
    Write-Host "ok  $What"
}

function Wait-Until([scriptblock]$Condition, [string]$What, [int]$Seconds = 20) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while (-not (& $Condition)) {
        if ($watch.Elapsed.TotalSeconds -gt $Seconds) {
            Write-Host (Get-AppStatus)
            throw "Zeit abgelaufen: $What"
        }
        Start-Sleep -Milliseconds 200
    }
    Write-Host "ok  $What ($([Math]::Round($watch.Elapsed.TotalSeconds, 1)) s)"
}

function Get-AppStatus { (& $app status) -join "`n" }

# Laufwerk „X:\“ eines Volumes, falls eingebunden
function Get-Root([string]$Name) {
    if ((Get-AppStatus) -match "(?m)^([A-Z]):  $([regex]::Escape($Name))  \(") { "$($Matches[1]):\" }
}

function Install-App([string]$Log) {
    $arguments = '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=$(Join-Path $WorkDir $Log)"
    $p = Start-Process $Setup $arguments -PassThru -Wait
    Assert ($p.ExitCode -eq 0) "Setup endet mit Code 0 ($Log)"
    Assert ((Get-Service apfs-mount).Status -eq 'Running') 'Dienst läuft'
}

# Virtuelle Platte aus einem Test-Image. Enthält das Image schon eine
# Partitionstabelle vom Mac, füllt es die ganze Platte. Sonst kommt es in eine
# eigene APFS-Partition.
function New-ApfsDisk([string]$Name, [string]$Image) {
    $vhd = Join-Path $WorkDir "$Name.vhd"
    $data = [IO.File]::ReadAllBytes((Join-Path $images $Image))
    $wholeDisk = [Text.Encoding]::ASCII.GetString($data, 512, 8) -eq 'EFI PART'
    $size = if ($wholeDisk) { $data.Length / 1MB } else { 32 }
    "create vdisk file=`"$vhd`" maximum=$size type=fixed" | diskpart | Out-Null
    $number = (Mount-DiskImage $vhd -NoDriveLetter -PassThru | Get-DiskImage).Number
    $offset = 0
    if (-not $wholeDisk) {
        Initialize-Disk $number -PartitionStyle GPT
        $offset = (New-Partition $number -Size 8MB -GptType '{7c3457ef-0000-11aa-aa11-00306543ecac}').Offset
    }
    $disk = [IO.File]::Open("\\.\PhysicalDrive$number", 'Open', 'ReadWrite', 'ReadWrite')
    [void]$disk.Seek($offset, 'Begin')
    $disk.Write($data, 0, $data.Length)
    $disk.Dispose()
    Dismount-DiskImage $vhd | Out-Null
    $vhd
}
# Frische Installation
$fresh = -not (Test-Path "${env:ProgramFiles(x86)}\WinFsp")
Assert (-not (Get-Service apfs-mount -ErrorAction Ignore)) 'Dienst fehlt vor der Installation'
$plain = New-ApfsDisk 'plain' 'apfs.raw'
$secret = New-ApfsDisk 'secret' 'apfs_encrypted.dmg'
Install-App 'install.log'
if ($fresh) { Assert (Test-Path "${env:ProgramFiles(x86)}\WinFsp\bin\winfsp-x64.dll") 'WinFsp wurde mitinstalliert' }
Assert ((Get-AppStatus) -match 'keine APFS-Platte') 'Ohne Platte ist nichts eingebunden'

# Anstecken, lesen, abziehen
Mount-DiskImage $plain | Out-Null
Wait-Until { Get-Root 'apfs_test' } 'Platte erscheint nach dem Anstecken'
$drive = Get-Root 'apfs_test'
Assert ((Get-Content "${drive}passwords.txt" -TotalCount 1) -eq 'place,user,password') 'Datei ist lesbar'
Assert ((Get-Content "${drive}a_link" -Raw).Length -gt 0) 'Symlink führt zur Datei'
# Das Skript läuft mit Adminrechten, auch sie dürfen nichts ändern.
$changes = [ordered]@{
    'Anlegen'      = { [IO.File]::WriteAllText("${drive}neu.txt", 'x') }
    'Überschreiben' = { [IO.File]::WriteAllText("${drive}passwords.txt", 'x') }
    'Anhängen'     = { [IO.File]::AppendAllText("${drive}passwords.txt", 'x') }
    'Umbenennen'   = { [IO.File]::Move("${drive}passwords.txt", "${drive}anders.txt") }
    'Löschen'      = { [IO.File]::Delete("${drive}passwords.txt") }
    'Attribute'    = { [IO.File]::SetAttributes("${drive}passwords.txt", 'Hidden') }
    'Ordner'       = { [void][IO.Directory]::CreateDirectory("${drive}neu") }
}
foreach ($change in $changes.GetEnumerator()) {
    $denied = try { & $change.Value; $false } catch { $true }
    Assert $denied "$($change.Key) ist nicht möglich"
}
Assert ((Get-Content "${drive}passwords.txt" -TotalCount 1) -eq 'place,user,password') 'Datei ist danach unverändert'
Dismount-DiskImage $plain | Out-Null
Wait-Until { -not (Test-Path $drive) } 'Laufwerk verschwindet nach dem Abziehen'

# Verschlüsselte Platte
Mount-DiskImage $secret | Out-Null
Wait-Until { (Get-AppStatus) -match '„SingleVolume“ ist gesperrt' } 'Verschlüsselte Platte wird als gesperrt gemeldet'
$answer = 'falsch', 'apfs-TEST' | & $app unlock
Assert ($answer -match 'Das Passwort stimmt nicht') 'Falsches Passwort wird abgelehnt'
$drive = Get-Root 'SingleVolume'
Assert $drive 'Richtiges Passwort öffnet das Volume'
Assert ((Get-Content "${drive}a_link" -Raw).StartsWith('This is a text file.')) 'Verschlüsselte Datei ist lesbar'

# Zwei Platten, dann auswerfen
Mount-DiskImage $plain | Out-Null
Wait-Until { Get-Root 'apfs_test' } 'Zweite Platte erscheint'
Assert (Get-Root 'SingleVolume') 'Erste Platte bleibt dabei geöffnet'
& $app eject | Out-Null
Assert (-not (Test-Path $drive)) 'Auswerfen entfernt die Laufwerke'
Start-Sleep -Seconds 3
Assert ((Get-AppStatus) -match 'keine APFS-Platte') 'Ausgeworfene Platten kommen nicht von selbst wieder'
"" | & $app connect | Out-Null
Assert (Get-Root 'apfs_test') 'Wiedereinbinden holt die Platte ohne Anstecken zurück'
Assert ((Get-AppStatus) -match '„SingleVolume“ ist gesperrt') 'Die verschlüsselte Platte ist danach wieder gesperrt'
& $app eject | Out-Null
Dismount-DiskImage $plain | Out-Null
Dismount-DiskImage $secret | Out-Null
Start-Sleep -Seconds 1
Mount-DiskImage $plain | Out-Null
Wait-Until { Get-Root 'apfs_test' } 'Nach erneutem Anstecken ist die Platte wieder da'

# Neustart des Dienstes und Update über die laufende Version
Restart-Service apfs-mount
Wait-Until { Get-Root 'apfs_test' } 'Dienst findet beim Start schon angesteckte Platten'
Install-App 'update.log'
Wait-Until { Get-Root 'apfs_test' } 'Platte ist nach dem Update wieder da'

# Absturz: Windows startet den Dienst neu
Stop-Process -Name apfs-mount -Force
Wait-Until { (Get-Service apfs-mount).Status -eq 'Running' -and (Get-Root 'apfs_test') } 'Dienst startet nach einem Absturz neu'

# Deinstallation
$drive = Get-Root 'apfs_test'
Start-Process (Join-Path (Split-Path $app) 'unins000.exe') '/VERYSILENT', '/SUPPRESSMSGBOXES' -Wait
Wait-Until { -not (Test-Path $app) } 'Programm ist entfernt'
Assert (-not (Get-Service apfs-mount -ErrorAction Ignore)) 'Dienst ist entfernt'
Assert (-not (Test-Path $drive)) 'Laufwerk ist weg'
Dismount-DiskImage $plain | Out-Null
Write-Host "`nAlles bestanden."
