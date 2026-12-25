# apfs-mount

Zeigt APFS-Festplatten vom Mac unter Windows als Laufwerk mit eigenem
Buchstaben an. Dateien lassen sich im Explorer und in jedem Programm öffnen und
herunterkopieren.

**Nur lesend:** Das Tool öffnet die Platte ohne Schreibrecht und kann sie nicht
verändern.

## Installieren

Voraussetzung ist Windows 10 oder 11 mit 64 Bit (x64).

1. Unter [Releases](../../releases/latest) die Datei
   `apfs-mount-…-setup.exe` laden und starten.
2. Das Setup ist nicht signiert, deshalb warnt Windows vor einer unbekannten
   App. Weiter geht es mit **Weitere Informationen** und **Trotzdem ausführen**.
   Die Prüfsumme zum Vergleichen steht in `SHA256SUMS.txt`.

Das Setup richtet apfs-mount als Windows-Dienst ein und installiert den Treiber
[WinFsp](https://github.com/winfsp/winfsp), falls er fehlt.

## Benutzen

Mac-Platte anstecken. Sie erscheint nach wenigen Sekunden im Explorer.

- **Verschlüsselte Platten:** Es öffnet sich ein Fenster für das Passwort. Es
  wird nicht gespeichert, die Frage kommt also nach jedem Anstecken und jedem
  Neustart. Wer das Fenster geschlossen hat, findet im Startmenü **APFS-Platte
  entsperren**.
- **Abziehen:** Weil nichts geschrieben wird, kann die Platte jederzeit ab. Hat
  sie noch andere Partitionen, vorher im Startmenü **APFS-Platten auswerfen**
  wählen und die Platte dann in Windows sicher entfernen. **APFS-Platten
  einbinden** holt ausgeworfene Laufwerke zurück.

Bietet Windows an, die Platte zu **initialisieren** oder zu **formatieren**,
bitte ablehnen. Das würde die Daten löschen.

### Befehle

In der Eingabeaufforderung liegt das Programm unter
`"C:\Program Files\apfs-mount\apfs-mount.exe"`.

| Befehl | Wirkung |
| --- | --- |
| `apfs-mount status` | Zeigt eingebundene und gesperrte Volumes und die letzten Fehler |
| `apfs-mount unlock` | Fragt nach Passwörtern für gesperrte Volumes |
| `apfs-mount eject` | Wirft alle Laufwerke aus |
| `apfs-mount connect` | Bindet ausgeworfene Platten wieder ein, ohne sie neu anzustecken |
| `apfs-mount list` | Zeigt angeschlossene APFS-Platten |
| `apfs-mount mount --image platte.raw` | Bindet ein Rohabbild ein, solange das Fenster offen ist |
| `apfs-mount mount --disk 2 --volume Daten --letter M` | Nur das Volume „Daten“ von Platte 2, als `M:` |
| `apfs-mount auto` | Bindet Platten ohne Dienst ein, solange das Fenster offen ist |

## Was geht

- Mehrere Volumes je Platte, externe Platten und macOS-Systemplatten
- APFS (verschlüsselt) und FileVault mit Passwort oder Wiederherstellungsschlüssel
- Komprimierte Dateien von macOS (zlib, LZVN, LZFSE)
- Symlinks, Umlaute, Groß-/Kleinschreibung wie auf dem Volume eingestellt

Zeichen, die Windows in Dateinamen verbietet, werden durch Sonderzeichen
ersetzt, zum Beispiel `:`. Dateien, die am Mac mit einem Punkt beginnen, gelten
als versteckt. Hilfsvolumes wie Preboot und Recovery bleiben ausgeblendet, `auto`
und `mount` zeigen sie mit `--all`.

## Was nicht geht

- Schreiben
- Interne Platten von Macs mit T2- oder Apple-Chip, wenn der Schlüssel im Chip
  steckt. Er lässt sich außerhalb dieses Macs nicht auslesen.
- Fusion Drives
- Platten mit HFS+ (Mac OS Extended), auch viele Time-Machine-Platten vor macOS 11
- Snapshots, also auch ältere Stände von Time Machine auf APFS
- Volumes, deren Verschlüsselung gerade erst ein- oder ausgeschaltet wird
- Dateien mit LZBITMAP-Kompression
- Gepackte DMG-Dateien. Am Mac umwandeln:
  `hdiutil convert datei.dmg -format UDRW -o datei-roh.dmg`

## Sicherheit

Der Dienst läuft als Systemkonto, weil Windows nur so den direkten Zugriff auf
Festplatten erlaubt. Alle angemeldeten Benutzer des PCs können eingebundene
Volumes lesen, auch entsperrte. Die Dateirechte vom Mac gelten unter Windows
nicht.

## Entfernen

In den Windows-Einstellungen unter **Apps** den Eintrag **apfs-mount**
deinstallieren. WinFsp bleibt erhalten, weil auch andere Programme es benutzen
können, und lässt sich dort ebenfalls entfernen.

## Selbst bauen

Mit aktuellem [Rust](https://rustup.rs) (getestet mit 1.100), den Visual Studio
Build Tools und WinFsp 2.x:

```powershell
cargo build --release
```

Das Setup braucht zusätzlich [Inno Setup 6](https://jrsoftware.org/isinfo.php):

```powershell
powershell -ExecutionPolicy Bypass -File installer\build.ps1
```

Meldet der Linker `LNK1104`, ist der Pfad des Projektordners zu lang. Dann hilft
ein kurzer Ausgabeordner:

```powershell
$env:CARGO_TARGET_DIR = 'C:\t\apfs'
```

`cargo test` bindet Test-Images als echte Laufwerke ein. `installer\test.ps1`
prüft das Setup mit virtuellen Platten und ist nur für Wegwerf-Rechner gedacht.
GitHub Actions führt beides bei jeder Änderung aus.

| Datei | Aufgabe |
| --- | --- |
| `src/disks.rs`, `src/device.rs` | Platten finden und lesen |
| `src/partition.rs` | GPT und MBR |
| `src/apfs/` | APFS: Container, Volumes, Dateien, Entschlüsselung, Kompression |
| `src/winfsp.rs`, `src/mount.rs` | Laufwerk über WinFsp |
| `src/drives.rs` | Laufwerke an die angesteckten Platten anpassen |
| `src/service.rs`, `src/pipe.rs` | Windows-Dienst und seine Verbindung zu den Befehlen |
| `src/main.rs`, `src/console.rs` | Befehle und Konsole |
| `installer/` | Setup |

## Lizenz

[MIT](LICENSE). Mitbenutzt werden:

- WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos,
  <https://github.com/winfsp/winfsp>, GPLv3 mit Ausnahme für freie Software. Das
  Setup enthält das unveränderte Installationspaket.
- Rust-Bibliotheken, deren Lizenzen das Setup als `THIRD-PARTY.txt` mitliefert.
- Test-Images in `testdata/dfvfs` aus
  [dfVFS](https://github.com/log2timeline/dfvfs), Apache-2.0.

Apple, Mac, macOS und FileVault sind Marken von Apple Inc. Dieses Projekt hat
mit Apple nichts zu tun.
