APFS-Festplatten vom Mac unter Windows lesen: anstecken, und die Platte erscheint
als Laufwerk im Explorer.

## Installieren

1. Unten `apfs-mount-0.2.0-setup.exe` laden und starten.
2. Das Setup ist nicht signiert. Warnt Windows vor einer unbekannten App, geht es
   mit **Weitere Informationen** und **Trotzdem ausführen** weiter.
3. Mac-Platte anstecken. Bei verschlüsselten Platten fragt ein Fenster nach dem
   Passwort.

Der Treiber [WinFsp](https://github.com/winfsp/winfsp) (Copyright (C) Bill
Zissimopoulos) ist enthalten und wird installiert, falls er fehlt.

## Gut zu wissen

- Die Platten werden **nur gelesen**, nie beschrieben.
- Bietet Windows an, eine Mac-Platte zu initialisieren oder zu formatieren, bitte
  ablehnen.
- Läuft unter Windows 10 und 11 mit 64 Bit (x64).
- Interne Platten von Macs mit T2- oder Apple-Chip, Fusion Drives und HFS+ gehen
  nicht. Die ganze Liste steht in der
  [Anleitung](https://github.com/{REPO}#was-nicht-geht).
