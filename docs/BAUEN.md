# gateOS bauen und prüfen

Für Entwickler und Prüfer. Installation und Betrieb beschreibt das [Handbuch](HANDBUCH.md), das Testlabor
[VIRTUALBOX.md](VIRTUALBOX.md).

Das Installationsmedium enthält immer genau ein Profil aus `profiles`, gewählt mit der Umgebungsvariable `PRODUCT`. Ohne
Angabe entsteht gateOS ohne Produkt. Was ein Profil festlegt, steht in [profiles/README.md](../profiles/README.md). Der Bau
übersetzt keinen Produktcode, sondern übernimmt das fertige, geprüfte Paket. `gateos-config` erzeugt die
Konfiguration nur bei der Installation. Ein späterer Aufruf von `install` oder `render` bricht ab, damit er keine
Änderungen des Betreibers überschreibt; danach gelten die Dateien von OpenBSD.

## Aufbau des Repositorys

| Pfad | Inhalt |
|---|---|
| `cmd/gatectl`, `internal/ctl` | Systembefehl `gatectl`, je Aufgabe ein Paket |
| `internal/sysbackup` | Format der verschlüsselten Gesamtsicherung |
| `internal/change` | Vergleich nativer Dateien vor dem Schreiben |
| `ramdisk/gateos` | Installer in ksh, Texte deutsch und englisch |
| `system` | Hilfsprogramme und Manpage des installierten Systems |
| `templates`, `profiles` | Vorlagen von gateOS und Profile der Produkte |
| `internal/profile` | liest das Profil für `gatectl` |
| `build`, `deploy` | Bau von Medium und Updatepaket, Installer des Updatepakets |
| `keys` | öffentlicher Schlüssel für Updates |
| `tests` | Prüfskripte für Profil, Bau und Labor |

## Komponentenprüfung

Im gateOS-Repository mit `go test . ./internal/... ./cmd/...` und `go vet . ./internal/... ./cmd/...` prüfen. Dieser Umfang schließt lokale Laborhelfer unter test/out aus.

Auf dem Entwicklungsrechner prüft `python tests/check_profile.py` die statischen
Abhängigkeiten des Profils. Python wird auf der Appliance dafür nicht benötigt.
Die Prüfung führt keine Installationsskripte aus.

## Offline-Bau nach Freigabe

Für ein Medium mit Produkt, hier am Beispiel patchGate, erwartet `build/build.sh` das vorab geprüfte
`patchgate-openbsd-amd64.tar.gz` und die gleichnamige Datei mit Endung
`.sha256` in `build/bundles/`. Die Prüfsumme dient der Integritätskontrolle.
Der Build benötigt eine vertrauenswürdige Quelle für das Paket. Es gibt keinen
automatischen Upload. Nur in einer eigenen OpenBSD-Build-VM arbeiten.

Jedes Medium enthält den Systembefehl `gatectl` (Paket `cmd/gatectl`, Teilbefehle unter `internal/ctl`). `build.ps1 -Version VERSION` prüft (Tests, vet, `govulncheck` für das Ziel) und legt `gatectl` für OpenBSD/amd64 mit Prüfsumme in `build/bundles` ab, ohne Version als Entwicklungsstand `dev`. Ein Release setzt eine veröffentlichte, in `go.mod` festgelegte libgate-Version voraus. Ohne `gatectl` bricht der Bau ab. Paket, Plattform und Build-Tags vor der Übernahme mit `go version -m` kontrollieren. Der Installer übernimmt die Binärdateien unverändert nach `/usr/local/sbin`. Die Schlüssel für Aktualisierungen, `keys/fromix-gateos-1.pub` und `build/bundles/fromix-<Produkt>-1.pub` (aus dem Repository des Produkts), kommen nach `/etc/signify`, der des Produkts nur bei dessen Medium; fehlt einer, bricht der Bau einer Version ab, ein Entwicklungsstand meldet es nur. `man80.tgz` gehört zu den Installationssets, damit `man gatectl` und die Manpages von OpenBSD auf dem System verfügbar sind.

Im isolierten OpenBSD-Gast als normaler Buildbenutzer die Quellen und das
geprüfte Entwicklungspaket bereitstellen. Unter `$WORKDIR/dist/8.0/amd64`
liegen SHA256.sig und die in `SETS` aufgeführten Originaldateien. Unter
`$WORKDIR/dist/8.0/packages/amd64` liegen Quirks, die Pakete des
Produkts, Abhängigkeiten und `packages.<Produkt>.list` mit einem Paketdateinamen je Zeile. Ohne Produkt entfällt das. Nur vertrauenswürdige
Eingaben verwenden. Die Paketprüfung durch pkg_add erfolgt bei der Installation.

Mit Netzzugang lädt `ksh build/build.sh fetch` alle Eingaben. Pakete mit Korrekturen seit dem
OpenBSD-Release (`packages-stable`) haben Vorrang vor denen des Releases. Kurz vor jedem Release
erneut ausführen. Für das Quellarchiv eines Releases holt `build.sh` die Ports korrigierter Pakete
aus dem stabilen Zweig des CVS (`PORTSCVS`); beim ersten Mal ist der Hostschlüssel des Servers mit
der [Liste des OpenBSD-Projekts](https://www.openbsd.org/anoncvs.html) zu vergleichen.

```sh
export WORKDIR=$HOME/gateos-build
ksh tests/offline.ksh
ksh build/build.sh offline-iso                      # gateOS ohne Produkt
PRODUCT=patchgate ksh build/build.sh offline-iso    # mit patchGate
PRODUCT=sysloggate ksh build/build.sh offline-iso   # mit syslogGate
```

Der Bau der Medien benötigt doas. Nur ein eigenes Arbeitsverzeichnis benutzen.
Das ISO unter `$WORKDIR/out` ist für den lokalen Entwicklungstest bestimmt.

## Updatepaket

`gatectl`, Manpage, Vorlagen und Hilfsprogramme lassen sich ohne neues ISO aktualisieren. Auf OpenBSD, mit `gatectl` und Prüfsumme in `build/bundles` und den Texten in `release-notes/VERSION.md`:

```sh
ksh build/build.sh package VERSION
```

Es gibt ein Updatepaket für alle Systeme. Es enthält die Vorlagen aller Profile, `install.sh` übernimmt davon nur die des
installierten.

Das Verzeichnis `out/package` auf den getrennten OpenBSD-Signierrechner bringen und dort signieren. Das Skript signiert nur, wenn alle Dateien zur Prüfsummenliste passen; ebenso für das Medium in `out/release`. Ein Release trägt genau eine Liste: Updatepaket und Medium eines Produkts kommen mit zusammengeführter `SHA256` in ein Verzeichnis und werden mit dem Schlüssel dieses Produkts signiert, hier für gateOS:

```sh
ksh sign-release.ksh /pfad/fromix-gateos-1.sec
```

Das Skript liegt in libgate unter `release`; der öffentliche Schlüssel muss neben dem geheimen liegen.

Der private Schlüssel gehört nicht auf das Buildsystem und nicht ins Repository. Installation und Reihenfolge der Updates: [Handbuch](HANDBUCH.md#aktualisieren).
