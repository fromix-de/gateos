# gateOS

**Deutsch** | [English](README.en.md)

**gateOS ist eine Plattform für Sicherheits-Appliances auf Basis von OpenBSD.** Sie macht aus einem Rechner oder
einer virtuellen Maschine in wenigen Schritten ein gehärtetes Gateway und aus zweien einen ausfallsicheren Cluster:
geführt installiert, mit einem Befehl verwaltet, signiert aktualisiert.

Wir haben gateOS bei [FROMIX](https://www.fromix.de) als gemeinsame Grundlage unserer Gate-Produkte für Behörden,
kritische Infrastrukturen und andere Betreiber getrennter Netze entwickelt. Dazu gehören
[patchGate](https://github.com/fromix-de/patchgate), ein Proxy, der isolierten Systemen nur freigegebene
Updatequellen öffnet, und [syslogGate](https://github.com/fromix-de/sysloggate), das Protokolle nur von freigegebenen
Absendern annimmt und weiterleitet. gateOS lässt sich auch ohne Produkt betreiben.

## Wofür gateOS gedacht ist

OpenBSD bringt fast alles mit, was ein sicherer Netzübergang braucht: Paketfilter, Routing-Domains, CARP, OpenSSH,
signierte Updates. Daraus ein System zu bauen, das ein Team über Jahre zuverlässig betreibt, ist trotzdem viel
Handarbeit. Diese Arbeit nimmt gateOS ab, ohne OpenBSD zu verstecken.

| Aufgabe | Lösung in gateOS |
|---|---|
| Installieren | Geführter Installer auf Deutsch oder Englisch, ohne Internetzugang nutzbar |
| Netze trennen | Rollen für Verwaltung, Clients und Internet, Verwaltung und Dienste in getrennten Routing-Domains |
| Härten | Paketfilter blockiert alles, was nicht ausdrücklich erlaubt ist, auch ausgehend je Dienst und Konto |
| Aus der Ferne ändern | Riskante Änderungen gelten auf Probe und werden ohne Bestätigung nach 120 Sekunden zurückgenommen |
| Ausfälle überbrücken | Zwei Knoten mit gemeinsamen Adressen und Konfigurationsabgleich, gekoppelt mit einem Code |
| Sichern | Eine verschlüsselte Datei für das ganze System, wiederherstellbar auf Ersatzhardware |
| Aktualisieren | gateOS, Produkt, OpenBSD-Korrekturen und Pakete, erst nach Prüfung der Signatur, auch offline |
| Überwachen | Syslog über UDP, TCP oder TLS, SNMPv3 nur lesend |

## So sieht das aus

Eine Route über SSH hinzufügen. Schneidet die Änderung den Zugang ab, ist sie nach zwei Minuten wieder weg:

```text
# gatectl route add 10.9.0.0/16 192.0.2.7
change:        route 10.9.0.0/16 through 192.0.2.7 (rdomain 0)
file:          /etc/hostname.vio0
               + !route -qn add -inet 10.9.0.0/16 192.0.2.7
confirmation:  within 120 seconds, otherwise taken back

Apply? [y/N] y
active:        route 10.9.0.0/16 through 192.0.2.7 (rdomain 0)
until:         14:05:10, then taken back
to keep it:    open a new SSH session and run gatectl confirm there
```

Einen zweiten Knoten vorbereiten und danach die Adressen teilen:

```sh
gatectl ha add -l em3 gate2 mgmt=192.0.2.12 int=198.51.100.12 ext=203.0.113.12
gatectl ha share int=198.51.100.11 ext=203.0.113.11
```

## Aufbau

```mermaid
flowchart LR
    C["Clients"] --> I
    A["Administration<br>SSH, HTTPS"] --> M
    subgraph G[gateOS]
        subgraph R1[Routing-Domain 1]
            I[INT] --- D["Dienst des Produkts"] --- E[EXT]
        end
        subgraph R0[Routing-Domain 0]
            M[MGMT] --- V["gatectl, SSH,<br>Weboberfläche"]
        end
    end
    E --> N[Internet]
```

- **OpenBSD** liefert Kernel, Paketfilter und Basisdienste, unverändert und aus signierten Originaldateien.
- **gateOS** liefert Installer, Vorlagen und den Befehl `gatectl`. Es gibt keine eigene Konfigurationsdatenbank:
  maßgeblich bleiben `/etc/pf.conf`, `/etc/hostname.*` und die anderen Dateien von OpenBSD, die Sie weiterhin von
  Hand bearbeiten können.
- **Das Produkt** liefert den Fachdienst und die Weboberfläche. Es läuft ohne root-Rechte. Systemeinstellungen
  ändert es nur über einen einzigen Aufruf von `gatectl`, der jede Anfrage selbst prüft.

## Mit oder ohne Produkt

gateOS gibt es als eigenes Installationsmedium ohne Produkt: ein gehärtetes, auf OpenBSD basierendes System, das Sie mit `gatectl` an der
Konsole und über SSH verwalten. Weboberfläche und Cluster gehören zu den Medien mit Produkt. Einzelheiten stehen im
[Handbuch](docs/HANDBUCH.md#mit-oder-ohne-produkt).

## Erste Schritte

1. Rechner oder virtuelle Maschine mit amd64-Prozessor, 2 GB Arbeitsspeicher und mindestens 11 GB Datenträger
   bereitstellen. Empfohlen sind drei Netzwerkkarten.
2. Installationsmedium starten und dem Installer folgen. Er löscht den gewählten Datenträger vollständig.
3. Mit SSH oder in der Weboberfläche anmelden und mit `gatectl show` den Zustand ansehen.

Fertige Medien erscheinen mit der ersten Version unter Releases. Jeder Schritt steht im
[Handbuch, Kapitel Installation](docs/HANDBUCH.md#installation).

## Dokumentation

| Dokument | Inhalt |
|---|---|
| [Handbuch](docs/HANDBUCH.md) | Installation, `gatectl`, Netz, Paketfilter, Cluster, Sicherung, Updates und die Technik dahinter |
| [Manual](docs/MANUAL.md) | dasselbe auf Englisch |
| `man gatectl` | vollständige Befehlsreferenz auf dem System ([Quelle](system/usr/local/man/man8/gatectl.8), englisch) |
| [Bauen und prüfen](docs/BAUEN.md) | für Entwickler: Medium und Updatepaket selbst bauen |
| [Release Notes](release-notes/README.md) | Umfang und bekannte Einschränkungen je Version |

## Offen und nachvollziehbar

- Der Quellcode steht unter der MIT-Lizenz, einschließlich Installer und Bauskripten.
- gateOS sendet keine Nutzungsdaten und braucht weder Cloud noch Herstellerkonto.
- Grenzen und noch nicht geprüfte Punkte [nennen wir offen](docs/HANDBUCH.md#grenzen). Der Cluster ist im Labor mit
  virtuellen Maschinen geprüft, ein Nachweis auf echter Hardware steht noch aus.

## Unterstützung und Kontakt

Einführung, Betrieb und Fragen zum Sicherheitskonzept: [www.fromix.de](https://www.fromix.de). Fehler und Wünsche
nehmen wir als [Issue](https://github.com/fromix-de/gateos/issues) entgegen. Sicherheitslücken melden Sie bitte
nicht öffentlich, sondern über den Kontakt auf [www.fromix.de](https://www.fromix.de).

## Lizenz

[MIT](LICENSE). gateOS basiert auf OpenBSD und ist nicht mit dem OpenBSD-Projekt verbunden.
