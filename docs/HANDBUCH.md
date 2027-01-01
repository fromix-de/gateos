# gateOS-Handbuch

**Deutsch** | [English](MANUAL.md)

Dieses Handbuch beschreibt Installation, Betrieb und Technik von gateOS. Es richtet sich an Administratoren, die ein
System betreiben, und an Prüfer, die verstehen wollen, was im Hintergrund geschieht. OpenBSD-Kenntnisse helfen, sind
für den Alltag aber nicht nötig. Alle Adressen sind Beispiele.

**Einstieg:** [Was ist gateOS?](#was-ist-gateos) · [Grundsätze](#grundsätze) · [Aufbau](#aufbau) ·
[Installation](#installation) · [gatectl](#der-befehl-gatectl)

**Betrieb:** [Netz](#netz) · [DNS](#dns) · [Paketfilter](#paketfilter) · [Zugang und Konten](#zugang-und-konten) ·
[Systemeinstellungen](#systemeinstellungen) · [Cluster](#cluster-aus-zwei-knoten) ·
[Sicherung](#sicherung-und-wiederherstellung) · [Aktualisieren](#aktualisieren) · [Störungen](#störungen-beheben)

**Hintergrund:** [Technik im Detail](#technik-im-detail) · [Von Hand arbeiten](#von-hand-arbeiten) ·
[Wichtige Dateien](#wichtige-dateien) · [Grenzen](#grenzen)

## Was ist gateOS?

gateOS ist eine Plattform für Sicherheits-Appliances: Geräte, die an einem Netzübergang genau eine Aufgabe erfüllen.
Sie besteht aus drei Schichten:

| Schicht | Aufgabe |
|---|---|
| OpenBSD 8.0 (amd64) | Kernel, Paketfilter PF, OpenSSH, Namensauflösung, Zeit, Protokollierung. Unverändert aus den signierten Originaldateien. |
| gateOS | Installer, gehärtete Vorlagen, Befehl `gatectl`, Cluster, Sicherung und Aktualisierung |
| Produkt | Der Fachdienst mit Weboberfläche, wahlweise. Zum Beispiel [patchGate](https://github.com/fromix-de/patchgate) mit dem Proxy Squid oder [syslogGate](https://github.com/fromix-de/sysloggate) mit dem Protokolldienst syslog-ng |

### Mit oder ohne Produkt

Jedes Installationsmedium enthält genau ein Profil. Es legt fest, was gateOS über das Produkt weiß: Dienste, Konten,
Regeln des Paketfilters, Quellen der Clients und abzugleichende Dateien.

| Medium | Inhalt |
|---|---|
| `gateos-…-amd64.iso` | gateOS ohne Produkt: gehärtetes System, verwaltet mit `gatectl` an der Konsole und über SSH |
| `patchgate-…-amd64.iso` | gateOS mit patchGate |
| `sysloggate-…-amd64.iso` | gateOS mit syslogGate |

Ohne Produkt gibt es keine Weboberfläche, keine Quellen für Clients und keinen Cluster, denn dieser gleicht den Stand
eines Produkts ab. Alles andere ist gleich. Eigene Regeln für Dienste, die Sie selbst betreiben, gehören dann in
`/etc/pf.d/gateos.conf`. Ein Wechsel des Profils auf einem installierten System ist nicht vorgesehen; installieren Sie
dafür vom passenden Medium neu.

## Grundsätze

1. **OpenBSD bleibt sichtbar.** Die Konfiguration steht in den üblichen Dateien von OpenBSD. gateOS führt keine zweite
   Datenbank daneben. Wer OpenBSD kennt, kann jederzeit mit den gewohnten Werkzeugen arbeiten.
2. **Alles ist verboten, was nicht erlaubt ist.** Das gilt auch für ausgehende Verbindungen des Systems selbst.
3. **Eigene Änderungen bleiben erhalten.** `gatectl` ändert nur die betroffenen Zeilen. Versteht es eine Datei nicht,
   lehnt es die Änderung ab, statt sie zu überschreiben.
4. **Aussperren ist umkehrbar.** Änderungen, die den Zugang kosten können, gelten zunächst auf Probe.
5. **Nichts scheitert still.** Jede Änderung wird geprüft, protokolliert und bei einem Fehler zurückgenommen. Gelingt
   die Rücknahme nicht, steht das im Systemlog.
6. **Nur Signiertes wird installiert.** Das gilt für OpenBSD, Pakete, gateOS und das Produkt.
7. **Keine Abhängigkeit vom Hersteller.** Keine Telemetrie, kein Konto, keine Cloud. Betrieb und Aktualisierung sind
   auch ohne Internetzugang möglich.

## Aufbau

### Rollen der Netzwerkkarten

Jede Karte (oder jedes [VLAN oder Bündel](#bündel-und-vlans)) erhält eine Rolle:

| Rolle | Im Installer | Aufgabe |
|---|---|---|
| MGMT | Verwaltung | SSH und Weboberfläche |
| INT | Clients | nimmt die Anfragen der Clients an |
| EXT | Internet | führt zu den Zielen |

INT und EXT dürfen auf einer Karte liegen (im Installer „Dienste“), ebenso alle drei Rollen. Empfohlen sind drei Karten,
denn nur dann sind die Netze auch physisch getrennt.

### Routing-Domains

Eine Routing-Domain (`rdomain`) ist eine eigene Routingtabelle im Kernel. gateOS nutzt zwei davon:

```mermaid
flowchart LR
    C["Clients"] --> I
    A["Administration"] --> M
    subgraph R1["Routing-Domain 1: Dienste"]
        I["Karte INT"] --- S["Dienst des Produkts,<br>unbound_1"] --- E["Karte EXT"]
    end
    subgraph R0["Routing-Domain 0: Verwaltung"]
        M["Karte MGMT"] --- V["sshd, Weboberfläche,<br>gatectl, unbound_0"]
    end
    E --> N["Ziele"]
```

Zwischen den Domains gibt es keine Route. Ein Client im Netz der Dienste kann die Verwaltung deshalb auch dann nicht
erreichen, wenn eine Regel des Paketfilters fehlt. Jede Domain hat ein eigenes Standardgateway und einen eigenen
Resolver. Liegen alle Rollen auf einer Karte, gibt es nur Domain 0 und diese Trennung entfällt.

### Dienste

| Dienst | Aufgabe | Standard |
|---|---|---|
| `sshd` | Verwaltung über SSH, Anmeldung als root gesperrt | an |
| `unbound_0`, `unbound_1` | Namensauflösung je Routing-Domain, nur lokal erreichbar | an, wenn DNS-Server angegeben sind |
| `ntpd` | Uhrzeit | an |
| `syslogd` | Protokolle, auf Wunsch an einen Server | an |
| `cron` | [Alarme](#alarme), Abgleich im Cluster, eigene Aufträge | an |
| `snmpd` | Überwachung, nur lesend | aus |
| `sndiod`, `slaacd` | Audio und IPv6-Autokonfiguration | abgeschaltet, werden nicht gebraucht |
| je nach Produkt, z. B. `patchgate` und `squid` | Produkt | an |

## Installation

### Voraussetzungen

- Prozessor amd64, Start über BIOS oder UEFI
- 2 GB Arbeitsspeicher (erprobt) und mindestens 11 GB Datenträger. Mehr Platz kommt vor allem `/var` zugute, wo
  Protokolle und Caches liegen.
- eine bis drei Netzwerkkarten, empfohlen drei
- Zugang zur Konsole: Bildschirm, Fernwartungskarte oder Hypervisor. Er bleibt auch später wichtig, siehe
  [Störungen](#störungen-beheben).
- bereitliegende Angaben: Adressen, Gateways, DNS-Server, Netze der Administratoren und Clients

Vergleichen Sie die SHA-256-Prüfsumme des Mediums mit der veröffentlichten und prüfen Sie die Signatur der
Prüfsummenliste. Jedes Produkt hat einen eigenen Schlüssel (`fromix-gateos-1.pub`, `fromix-patchgate-1.pub`,
`fromix-sysloggate-1.pub`), er liegt im Repository des Produkts unter `keys`. Auf einem OpenBSD-System geschieht beides
in einem Schritt:

```sh
signify -C -p fromix-patchgate-1.pub -x SHA256.sig patchgate-1.0.0-amd64.iso
```

### Ablauf

1. **Sprache** wählen: Deutsch oder Englisch. Damit steht auch die Tastaturbelegung fest.
2. **Hardware** prüfen: Arbeitsspeicher, Datenträger und Netzwerkkarten werden angezeigt.
3. **Zieldatenträger** wählen. Der Installer **löscht ihn vollständig** und fragt vorher noch einmal nach.
4. **Betriebsart** wählen (nur mit Produkt): „Einzelsystem“ oder zweiter Knoten eines Clusters
   ([Knoten koppeln](#knoten-koppeln)).
5. **Rollen** zuordnen. Wer nicht weiß, welcher Anschluss welche Karte ist, zieht das Kabel: Die Anzeige des Links
   ändert sich. `b` fasst Karten zu einem Bündel mit LACP zusammen, `+` legt ein VLAN auf die markierte Karte oder das
   markierte Bündel, `-` entfernt beides wieder. Für den Switch gilt [Bündel und VLANs](#bündel-und-vlans).
6. **Adressen** eintragen. Für die Verwaltung ist eine feste Adresse empfohlen, für einen Cluster sind feste Adressen
   Pflicht. Die Karte der Clients braucht kein Gateway.
7. **System** einrichten: Hostname, DNS-Domain, DNS-Server getrennt für Verwaltung und Dienste, Zeitserver, Zeitzone,
   auf Wunsch HTTP-Proxy für Updates und, wenn das Produkt ihn nutzt, ein übergeordneter Proxy.
8. **Administrator** anlegen. Das Kennwort braucht mindestens 12 Zeichen und gilt für SSH, Weboberfläche und root an
   der Konsole.
9. **Zugriff** festlegen: Netze, die SSH und Weboberfläche erreichen dürfen, und mit Produkt die Netze der
   Clients.
10. **Zusammenfassung** prüfen und starten. Die Installation dauert wenige Minuten und braucht kein Internet.

### Partitionen

| Bereich | Größe | Inhalt |
|---|---|---|
| `/` | mindestens 1 GB | Basissystem, Konfiguration |
| swap | 1 bis 4 GB | Auslagerung |
| `/tmp` | 1 bis 4 GB | temporäre Dateien |
| `/usr` | 2 bis 6 GB | Programme von OpenBSD |
| `/usr/local` | 2 bis 8 GB | Pakete, gateOS, Produkt |
| `/var` | ab 4 GB, erhält den größten Teil des Rests | Protokolle, Caches, Produktdaten |

Der Datenträger wird nicht verschlüsselt, weil das Gerät sonst nach jedem Neustart eine Eingabe an der Konsole
bräuchte. Schützen Sie das Gerät deshalb vor physischem Zugriff.

### Erster Start

Beim ersten Start lädt das System, sofern es das Internet erreicht, fehlende Firmware und installiert ausstehende
Korrekturen von OpenBSD. Ein korrigierter Kernel wird erst nach einem weiteren Neustart aktiv, darauf weist die Konsole
hin. Das System prüft nach, ob alle Korrekturen installiert sind, und wiederholt fehlende. Bleibt etwas offen, steht es an
der Konsole, in der Mail an root und im Systemlog; `syspatch` holt es nach.

Die Konsole zeigt nach jedem Start, wie das System erreichbar ist, und den Fingerabdruck des Webzertifikats. Das
Zertifikat ist selbst ausgestellt. **Vergleichen Sie den Fingerabdruck vor der ersten Anmeldung mit der Anzeige im
Browser.**

## Der Befehl gatectl

`gatectl` ist das zentrale Werkzeug an der Konsole und über SSH. Auch die Weboberfläche nutzt es im Hintergrund, beide
zeigen deshalb immer denselben Stand. Der Befehl braucht root-Rechte:

```sh
doas gatectl show
```

In den folgenden Beispielen ist `doas` weggelassen. Die Ausgabe ist immer englisch, die vollständige Referenz ist
`man gatectl`.

### Befehle im Überblick

| Befehl | Aufgabe |
|---|---|
| `gatectl show [bereich]` | Zustand anzeigen: `interfaces`, `routes`, `dns`, `access`, `accounts`, `outbound`, `ha`, `system`, `alarms`, `updates`, `sbom` |
| `gatectl interface karte …` | Adresse, Routing-Domain, Rolle, Gateway und DNS einer Karte ändern |
| `gatectl route add\|change\|delete …` | Routen und Standardgateways |
| `gatectl dns [-T rdomain] server …` | DNS-Server |
| `gatectl access mgmt\|clients quelle …` | Quellen für Verwaltung und Clients |
| `gatectl set …` | Hostname, Zeit, Syslog, SNMP, Spiegelserver und HTTP-Proxy |
| `gatectl confirm`, `gatectl rollback` | Änderung bestätigen oder zurücknehmen |
| `gatectl ha …` | [Cluster](#cluster-aus-zwei-knoten) |
| `gatectl backup create\|verify\|restore\|rollback` | [Gesamtsicherung](#sicherung-und-wiederherstellung) |
| `gatectl backup test\|send`, `gatectl set backup …` | [Externe Sicherung](#jede-nacht-auf-ein-anderes-system-sichern) |
| `gatectl update check\|system\|product\|rollback` | [Aktualisierungen](#aktualisieren) |
| `gatectl sync` | Paketfilter an von Hand geänderte Dienste anpassen |
| `gatectl version` | Version von gateOS |

### So arbeitet eine Änderung

1. `gatectl` prüft die Angaben gegen das laufende System. Eine Route zu einem unerreichbaren Gateway wird zum Beispiel
   abgelehnt.
2. Es zeigt den bisherigen und den neuen Stand mit der betroffenen Datei und fragt `Apply? [y/N]`.
3. Es schreibt die Datei, aktiviert die Änderung und kontrolliert das Ergebnis.
4. Schlägt ein Schritt fehl, stellt es den vorherigen Stand wieder her.

`-n` prüft und zeigt nur, ohne etwas zu ändern. `-j` gibt bei `show` und `update check` JSON für Skripte aus. Schalter
dürfen zusammengefasst werden, `-T0` und `-T 0` sind gleichwertig. Der Rückgabewert ist 0 bei Erfolg, 1 bei Fehler
oder Ablehnung und 2 bei falschem Aufruf. Dienste startet und stoppt weiterhin `rcctl`.

### Änderungen auf Probe

Wer über das Netz die Verwaltungsadresse ändert, kann sich aussperren. Solche Änderungen gelten deshalb sofort, aber
nur für 120 Sekunden:

```mermaid
sequenceDiagram
    participant A as Administrator
    participant G as gateOS
    A->>G: Änderung aktivieren
    G->>G: alten Stand merken, neuen aktivieren
    alt neue Anmeldung gelingt
        A->>G: neue SSH-Sitzung, gatectl confirm
        G->>G: Änderung dauerhaft speichern
    else keine Bestätigung in 120 Sekunden
        G->>G: alten Stand wiederherstellen
    end
```

- Betroffen sind Änderungen in Routing-Domain 0, an den Rollen und an den Quellen der Verwaltung.
- Bestätigt wird in einer **neuen** SSH-Sitzung. Eine Sitzung, die schon vor der Änderung bestand, beweist nicht, dass
  das Gerät noch erreichbar ist, und wird abgewiesen. In der Weboberfläche bestätigen Sie unter
  **Einstellungen › Änderungen**.
- Neue Quellen der Verwaltung müssen von einer Adresse bestätigt werden, die die neue Liste zulässt.
- Die lokale Konsole hängt nicht vom Netz ab und darf in derselben Sitzung bestätigen. Prüfen Sie vorher, ob das Gerät
  über das Netz erreichbar ist.
- Ein Verbindungsabbruch oder Neustart in dieser Zeit führt ebenfalls zur Rücknahme.
- Es kann nur eine Änderung auf Bestätigung warten. Bis dahin sind weitere Änderungen an Netz und Zugriffslisten
  gesperrt.

`gatectl rollback` nimmt eine wartende Änderung sofort zurück. Wartet keine, nimmt es nach Rückfrage die letzte
Netzänderung zurück, einmalig und nur, wenn die Dateien seitdem unverändert sind.

## Netz

### Karten und Adressen

```sh
gatectl show interfaces
gatectl interface em0 address 192.0.2.2/24 gateway 192.0.2.1
gatectl interface em1 dhcp
gatectl interface em3 rdomain 0 address 198.51.100.2/24    # bisher unbenutzte Karte
gatectl interface em3 delete                               # nur ohne Rolle
```

Alle Angaben eines Aufrufs bilden eine Änderung. Ändert sich das Netz der Verwaltung, geben Sie das neue Gateway gleich
mit an. Abgelehnt werden Netz- und Broadcastadressen, Überschneidungen innerhalb einer Routing-Domain und Änderungen,
nach denen ein Gateway oder eine Route nicht mehr erreichbar wäre.

Eine Karte ohne Rolle nimmt nur Ping und die nach Zugriffsliste erlaubten Dienste an. SSH und Weboberfläche bleiben auf
der Verwaltungskarte. DHCP ist nur möglich, solange die Routing-Domain kein Standardgateway hat.

Karten mit mehreren Adressen je Protokoll oder eigenen `!`-Befehlen ändert `gatectl` nicht, diese pflegen Sie
[von Hand](#von-hand-arbeiten).

### IPv6

Jede Karte, jedes Bündel und jedes VLAN kann zusätzlich zur IPv4-Adresse eine feste IPv6-Adresse erhalten, im Installer,
in der Weboberfläche unter **Einstellungen › Netzwerk** oder mit `gatectl`. Ohne IPv6-Adresse nimmt die Karte kein IPv6 an.

```sh
gatectl interface em0 address6 fd00:0:0:1::2/64
gatectl interface em2 address6 2001:db8:0:3::2/64 gateway6 fe80::1%em2
gatectl route add -T 1 fd00:20::/48 fd00:0:0:2::fe
gatectl interface em0 noaddress6
```

- **Übergang:** patchGate und syslogGate bauen nach außen eigene Verbindungen auf. Clients können deshalb IPv4 verwenden,
  während der Weg ins Internet IPv6 nutzt, und umgekehrt. Mit beiden Protokollen auf der externen Karte wählt Squid je
  Ziel. Gibt es außen nur IPv6, sind Ziele ohne IPv6-Adresse nur über NAT64/DNS64 des Anbieters erreichbar.
- **Nur feste Adressen:** Router Advertisements, DHCPv6 und Umleitungen sperrt der Paketfilter, damit kein fremdes Gerät
  Adresse oder Route vorgibt. gateOS leitet keine Pakete weiter.
- **Gateway:** Eine Link-Local-Adresse braucht die Schnittstelle, zum Beispiel `fe80::1%em2`.
- **Zugriff:** Die Quellen für Verwaltung und Clients nehmen Adressen und Netze beider Protokolle auf. Eine Liste ohne
  IPv6-Eintrag lässt kein IPv6 zu.
- **Weboberfläche und Proxy:** Der Proxy folgt der Adresse der Karte. Die Weboberfläche lauscht auf den Adressen unter
  **Einstellungen › Weboberfläche**, zum Beispiel `192.0.2.2:8443 [fd00:0:0:1::2]:8443`; nach einer nachträglich
  eingerichteten IPv6-Adresse ergänzen Sie diese dort.
- **Doppelte Adresse:** Verwendet ein anderes System die Adresse bereits, nennt es die Meldung zur Änderung.

### Bündel und VLANs

Ein Bündel (`aggr0` bis `aggr9`) fasst bis zu acht Netzwerkkarten mit LACP (IEEE 802.1AX) zusammen. Fällt eine Leitung
aus, übernehmen die übrigen. Ein VLAN (IEEE 802.1Q) liegt auf einer Karte oder einem Bündel und heißt nach seiner ID.

```sh
gatectl interface aggr0 ports em2,em3 noaddress                          # nur Träger für VLANs
gatectl interface vlan30 parent aggr0 address 198.51.100.2/24 rdomain 1
gatectl interface vlan30 role int
gatectl interface aggr0 ports em2,em4                                    # Karte tauschen
gatectl interface vlan30 delete                                          # erst das VLAN,
gatectl interface aggr0 delete                                           # dann das Bündel
```

- **Switch:** Die Ports eines Bündels müssen dort ebenfalls zu einer LACP-Gruppe gehören, VLANs mit Tag anliegen. Ein
  statisches Bündel ohne LACP funktioniert nicht.
- **Gegenstelle:** Ein Bündel gehört an einen Switch, nicht direkt an ein zweites gateOS-Gerät. Zwei Gegenstellen mit
  `aggr(4)` können sich beim gleichzeitigen Start gegenseitig blockieren. Die betroffene Karte bleibt dann ohne
  Verbindung im Bündel, bis sie mit `ifconfig em2 down` und `ifconfig em2 up` neu gestartet wird.
- **Karten:** Sie dürfen nicht anders verwendet sein. Die erste gibt dem Bündel ihre MAC-Adresse und bleibt darin, bis es
  gelöscht wird.
- **Unterbrechung:** Das Bündel ist nach dem Start und nach einer Änderung seiner Adresse einige Sekunden ohne
  Verbindung, bis LACP mit dem Switch verhandelt hat.
- **Ausfall einer Leitung:** `show interfaces` nennt die Karte, nach zwei Minuten folgt ein [Alarm](#alarme).
- **Verwaltung:** Ihre Karte lässt sich im Installer bündeln. Nachträglich geht das nur [von Hand](#von-hand-arbeiten) an
  der Konsole.
- **Knotenlink** eines Clusters: weder auf einem VLAN noch auf einem Bündel.
- **Virtuelle Maschinen:** Das Bündel am Virtualisierungshost bilden, nicht in gateOS. Im Labor (VirtualBox, `virtio`)
  verwarf die virtuelle Karte Pakete an die MAC-Adresse des Bündels, obwohl LACP ausgehandelt war.

In der Weboberfläche stehen Bündel und VLANs unter **Einstellungen › Netzwerk**. Adresse und Rolle folgen dort in einem
zweiten Schritt.

### Routen

```sh
gatectl show routes
gatectl route add -T 1 10.20.0.0/16 198.51.100.254
gatectl route change -T 1 default 203.0.113.1
gatectl route delete -T 1 10.20.0.0/16
```

Ohne `-T` gilt Routing-Domain 0. `show routes` nennt auch die Datei, aus der eine Route stammt: `/etc/mygate` für das
Standardgateway der Verwaltung, sonst die Datei `/etc/hostname.*` der Karte.

### Rollen verschieben

MGMT bleibt fest auf ihrer Karte. INT und EXT lassen sich verschieben:

```sh
gatectl interface em2 address 203.0.113.2/24 role int,ext gateway 203.0.113.1 dns 203.0.113.53
gatectl interface em1 address 198.51.100.2/24 role int
```

- INT und EXT verlassen die Verwaltungskarte gemeinsam und kehren gemeinsam dorthin zurück. Danach lassen sie sich auf
  zwei Karten verteilen.
- Bei der ersten Trennung entsteht Routing-Domain 1. Dafür sind DNS-Server der Dienste und in der Regel ein Gateway
  nötig. Auch der Resolver der Verwaltung muss schon eingerichtet sein.
- `gatectl` stellt Schnittstellen, Paketfilter, Resolver, Dienste und die Adresse des Produkts in einem Schritt um. Dessen
  Dienst startet dabei neu. Die Clients müssen auf die neue Adresse umgestellt werden.
- Die Änderung ist zu bestätigen. Die Frist beginnt, sobald die Dienste neu gestartet sind.
- Nicht möglich ist sie bei gemeinsamen Adressen eines Clusters (zuerst `gatectl ha unshare`), bei Regeln, die von der
  Vorlage abweichen, und solange Routen über die Karte laufen.

## DNS

```sh
gatectl show dns
gatectl dns 192.0.2.53 192.0.2.54            # Verwaltung
gatectl dns -T 1 203.0.113.53 203.0.113.54   # Dienste
```

Jede Routing-Domain hat einen eigenen Resolver (`unbound`), der nur lokal antwortet und alle Anfragen an die
eingetragenen Server weiterleitet. So erfährt das interne DNS der Verwaltung nichts von den Zielen der Clients. Erlaubt
sind bis zu acht IP-Adressen je Domain.

`gatectl` prüft die neue Datei mit `unbound-checkconf`, passt den Paketfilter an und startet den Resolver neu. Antwortet
ein Server nicht, bleibt die Änderung bestehen und die Meldung nennt ihn.

DNSSEC-Signaturen prüft der lokale Resolver nicht, weil interne Zonen unterhalb einer signierten öffentlichen Zone sonst
als gefälscht gelten würden. Die eingetragenen DNS-Server müssen daher vertrauenswürdig sein.

## Paketfilter

Der Paketfilter PF blockiert grundsätzlich alles. Die Regeln stehen in `/etc/pf.conf`, die des Profils in
`/etc/pf.d/<Profil>.conf`, also zum Beispiel in `/etc/pf.d/patchgate.conf`.

### Eingehend

| Erlaubt | Von | Auf |
|---|---|---|
| SSH (22) | Quellen der Verwaltung | Verwaltungskarte |
| Weboberfläche (8443) | Quellen der Verwaltung | Verwaltungskarte |
| Proxy (3128) | zugelassene Clients | Adresse der Rolle INT |
| Syslog (514 und die Ports der Empfänger) | zugelassene Absender | nur syslogGate: Adresse der Rolle INT; 514 wird auf 5514 umgeleitet |
| Ping | alle | alle Karten |
| SNMP (UDP 161) | zugelassene Überwachungssysteme | Verwaltungskarte, nur wenn eingeschaltet |
| SSH des Partners | der andere Knoten | nur im Cluster |

SSH ist je Quelle auf 10 gleichzeitige und 5 neue Verbindungen in 8 Sekunden begrenzt. Gefälschte Absender und
unzulässige Adressbereiche werden verworfen.

Für [IPv6](#ipv6) gelten dieselben Regeln. Zusätzlich erlaubt ist die Nachbarerkennung, ohne die IPv6 nicht arbeitet.

### Ausgehend

Auch das System selbst darf nur, was es braucht. Jede Regel gilt für ein bestimmtes Dienstkonto:

| Regel | Konto | Ziel |
|---|---|---|
| `out.dns` | `_unbound` | eingetragene DNS-Server |
| `out.ntp` | `_ntp` | eingetragene Zeitserver, UDP 123 |
| `out.dhcp` | alle | DHCP-Server |
| `out.syslog` | `_syslogd` | Protokollserver über TCP oder TLS; ein UDP-Ziel läuft über `out.root` |
| `out.mail` | `_smtpd` | Mail-Relay |
| `out.update` | `_syspatch`, `_pkgfetch`, `_file` | Updatequellen, TCP |
| `out.pair` | root | SSH zum anderen Knoten |
| `out.ping`, `out.traceroute` | alle | Netzwerktests |
| `out.squid` | `_squid` | Ports nach den Einstellungen von patchGate oder übergeordneter Proxy, nie über die Verwaltungskarte, wenn sie getrennt ist |
| `out.patchgate` | `_patchgate` | DNS-Server, Mail-Relay und Verzeichnisserver von patchGate |
| `out.syslogng` | `_syslogng` | Adressen und Ports der Ziele von syslogGate, nie über die Verwaltungskarte, wenn sie getrennt ist |
| `out.sysloggate` | `_sysloggate` | DNS-Server, Mail-Relay und Verzeichnisserver von syslogGate |
| `out.root` | root | TCP und UDP unbeschränkt, jede Verbindung wird protokolliert |

root ist nicht eingeschränkt, weil root die Regeln ohnehin ändern könnte. Persönliche Konten kommen nur mit Ping und
Traceroute nach außen.

**Adresse oder Name?** Tragen Sie Server möglichst als IP-Adresse ein. Dann erlaubt der Paketfilter genau dieses Ziel.
Bei einem Hostnamen sind alle Adressen auf dem passenden Port erlaubt, weil PF Namen nur beim Laden der Regeln auflöst.

```sh
gatectl show outbound            # erlaubte Ziele
gatectl sync                     # nach einer Änderung von Hand, vor dem Neustart des Dienstes
pfctl -vsr                       # Regeln mit Zählern
tcpdump -nettr /var/log/pflog    # blockierte Pakete
```

Die Ziele stehen in `/etc/pf.d/outbound.conf`. Diese Datei schreibt nur `gatectl`, abgeleitet aus den Einstellungen der
Dienste. Änderungen über `gatectl` und Weboberfläche ziehen sie automatisch nach, ebenso jeder Start.

## Zugang und Konten

### Quellen festlegen

```sh
gatectl show access
gatectl access mgmt 192.0.2.0/24 198.51.100.7    # SSH und Weboberfläche
gatectl access clients 10.20.0.0/16              # Clients des Produkts
```

Der Befehl ersetzt immer die ganze Liste. Änderungen der Verwaltung gelten auf Probe und sind von einer Adresse der
neuen Liste zu bestätigen, siehe [Änderungen auf Probe](#änderungen-auf-probe). Bestehende Verbindungen bleiben offen;
beenden Sie sie bei Bedarf einzeln.

> **Nicht für den Notfall:** Bei einem Sicherheitsvorfall darf der alte Zugang nicht automatisch zurückkehren. Entfernen
> Sie die Quelle dann [von Hand](#von-hand-arbeiten) an der Konsole und beenden Sie bestehende Verbindungen.

Weichen die Regeln von der Vorlage ab, ändert `gatectl` sie nicht. Auch dann hilft nur die Bearbeitung von Hand.

### Persönliche Konten

Jeder Administrator sollte ein eigenes Konto nutzen. Der erste entsteht bei der Installation, weitere legen Sie in der
Weboberfläche an. Auf Wunsch entsteht dabei auch ein OpenBSD-Konto für SSH:

- gleicher Name und gleiches Kennwort wie in der Weboberfläche, dazu öffentliche SSH-Schlüssel (Ed25519, ECDSA, FIDO2
  oder RSA ab 3072 Bit),
- Mitglied der Gruppen `gateadmin` und `wheel`; mit `doas` und dem eigenen Kennwort erhält es root-Rechte,
- Kennwortänderung, Entzug und Löschen wirken sofort auch auf das Systemkonto. Beim Löschen beendet `gatectl` die
  Prozesse des Kontos und entfernt das Home-Verzeichnis,
- für die Schlüssel gilt der Stand der Weboberfläche: Schlüssel, die nur in `~/.ssh/authorized_keys` stehen, entfernt
  die nächste Kontoänderung. Die Seite zeigt sie als „nur im System“ an und übernimmt sie auf Wunsch.

Ohne Produkt legen Sie das Konto mit den Werkzeugen von OpenBSD an, als root:

```sh
useradd -m -g =uid -G wheel,gateadmin -L staff NAME
passwd NAME
```

`gatectl` verwaltet nur Konten der Gruppe `gateadmin` und rührt root, Dienstkonten und selbst angelegte Konten nie an.
`gatectl show accounts` zeigt alle Konten mit Shell, ihre Gruppen und die Fingerabdrücke ihrer Schlüssel. Jede Änderung
steht im Systemlog und im Audit-Log der Weboberfläche.

### SSH nur mit Schlüssel

Ab Werk nimmt SSH Schlüssel und Kennwort an. Der zweite Faktor der Weboberfläche gilt nicht für SSH; wer ihn nutzt,
sollte SSH deshalb auf Schlüssel beschränken:

```sh
gatectl set ssh key          # nur noch mit Schlüssel
gatectl set ssh password     # wieder mit Schlüssel oder Kennwort
```

In der Weboberfläche steht der Schalter unter *Zugriffslisten (ACL)*. Einschalten lässt er sich erst, wenn sich ein
verwalteter Administrator mit einem hinterlegten Schlüssel über SSH angemeldet hat. So sperrt sich niemand mit einem
falschen Schlüssel aus. Die Konsole nimmt weiterhin das Kennwort an, und dort wie in der Weboberfläche lässt sich der
Schalter jederzeit zurücknehmen. Er schreibt zwei Zeilen an den Anfang von `/etc/ssh/sshd_config`; `Match`-Blöcke, die
Sie dort selbst angelegt haben, können davon abweichen.

### Weboberfläche

Nur mit Produkt. Die Weboberfläche zeigt dieselben Einstellungen wie `gatectl`. Sie sammelt Änderungen in einem gemeinsamen
Entwurf, den Sie mit **Prüfen und aktivieren** zusammen wirksam machen. Für Systemeinstellungen fragt sie dabei das
Kennwort und gegebenenfalls den Einmalcode erneut ab. Hat jemand den Stand inzwischen an der Konsole geändert, wird der betroffene Eintrag abgewiesen
statt überschrieben. Einzelheiten stehen im
Handbuch von [patchGate](https://github.com/fromix-de/patchgate/blob/main/docs/HANDBUCH.md) oder
[syslogGate](https://github.com/fromix-de/sysloggate/blob/main/docs/HANDBUCH.md).

## Systemeinstellungen

`gatectl show system` zeigt Hostname, Version, Zeit, Zeitserver, Protokollziel und SNMP.

### Name und Zeit

```sh
gatectl set hostname gate1.example.org
gatectl set timezone Europe/Berlin
gatectl set ntp 192.0.2.123 192.0.2.124
gatectl set ntp -t 192.0.2.123
```

`ntpd` gleicht Abweichungen langsam aus. Mit `-t` gelten die Server als vertrauenswürdig: Geht die Uhr beim Start nach,
stellt `ntpd` sie sofort. Eine vorgehende Uhr stellt es nie zurück, dafür dient `date` an der Konsole. NTP ist nicht
gegen Fälschung geschützt, nutzen Sie `-t` daher nur mit eigenen Zeitservern in einem geschützten Netz. Mit `-t` sind
IP-Adressen nötig. NTP verwendet immer UDP-Port 123.

### Protokolle an einen Server senden

```sh
gatectl set syslog udp://192.0.2.50:514
gatectl set syslog tls://192.0.2.50:6514 /root/log-ca.pem
gatectl set syslog none
```

Empfohlen ist TLS. `syslogd` prüft das Zertifikat des Servers mit der angegebenen CA, ohne Angabe mit den Zertifikaten
des Systems. Ein Client-Zertifikat richten Sie bei Bedarf an der Konsole ein. Bei TCP und TLS überwacht die
Weboberfläche die Verbindung und meldet einen Ausfall. Bei UDP ist das nicht möglich.

### Alarme

gateOS prüft jede Minute den eigenen Zustand. `gatectl show alarms` zeigt, was gerade Aufmerksamkeit braucht:

| Alarm | Ursache |
|---|---|
| Dateisystem | zu 90 % oder mehr belegt |
| Dienst | ein eingeschalteter Dienst läuft nicht |
| Paketfilter | nicht aktiv |
| Uhrzeit | seit 30 Minuten kein Zeitserver |
| Netzwerkkarte | Karte mit einer Rolle ohne Verbindung |
| Bündel | seit zwei Minuten arbeitet eine Karte nicht mit |
| Protokollserver | Verbindung über TCP oder TLS unterbrochen |

Ein Alarm beginnt nach etwa zwei Minuten und endet, wenn die Ursache fünf Minuten lang fehlt. Beginn und Ende stehen im
Systemlog und damit auch auf dem Protokollserver. Mit Produkt verschickt dessen Weboberfläche auf Wunsch sofort eine
E-Mail (**Einstellungen › Benachrichtigungen**). Ohne laufendes Produkt geht sie an root; leiten Sie root in
`/etc/mail/aliases` an ein gelesenes Postfach weiter.

Fällt das ganze Gerät aus, kann es das nicht selbst melden. Dafür ist eine Überwachung von außen nötig, etwa mit SNMP.

### Überwachung mit SNMP

SNMP ist ab Werk ausgeschaltet. Es beantwortet nur lesende Abfragen und nur auf der Adresse der Verwaltungskarte.

```sh
gatectl set snmp source 192.0.2.60      # wer abfragen darf
gatectl set snmp user monitor sha256    # fragt zwei Kennwörter ab
gatectl set snmp on
gatectl show system
```

| Einstellung | Wert im Überwachungssystem |
|---|---|
| Version | SNMPv3, Sicherheitsstufe `authPriv` |
| Authentifizierung | HMAC-SHA-256, SHA-384 oder SHA-512, wie gewählt |
| Verschlüsselung (Privacy) | AES-128 (`CFB128-AES-128`), nicht DES, AES-192 oder AES-256 |

- SNMPv2c lässt sich für ältere Systeme mit `gatectl set snmp community` zulassen, überträgt aber alles
  **unverschlüsselt**.
- Befehlszeilen von Prozessen und Adressen aus den Tabellen des Paketfilters werden nie ausgegeben, die ARP-Tabelle nur
  mit `gatectl set snmp arp on`.
- Traps sendet gateOS nicht. Ereignisse melden Syslog und E-Mail.
- Die MIB-Dateien liegen unter `/usr/share/snmp/mibs` und lassen sich in der Weboberfläche herunterladen.
- Im Cluster gelten die Einstellungen für beide Knoten. Fragen Sie jeden unter seiner eigenen Adresse ab.
- Die Kennung (`engineID`) hängt am Hostnamen. Nach einer Umbenennung und einem Neustart von `snmpd` muss das
  Überwachungssystem den Knoten neu erkennen.
- Eine selbst geschriebene `/etc/snmpd.conf` überschreibt `gatectl` nicht.

### Quellen für Updates

```sh
gatectl set mirror https://mirror.example.org/pub/OpenBSD
gatectl set proxy update@192.0.2.80:3128    # fragt das Kennwort ab
gatectl set proxy none
```

Der Proxy gilt auch für `syspatch` und `pkg_add` an der Konsole. Das Kennwort steht lesbar in
`/etc/gateos/system.conf` (nur root) und `/etc/profile` (nur Gruppe `wheel`).

## Cluster aus zwei Knoten

Zwei Systeme bilden ein Paar. Einer ist **Master** und bedient die gemeinsamen Adressen, der andere ist **Backup** und
übernimmt bei einem Ausfall. Der Cluster nutzt nur Bestandteile von OpenBSD: CARP für die Adressen, pfsync für die
Zustände des Paketfilters und SSH für den Abgleich.

```mermaid
flowchart TB
    C[Clients] --> V((gemeinsame Adressen, CARP))
    V --> A[gate1, Master]
    V -.-> B[gate2, Backup]
    A <-->|Knotenlink: SSH, pfsync| B
```

**Stand:** Der Cluster ist umgesetzt und im Labor mit zwei virtuellen Maschinen vollständig geprüft. Ein Nachweis auf
echter Hardware steht noch aus.

### Was abgeglichen wird

| Auf beiden Knoten gleich | Je Knoten eigen |
|---|---|
| Regeln, Benutzer und Einstellungen des Produkts; bei patchGate die CA der TLS-Prüfung, bei syslogGate Zertifikate und Schlüssel der TLS-Verbindungen | Hostname |
| DNS, Zeit, Syslog, SNMP, Quellen für Updates | eigene Adressen und Rollen der Karten |
| Zugriffslisten, SSH-Anmeldung, Routen und Gateways | SSH-Hostschlüssel |
| Administratorkonten mit Kennwort und SSH-Schlüsseln | Webzertifikat |

### Knoten koppeln

Alle Karten mit Rolle brauchen auf dem ersten Knoten feste Adressen. Empfohlen ist eine freie Karte, die beide Geräte
direkt verbindet (**Knotenlink**). Ohne sie läuft die Verbindung über das Verwaltungsnetz.

**1. Auf dem ersten Knoten** Namen und eigene Adressen des zweiten angeben:

```sh
gatectl ha add -l em3 gate2 mgmt=192.0.2.12 int=198.51.100.12 ext=203.0.113.12
```

Der Befehl zeigt einen Code aus zwölf Zeichen. Er gilt zwei Stunden und für einen Knoten. Behandeln Sie ihn wie ein
Kennwort.

**2. Den zweiten Knoten** neu installieren und im Installer als Betriebsart den zweiten Knoten wählen. Rollen wie auf
dem ersten zuordnen, die Verbindungskarte als „Knotenlink“, und den Code eingeben. Beim ersten Start koppelt sich das
System, übernimmt die Konfiguration und startet neu. Bis dahin nimmt es keine Verbindungen an. Schlägt die Kopplung
fehl, fragt die Konsole nach einem neuen Code. Weist der erste Knoten einen richtigen Code ab, stimmt meist der Weg nicht: Wurde
er mit `-l` erzeugt, muss die Karte im Installer als „Knotenlink“ gewählt sein.

Ein bereits eingerichtetes System tritt so bei. **Seine Konfiguration wird ersetzt**, sichern Sie sie vorher:

```sh
gatectl ha join -l em3        # oder: gatectl ha join 192.0.2.11
```

**3. Kontrollieren:** `gatectl show ha` muss auf dem ersten Knoten `equal` melden.

### Gemeinsame Adressen

```sh
gatectl ha share int=198.51.100.11 ext=203.0.113.11
```

Die bisherigen Adressen der Karten INT und EXT werden zu gemeinsamen Adressen, für die Clients ändert sich nichts. Der
erste Knoten erhält die angegebenen eigenen Adressen. Bestehende Verbindungen brechen dabei einmal ab.

- Vorgelagerte Firewalls müssen die **eigenen** Adressen beider Knoten nach außen zulassen, denn von dort bauen sie
  Verbindungen auf.
- Die CARP-Gruppe (VHID) ist das letzte Byte der Adresse. Ist die Nummer im Netz schon vergeben, geben Sie mit `-v`
  eine andere vor.
- Liegt die Verwaltung auf derselben Karte, gilt die Änderung auf Probe. Die Weboberfläche darf dann nicht fest an diese
  Adresse gebunden sein. Ohne Knotenlink anschließend auf dem Partner `gatectl ha address NEUE-ADRESSE` aufrufen.
- `gatectl ha unshare` auf dem Master beendet die gemeinsame Nutzung.

### Verhalten bei einem Ausfall

- Fällt der Master oder eine seiner Karten aus, übernimmt der andere Knoten **immer**, auch wenn sein Stand veraltet
  sein könnte. Darauf weisen Weboberfläche, E-Mail, Systemlog und `gatectl show ha` deutlich hin.
- Die Adressen wechseln nach wenigen Sekunden. Die Weboberfläche des neuen Masters lässt Änderungen erst nach dem
  nächsten Abgleich zu, also nach rund einer Minute.
- Verbindungen zum Produkt brechen beim Wechsel ab und müssen neu aufgebaut werden. Andere Verbindungen durch den
  Paketfilter bleiben nur mit Knotenlink und gleichen Kartennamen bestehen.
- Ein zurückgekehrter Knoten bleibt Backup, außer er ist der bevorzugte Master.
- Sind beide Knoten auf allen Netzen voneinander getrennt, können beide Master sein. Schließen Sie sie deshalb an
  getrennte, abgesicherte Stromkreise an und führen Sie den Knotenlink direkt.

### Master wählen

```sh
gatectl ha master gate2         # gate2 übernimmt sofort
gatectl ha prefer gate1         # gate1 wird nach einer Rückkehr wieder Master
gatectl ha prefer -w 0 gate1    # ohne Wartezeit
gatectl ha prefer none          # Standard: Master bleibt, wer es ist
```

Die Befehle wirken auf beide Knoten und laufen auf jedem. Der bevorzugte Master übernimmt, wenn beide Stände fünf
Minuten ohne Unterbrechung gleich waren; `-w` legt 0 bis 1440 Minuten fest. Eine kurze Wartezeit lässt die Adressen bei
einem instabilen Knoten häufiger wechseln.

`ha master` lehnt den Wechsel ab, solange die Stände verschieden sind. `-f` erzwingt ihn, der neue Master arbeitet dann
mit seinem eigenen Stand. Ein Wechsel von Hand hat Vorrang: Der bevorzugte Knoten bleibt danach Backup, bis er neu
startet, erneut gewählt wird oder der andere ausfällt.

### Konflikte

Jede Minute vergleicht der zweite Knoten beide Stände, der ältere wird durch den neueren ersetzt. Wurden beide geändert,
wird nichts überschrieben und `gatectl show ha` meldet einen Konflikt. Sie entscheiden:

```sh
gatectl ha resolve local      # der Stand dieses Knotens gilt
gatectl ha resolve partner    # der Stand des anderen gilt
```

Änderungen, die Sie von Hand in Dateien vornehmen, meldet der Abgleich als Unterschied, überträgt sie aber nicht von
selbst. Auch dafür dient `ha resolve`. Auf dem Backup sind gemeinsame Einstellungen in der Weboberfläche gesperrt.

### Wartung im Cluster

| Aufgabe | Vorgehen |
|---|---|
| Aktualisieren | Zuerst das Backup aktualisieren und prüfen, dann mit `gatectl ha master` darauf wechseln, danach den bisherigen Master aktualisieren. Zwischen verschiedenen Versionen ruht der Abgleich; ändern Sie in dieser Zeit nichts. |
| Knoten ersetzen | Auf dem verbliebenen Knoten `gatectl ha leave`, dann `gatectl ha add` und den neuen Knoten koppeln. Er erhält die gemeinsamen Adressen von selbst. |
| Aus Sicherung wiederherstellen | Das Paar vorher mit `gatectl ha leave` auflösen, danach neu koppeln. Die Sicherung enthält die Kopplung nicht. |
| Auflösen | `gatectl ha leave` entfernt Konto, Schlüssel und Regeln auf beiden Knoten. Der Master behält die gemeinsamen Adressen. Ist der Partner nicht erreichbar, dort ebenfalls aufrufen, bevor er wieder ans Netz geht. |

## Sicherung und Wiederherstellung

### Sicherung erstellen

```sh
gatectl backup create /root/gate1.gbk
gatectl backup verify /root/gate1.gbk
```

Die Sicherung ist eine einzelne, verschlüsselte Datei. Das Kennwort braucht mindestens 12 Zeichen. Enthalten sind:

- `/etc` mit Konten, SSH-Hostschlüsseln, Netz, Paketfilter, Squid und CA der TLS-Prüfung,
- Resolver, Cron-Aufträge und SSH-Schlüssel der Konten,
- die Daten der Produkte samt Webzertifikat.

Weitere Pfade tragen Sie zeilenweise in `/etc/gateos/backup.extra` ein. Nicht enthalten sind Protokolle, Caches,
Sitzungen und die Kopplung eines Clusters. Die Weboberfläche hält für die Sicherung kurz an, der Fachdienst (Squid oder syslog-ng) läuft weiter.
Fehlt ein Pflichtbestandteil, endet der Befehl mit einem Fehler.

**Bewahren Sie Datei und Kennwort getrennt und außerhalb des Geräts auf.** Ohne Kennwort ist die Sicherung verloren.
`backup verify` prüft sie jederzeit, auch auf einem anderen gateOS-System.

### Jede Nacht auf ein anderes System sichern

gateOS überträgt auf Wunsch jede Nacht eine Gesamtsicherung per SFTP. In der Weboberfläche steht das unter
*Einstellungen › Betrieb › Externe Sicherung* (nur für Administratoren änderbar), an der Konsole:

```sh
gatectl show backup                                   # zeigt den Schlüssel dieses Systems
gatectl set backup server gate@backup.example.org /srv/gate
gatectl set backup passphrase                         # fragt das Kennwort ab
gatectl backup test
gatectl set backup on
gatectl backup send                                   # sofort sichern, zum Prüfen
```

1. Auf dem Server ein eigenes Konto nur für SFTP und ein Verzeichnis je System oder Paar anlegen. Den angezeigten Schlüssel dort
   in `authorized_keys` eintragen, am besten mit `restrict,command="internal-sftp"` davor. Im Cluster hat jeder Knoten einen eigenen Schlüssel, die
   Einstellungen gelten für beide.
2. Den **Hostschlüssel** des Servers vergleichen. `gatectl` zeigt seinen Fingerabdruck beim Eintragen, auf dem Server
   nennt ihn `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. Danach nimmt gateOS nur noch diesen Schlüssel an.
3. Das **Kennwort** getrennt von den Sicherungen verwahren. Das System speichert es nicht, sondern nur einen daraus
   erzeugten öffentlichen Schlüssel. Es kann seine eigenen Sicherungen deshalb nicht lesen.

Der Lauf beginnt innerhalb der eingestellten Stunde (ab Werk 2 Uhr). Zuerst prüft er die Verbindung, dann entsteht die
Sicherung, dabei hält die Weboberfläche kurz an und offene Sitzungen enden. Die Größe auf dem Server wird verglichen. Nach einem Fehler folgen
bis zu zwei weitere Versuche. Ein Fehler wird [gemeldet](#alarme), ebenso, wenn die letzte Sicherung älter als 50 Stunden
ist.

Ältere Sicherungen dieses Systems löscht gateOS auf dem Server, ab Werk bleiben 14. `gatectl set backup keep 0`
behält alle: Räumt der Server selbst auf und verbietet das Löschen, kann auch ein übernommenes gateOS vorhandene
Sicherungen nicht vernichten. Systeme mit gleichem Hostnamen brauchen getrennte Verzeichnisse.

Wiederhergestellt wird wie jede andere Sicherung: Datei vom Server holen, dann `gatectl backup verify` und
`gatectl backup restore` mit dem Kennwort.

Grenzen: Die Sicherung ist verschlüsselt, aber nicht signiert. Wer den öffentlichen Schlüssel aus dem System kennt,
könnte eine fremde Datei unterschieben; stellen Sie nur Dateien aus einer vertrauenswürdigen Ablage wieder her. Wer root auf dem System ist,
kann Kennwörter gegen den öffentlichen Schlüssel ausprobieren; wählen Sie ein langes Kennwort.

### Auf neuer Hardware wiederherstellen

1. gateOS mit derselben OpenBSD-Version und demselben Produkt neu installieren. gateOS und Produkt dürfen nicht älter
   sein als auf dem gesicherten System, sonst zuerst aktualisieren. Ein zu
   altes System meldet „unknown or insecure backup format“ und ändert nichts.
2. Die Datei auf das Gerät kopieren, etwa mit `scp`.
3. Prüfen, ohne etwas zu ändern: `gatectl -n backup restore gate1.gbk`
4. Wiederherstellen. Heißen die Karten anders, ordnen Sie sie zu:

   ```sh
   gatectl backup restore gate1.gbk em0=ix0 em1=ix1
   ```

   Zugeordnet werden die Netzwerkkarten, nicht Bündel oder VLANs. Ein Bündel erhält die MAC-Adresse seiner ersten Karte
   auf dem neuen Gerät.

5. Neu starten und Zugang, Paketfilter, Produkt und Zertifikate prüfen, bevor das Gerät den Betrieb übernimmt.

`gatectl` entschlüsselt und prüft zuerst die ganze Datei. Passen Version, Architektur, Pakete oder Karten nicht, nennt es
den Grund und ändert nichts. Der vorherige Stand wird gesichert und bei einem Fehler automatisch zurückgespielt.
`gatectl backup rollback` stellt ihn auch später wieder her.

Die Konten kommen mit ihren Nummern aus der Sicherung. Dateien, die nicht in der Sicherung stehen, folgen dem Namen
ihres Kontos; Dateien eines Kontos, das es danach nicht mehr gibt, gehen an root und verlieren setuid und setgid.
Dateien des neuen Systems, die nicht in der Sicherung stehen, bleiben erhalten, auch dessen Protokolle.

**Nach Diebstahl oder bei Verdacht auf kopierte Schlüssel** setzen Sie `-k` vor den Dateinamen. SSH-Hostschlüssel und
Webzertifikat werden dann neu erzeugt. Ersetzen Sie zusätzlich die CA der TLS-Prüfung in patchGate oder die Zertifikate der TLS-Verbindungen in syslogGate, und entfernen Sie
Konten und Schlüssel, die seit der Sicherung entzogen wurden: Die Sicherung bringt sie zurück.

Die Wiederherstellung ist absichtlich nur an der Konsole oder über SSH möglich, nicht in der Weboberfläche.

## Aktualisieren

| Was | Woher | Geprüft mit |
|---|---|---|
| OpenBSD-Korrekturen (`syspatch`) | Spiegelserver | Schlüssel des OpenBSD-Projekts |
| Pakete wie Squid (`pkg_add`) | Spiegelserver | Schlüssel des OpenBSD-Projekts |
| Produkt | Release von FROMIX | `/etc/signify/fromix-<Produkt>-1.pub` |
| gateOS | Release von FROMIX | `/etc/signify/fromix-gateos-1.pub` |

Erstellen Sie vor jeder Aktualisierung eine Sicherung.

### An der Konsole

```sh
gatectl show updates                                                 # installierte Stände
gatectl update check                                                 # was ist verfügbar?
gatectl update system                                                # OpenBSD und Pakete
gatectl update product patchgate-openbsd-amd64.tar.gz SHA256.sig     # Produkt
gatectl update product gateos-openbsd-amd64.tar.gz SHA256.sig        # gateOS
gatectl update rollback                                              # vorige Version
```

- **Reihenfolge:** zuerst das Produkt, dann gateOS. Ein älteres Produkt versteht die Meldungen eines neueren `gatectl`
  möglicherweise nicht.
- Nach neuen Korrekturen des Kernels neu starten. Eine fehlerhafte Korrektur nimmt `syspatch -r` zurück.
- Vor dem Update eines Produkts sichert das Installationsskript den bisherigen Stand und behält die Konfiguration. Läuft
  der Dienst danach nicht, stellt `gatectl` den alten Stand wieder her.
- `gatectl update rollback` kehrt zur vorigen Version zurück. Beim Produkt gehen Änderungen seit dem Update verloren,
  bei gateOS betrifft es nur Programme und Vorlagen. Für Pakete gibt es keinen automatischen Rückweg.
- Enthält der Paketfilter eigene Änderungen, bleiben die Dateien unverändert. Die neue Fassung liegt mit der Endung
  `.gateos-new` daneben, gleichen Sie sie von Hand ab.
- Ein Wechsel auf eine neue OpenBSD-Version gehört nicht zu diesen Paketen.

### In der Weboberfläche

Die Seite „Aktualisierungen“ sucht online oder nimmt hochgeladene Dateien an. Suchen, Herunterladen und Prüfen ändern
das System nicht. Erst danach zeigt sie den Plan mit Texten und installiert nach Eingabe des Kennworts genau die
geprüften Dateien. Automatisch wird höchstens gesucht, nie installiert.

### Stückliste der Software

`gatectl show sbom > sbom.json` erstellt eine Stückliste (SBOM) im Format CycloneDX 1.6. Sie nennt OpenBSD mit den
eingespielten Korrekturen, alle Pakete, gateOS und das Produkt mit ihren Go-Modulen, jeweils so, wie sie auf dem Gerät
installiert sind. In der Weboberfläche lädt ein Administrator sie auf der Seite „Aktualisierungen“ herunter. Mit der
Datei lässt sich in einem Werkzeug für Schwachstellen prüfen, ob eine Meldung dieses Gerät betrifft.

### Ohne Internetzugang

Laden Sie die Dateien auf einem anderen Rechner herunter und in der Weboberfläche hoch: für das Produkt Archiv und
`SHA256.sig`, für OpenBSD alle fehlenden `syspatch`-Dateien mit `SHA256.sig`, für Pakete die `.tgz`-Dateien.
Alternativ betreiben Sie einen internen Spiegel und tragen ihn mit `gatectl set mirror` ein.

## Störungen beheben

| Problem | Lösung |
|---|---|
| Nach einer Änderung nicht mehr erreichbar | 120 Sekunden warten, die Änderung wird zurückgenommen. Sonst an der Konsole `gatectl rollback`. |
| `gatectl` lehnt eine Änderung wegen einer wartenden ab | `gatectl show` nennt sie. Mit `gatectl confirm` bestätigen oder mit `gatectl rollback` zurücknehmen. |
| Neuer DNS-, Zeit- oder Protokollserver antwortet nicht | Nach Änderungen von Hand `gatectl sync` aufrufen. Blockierte Pakete zeigt `tcpdump -nettr /var/log/pflog`. |
| `confirm` wird abgewiesen | Eine neue SSH-Sitzung mit Terminal öffnen, bei neuen Quellen von einer zugelassenen Adresse. |
| Dienst läuft nicht | `rcctl check DIENST`, Meldungen in `/var/log/messages` und `/var/log/daemon`. |
| Update oder Sicherung abgewiesen | Es läuft bereits ein solcher Vorgang, oder der erste Start spielt noch Korrekturen ein. |
| Cluster meldet Konflikt | [Konflikte](#konflikte) |

### Nach einem Stromausfall

OpenBSD prüft die Dateisysteme beim Start und behebt übliche Schäden selbst. Ist eine Entscheidung nötig, hält der Start
mit „Automatic file system check failed“ an. Das System ist dann nicht erreichbar und nur an der Konsole zu reparieren:

1. Eingabetaste drücken, um die Shell zu starten. Die Tastatur ist hier englisch belegt.
2. `fsck -y` ausführen, danach `fsck -p`. Alle Dateisysteme müssen „clean“ melden.
3. `reboot`. Danach Dienste und Regeln prüfen und bei Datenverlust die letzte Sicherung einspielen.

gateOS automatisiert das absichtlich nicht, weil `fsck -y` Dateien verwerfen kann. Sehen Sie eine unterbrechungsfreie
Stromversorgung und einen Konsolenzugang vor.

## Technik im Detail

### Wie die Installation arbeitet

Das Medium startet eine Ramdisk mit dem unveränderten OpenBSD-Installationsprogramm und dem Installer von gateOS. Dieser
sammelt die Angaben und schreibt eine Antwortdatei, wie sie auch die automatische Installation von OpenBSD nutzt. Die
Originaldateien prüft OpenBSD mit `signify`; schlägt das fehl, bricht die Installation ab. Danach schreibt
`gateos-config` einmalig die Konfiguration aus den Vorlagen und installiert das Produkt. Das Administratorkennwort liegt
während der Installation nur als bcrypt-Hash vor und wird aus der Konfigurationsdatei entfernt, sobald die Konten
bestehen. root hat anfangs dasselbe Kennwort, kann sich damit aber nur an der
Konsole anmelden, nicht über SSH.

### Wie Änderungen geschrieben werden

`gatectl` liest die nativen Dateien, berechnet den neuen Inhalt und vergleicht unmittelbar vor dem Schreiben erneut, ob
sich etwas geändert hat. Jede Datei wird einzeln atomar ersetzt. Vorher prüfen die Werkzeuge von OpenBSD den neuen
Inhalt, zum Beispiel `pfctl -n`, `unbound-checkconf`, `ntpd -n`, `snmpd -n` und `doas -C`.

Bei Änderungen auf Probe startet zuerst ein abgekoppelter Überwachungsprozess, dann erst folgt der Eingriff. Er hängt
nicht an der Sitzung und führt die Rücknahme auch dann aus, wenn die Verbindung abbricht. Der Arbeitsstand liegt unter
`/var/db/gatectl`. Nach einem Neustart erledigt `gatectl boot` aus `/etc/rc.local` die Rücknahme. Ob eine Sitzung neu
ist, erkennt `gatectl` am Anmeldezeitpunkt des Terminals in `utmp`.

### Wie die Weboberfläche Rechte erhält

Der Produktdienst läuft als eigener Benutzer ohne root-Rechte. Für Systemeinstellungen erlaubt `doas` ihm genau einen
Aufruf, bei patchGate:

```text
permit nopass _patchgate as root cmd /usr/local/sbin/gatectl args web
```

`gatectl web` liest eine einzelne Anfrage von höchstens 64 KiB als JSON, prüft Operation, Benutzer und Werte erneut und
antwortet als JSON. Einen Weg zu beliebigen Befehlen oder Dateien gibt es nicht. patchGate erhält außerdem eng gefasste
Regeln zum Steuern von Squid und der TLS-Prüfung, syslogGate zum Steuern von syslog-ng und seiner Zertifikate.

**Grenze:** Zu den Operationen gehört die Verwaltung von Administratorkonten. Ein vollständig übernommener Produktdienst
könnte darüber ein Konto mit root-Rechten anlegen. Kennwortabfrage und Audit-Log der Weboberfläche schützen in diesem Fall
nicht, weil sie im selben Dienst liegen. Senden Sie Protokolle deshalb an einen getrennten Server.

### Wie sich Knoten koppeln

1. Der erste Knoten erzeugt einen zufälligen Code aus 12 Zeichen (60 Bit, ohne verwechselbare Zeichen).
2. Beide Knoten leiten daraus mit PBKDF2-HMAC-SHA-256 und 2.000.000 Runden zwei Geheimnisse ab: einen einmaligen
   SSH-Schlüssel und einen Schlüssel für den Echtheitsnachweis. Die vielen Runden machen das Durchprobieren
   aufgezeichneter Anmeldungen sehr teuer.
3. Der zweite Knoten meldet sich mit dem einmaligen Schlüssel an. Der erste beweist mit einem HMAC über seinen
   SSH-Hostschlüssel, dass er den Code kennt. Ein Angreifer dazwischen kann das nicht. Der Code ersetzt damit den
   Vergleich von Fingerabdrücken.
4. Danach tauschen beide dauerhafte Ed25519-Schlüssel aus. Der einmalige Zugang verfällt.

Jeder Knoten hat für den anderen das Konto `_gatepair` mit gesperrtem Kennwort. Dessen Schlüssel gilt nur von der Adresse
des Partners und startet nur `gatectl` mit festem Argument. **Beide Knoten vertrauen einander:** Weil auch
Administratorkonten übertragen werden, kontrolliert jemand, der einen Knoten vollständig übernimmt, auch den anderen.

### Wie der Wechsel funktioniert

Beide Knoten senden CARP-Ankündigungen; bleiben die des Masters aus, übernimmt das Backup. `net.inet.carp.preempt` ist
ausgeschaltet, damit ein zurückgekehrter Knoten nicht sofort wieder übernimmt. Nach jedem Start stuft er sich zurück
(`carpdemote`), bis beide Stände gleich sind. Fällt der andere vorher aus, übernimmt er trotzdem. Verteilen sich die
Adressen nach einer kurzen Störung auf beide Knoten, führt der Abgleich sie binnen einer Minute zusammen.

### Format der Gesamtsicherung

- Verschlüsselung mit AES-256-GCM in Blöcken von 64 KiB
- Schlüssel aus dem Kennwort mit Argon2id (3 Durchläufe, 64 MiB, 4 Threads, zufälliges Salz von 16 Byte)
- Jeder Block sichert den vollständigen Dateikopf mit ab. Der Einmalwert enthält Zähler und Endkennzeichen, daher fallen
  gekürzte, vertauschte und veränderte Blöcke auf.
- Ein Manifest nennt Zeitpunkt, Versionen, Pakete und Karten mit Rolle und MAC-Adresse.
- Bei der externen Sicherung entsteht aus dem Kennwort ein Schlüsselpaar aus ML-KEM-768 und X25519 (HPKE, RFC 9180).
  Jede Datei erhält einen eigenen Schlüssel, den nur das Kennwort wieder öffnet.

Der Quellcode steht in [`internal/sysbackup`](../internal/sysbackup).

### Vertrauen bei Updates

FROMIX signiert die Prüfsummen jedes Releases mit `signify`, dem Werkzeug von OpenBSD. Je Produkt gibt es einen eigenen
Schlüssel. Der private liegt nur auf einem getrennten Signierrechner, der öffentliche ist Teil des Systems und dieses
[Repositorys](../keys). `gatectl` kopiert die Dateien in ein privates Verzeichnis, prüft dort die Signatur und
installiert genau diese Kopie. Einen schon vorhandenen Schlüssel ersetzt ein Update nie.

## Von Hand arbeiten

gateOS verhindert die Arbeit mit den Werkzeugen von OpenBSD nicht. Für Fälle, die `gatectl` ablehnt, hat sich dieses
Vorgehen bewährt:

1. An der Konsole arbeiten, nicht über das Netz, das Sie gerade ändern.
2. Originale mit `cp -p` in ein privates Verzeichnis sichern (`umask 077`, `mktemp -d /root/wechsel.XXXXXXXX`).
3. Eine Kopie bearbeiten, mit `diff -u` vergleichen und prüfen:

   | Datei | Prüfung | Aktivierung |
   |---|---|---|
   | `/etc/pf.conf`, `/etc/pf.d/*` | `pfctl -nf /etc/pf.conf` | `pfctl -f /etc/pf.conf` |
   | `/var/unbound/etc/unbound.N.conf` | `unbound-checkconf DATEI` | `rcctl restart unbound_N` |
   | `/etc/ntpd.conf` | `ntpd -n` | `rcctl restart ntpd` |
   | `/etc/hostname.*` | mit `ifconfig` vergleichen | `sh /etc/netstart KARTE` |

4. Hat sich ein DNS-, Zeit-, Protokoll- oder Mailserver geändert, vor dem Neustart des Dienstes `gatectl sync` aufrufen.
5. Wirkung mit einer neuen Verbindung prüfen, sonst das Original zurückkopieren und erneut laden.

**Zugang im Notfall entziehen:** Die Quellen der Verwaltung stehen an zwei Stellen, in der Tabelle `MGMT_HOSTS` in
`/etc/pf.conf` (SSH) und in der Regel für Port 8443 in `/etc/pf.d/patchgate.conf` (Weboberfläche). Entfernen Sie die
Quelle in beiden, laden Sie die Regeln und beenden Sie bestehende Verbindungen mit `pfctl -k ADRESSE`.

Abweichungen von der Vorlage haben ihren Preis: `gatectl access` und Rollenwechsel lehnen den Paketfilter danach ab, und
Updates legen neue Regeln nur daneben. Halten Sie eigene Änderungen klein und dokumentiert.

## Wichtige Dateien

| Pfad | Inhalt |
|---|---|
| `/etc/hostname.*`, `/etc/mygate` | Karten, Routing-Domains, Rollen, Routen |
| `/etc/pf.conf`, `/etc/pf.d/` | Paketfilter. `outbound.conf`, `pair.conf` und `snmp.conf` schreibt nur `gatectl` |
| `/var/unbound/etc/unbound.0.conf`, `unbound.1.conf` | Resolver je Routing-Domain |
| `/etc/ntpd.conf`, `/etc/syslog.conf`, `/etc/snmpd.conf` | Zeit, Protokolle, SNMP |
| `/etc/gateos/system.conf`, `node.conf` | Angaben der Installation. Gepflegt wird später nur noch der HTTP-Proxy; Änderungen an anderen Werten wirken nicht. |
| `/etc/gateos/roles` | Karten der Rollen |
| `/etc/gateos/templates/` | Vorlagen der installierten Version |
| `/etc/gateos/backup.extra` | zusätzliche Pfade der Gesamtsicherung |
| `/etc/gateos/offsite.json`, `offsite_key` | Ziel der externen Sicherung und eigener SSH-Schlüssel dafür |
| `/etc/signify/` | öffentliche Schlüssel für Updates |
| `/etc/rc.local` | Schritte beim Start: erster Start, `gatectl boot`, Zugangshinweise |
| `/var/db/gatectl/` | wartende und letzte Änderung, Schlüssel des Clusters, Zustand der Alarme (`watch.json`) |
| `/var/db/gateos-restore/`, `/var/backups/` | Stände vor Wiederherstellung und Updates |

## Grenzen

- **Ohne Produkt** keine Weboberfläche und kein Cluster, siehe [Mit oder ohne Produkt](#mit-oder-ohne-produkt).
- **Nur amd64.**
- **IPv6 nur neben IPv4** und nur mit festen Adressen, siehe [IPv6](#ipv6). Knotenlink und Kopplung eines Clusters
  verwenden IPv4.
- **Echte Hardware:** Geprüft ist gateOS bisher in virtuellen Maschinen mit BIOS und UEFI. Der Nachweis auf physischen
  Geräten steht aus.
- **Kein verschlüsselter Datenträger**, siehe [Partitionen](#partitionen).
- **Keine DNSSEC-Prüfung** im lokalen Resolver.
- **Proxy-Verbindungen** überstehen einen Wechsel im Cluster nicht.
- **Gepufferte Protokolle** von syslogGate bleiben auf dem Knoten, der sie empfangen hat, bis er wieder senden kann.
- **Vollständig übernommener Produktdienst:** kann Administratorkonten anlegen, siehe
  [Rechte der Weboberfläche](#wie-die-weboberfläche-rechte-erhält).
- **Keine Zertifizierung:** gateOS ist weder vom BSI noch von einer anderen Stelle zertifiziert.
- **OpenBSD-Versionswechsel:** Ein geführtes Verfahren gibt es noch nicht.

gateOS basiert auf OpenBSD und ist nicht mit dem OpenBSD-Projekt verbunden.
