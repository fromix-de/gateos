# VirtualBox · patchGate auf OpenBSD 8.0 amd64

Verfahrensreferenz für ein isoliertes Labor. Vor der Installation die SHA-256-Prüfsumme des Mediums vergleichen. Nur leere Zielplatten verwenden. **Der Installer löscht die Zielplatte vollständig.**

Ältere Snapshots der Build-VM und vier betroffener Hilfsgäste enthalten ersetzte Kennwörter. Nach Wiederherstellung eines solchen Stands die Kennwörter vor weiterer Nutzung isoliert wechseln.

## 1. VM und Netze vorbereiten

`tests/new-lab.ps1` erzeugt bei jedem Aufruf drei weitere Gäste. Die Zuordnung vorhandener Gäste steht in `test/out`. Die
Build-VM hat keine Netzkarte. Voraussetzung ist das signaturgeprüfte
OpenBSD-8.0-amd64-ISO unter `test/out/media80/install80.iso`. Das Skript
vergleicht dessen SHA256 vor der Registrierung. Es startet keine Gäste.

VirtualBox mit Gasttyp **OpenBSD (64-bit)**, 2 virtuellen CPUs, 2 GB RAM, 32 GB dynamischer SATA-Platte und optischem Laufwerk als erprobte Ausstattung verwenden. ISO einlegen, zuerst vom optischen Laufwerk starten. Für UEFI vor dem ersten Start EFI aktivieren. Für den BIOS-Test EFI ausgeschaltet lassen.

Alle drei Adapter als **Internes Netzwerk** mit **Intel PRO/1000 MT Desktop (82540EM)** einrichten und „Kabel verbunden“ aktivieren. Drei verschiedene Netznamen wählen. Die Gegenstellen jeweils an das gleichnamige interne Netz anschließen. Kein NAT, keine Netzwerkbrücke, keine Verbindung ins Produktivnetz.

| Adapter | Rolle | Gegenstelle |
|---|---|---|
| 1 | Verwaltung | Administrations-VM mit Browser und eigenem DNS |
| 2 | Clients | Zwei Testclients ohne Standardroute und ohne weitere Netzkarte |
| 3 | Internet | Testserver mit DNS und zwei HTTP-Zielen mit unterschiedlichen Namen und Adressen |

Die drei Netze brauchen unterschiedliche IPv4-Subnetze. Je Netz ein eigenes /24 wählen und der Appliance jeweils die erste nutzbare Adresse geben. Die Gegenstellen erhalten andere freie Adressen im selben Netz. Die MAC-Adressen der drei Adapter vorab notieren. Der Host hat bei internen Netzen keinen direkten Zugriff.

Für den HTTP-Test zwei Namen unter einer lokal aufgelösten Subdomain von `example.org` vorbereiten. Beide müssen vom Dienste-DNS auf die beiden Testziele aufgelöst werden. Unter `.test` lieferte der lokale Resolver NXDOMAIN. Beide Ziele vorab unabhängig vom Proxy prüfen. Am besten je eine kleine Textdatei mit eindeutigem Inhalt bereitstellen.

## 2. Installieren

1. Deutsch wählen und die Hardware prüfen. Es muss **patchGate dev** erscheinen. Eine Produktauswahl gibt es nicht.
2. Nur die neue leere Platte auswählen. Größe und Löschwarnung prüfen und bestätigen.
3. Die Rollen anhand der MAC-Adressen zuordnen. Mit den Pfeiltasten wechseln, mit Enter bestätigen. Statische Adressen und Präfixlänge 24 eingeben.
4. Im reinen Testnetz kann die Verwaltung ohne Gateway bleiben. Für die Karte „Internet“ den isolierten Testserver als Gateway eintragen, wenn er wie im Test die Gegenstelle für alle externen Ziele ist. Keine Weiterleitung ins Internet aktivieren.
5. Hostname, Domain, DNS für Verwaltung und Dienste sowie Zeitzone eintragen. Der Dienste-DNS liegt im externen Netz. NTP und vorgeschalteten Proxy für den Offline-Test leer lassen.
6. Einen eigenen Testadministrator mit einem nur hier verwendeten Kennwort ab zwölf Zeichen anlegen. Verwaltung auf das Verwaltungsnetz und Proxy-Clients auf das interne Netz begrenzen.
7. Beide Zusammenfassungsseiten auf Zugangsgrenzen und verständliche Korrektur unvollständiger Angaben prüfen. Enter auf der letzten Seite startet die Installation. Anschließend ISO auswerfen und von Platte neu starten. Offline können Firmware- und Updateabrufe scheitern.

## 3. Wirkung kontrollieren

Von der Administrations-VM `https://<Verwaltungsadresse>:8443/` öffnen. Das selbstsignierte Zertifikat vor der Anmeldung mit dem SHA256-Fingerabdruck an der Appliance-Konsole vergleichen.

```sh
openssl x509 -in /var/db/patchgate/webui.crt -noout -fingerprint -sha256
```

Auf beiden Clients den HTTP-Proxy **interne Appliance-Adresse, Port 3128** einstellen. Beide Ziele ausdrücklich über HTTP auf Port 80 anfragen. Alternativ je Ziel mit curl testen.

```sh
curl -i --noproxy "" -x "http://<interne-Adresse>:3128" "http://<Zielname>/<Testdatei>"
```

Die Platzhalter vor dem Aufruf einschließlich der Winkelklammern ersetzen.

| Schritt | Erwartung |
|---|---|
| Ohne Proxy und aus dem Clientnetz | Kein direkter Zielzugriff, kein Verwaltungszugang |
| Noch keine Regel | Viermal HTTP 403 mit ERR_ACCESS_DENIED |
| In der Weboberfläche für Client A nur den ersten Zielnamen auf HTTP/80 freigeben | Nur A zum ersten Ziel erhält HTTP 200 und den richtigen Dateiinhalt. Alle anderen Anfragen bleiben gesperrt. |
| Appliance neu starten | Dasselbe Ergebnis mit frischen Anfragen |
| Regel löschen | Wieder viermal HTTP 403 |

Ablehnungsgrund in der Oberfläche und Verhalten bestehender Verbindungen nach Entzug festhalten. DNS- und Verbindungsfehler belegen keine Sperre. Bei HTTP 503 mit ERR_DNS_FAIL den Dienste-DNS prüfen. Für die manuelle Abnahme Dauer bis zur ersten Freigabe, Rückfragen, Konsoleneingriffe und unklare Meldungen festhalten. 15 Minuten sind eine Orientierung. Alle Sicherheitsprüfungen bleiben erforderlich.

## Abnahme des Entwicklungsmediums

Prüfpunkte für BIOS und UEFI einschließlich der automatischen Aktivierung von `system` bei Erstinstallation

1. Auf der Netzwerkseite sind alle Rollen erklärt. „Proxy“ belegt die Rollen Clients und Internet gemeinsam, die Verwaltung bleibt separat. Bei acht Einträgen dürfen Hinweise und Fehler den Rahmen nicht überschreiben.
2. Unter Zugriffsberechtigungen im Feld Verwaltung zum dritten Oktett navigieren. Mit Links/Rechts, Rücktaste und Entf aus `192.0.2.15` die Adresse `192.0.33.15` machen. Den Beispielwert vor dem Weitergehen durch die richtige Laboradresse ersetzen. Auch schnelle Tastenfolgen und die Maskierung der Kennwortfelder prüfen.
3. Die Zusammenfassung zeigt keine Zeile „Erweiterungen“. Zurückgehen und prüfen, ob bereits bestätigte Werte erhalten bleiben.

## Komponenten im Labor prüfen

Für beide Betriebsfälle lokale Anpassungen berücksichtigen. Beim DNS-Wechsel betroffene Dateien und Dienste, Auflösung aus Sicht des Proxys und Rücknahme bei Nichterreichbarkeit dokumentieren. Beim Verwaltungswechsel den Verlust der alten Berechtigung und das Verhalten bestehender Sitzungen getrennt beurteilen.

Vor jedem manuellen Laden einer PF-Testkopie zuerst die Erzeugung auf Fehler prüfen und leere Dateien verwerfen. Anschließend die vollständige Ausgabe von `pfctl -nvf` mit dem gesicherten Ausgangsstand vergleichen. Nur bei genau der beabsichtigten Differenz laden. Auch eine leere Datei besteht die Syntaxprüfung und kann den aktiven Filterregelsatz entfernen.

Bei zwei Quellnetzen am selben Helfer vor der Probe den Rückweg zur zweiten Adresse prüfen. Im VirtualBox-Test benötigte die Appliance eine temporäre Hostroute zur zweiten Adresse über die erste Helferadresse. Eine direkte Route über die Schnittstelle ließ die SSH-Verbindung im PF-Zustand PROXY:SRC stehen. Ein Timeout allein belegt deshalb keine Sperre. Erst wenn jede Quelle während ihrer Freigabe beide Ports erreicht, ist die Gegenprobe aussagekräftig. Die Route gehört ausschließlich in die rücksetzbare Testkopie.

Auf isolierten OpenBSD-Helfern aus dem gateOS-Verzeichnis ausführen. Die Variablen stehen für eigene Testwerte.

```sh
ksh tests/proxy.ksh "$proxy_ip" "$frischer_name" "$gesperrter_name" "$testzeile"
ksh tests/management.ksh "$geraete_ip" "$erlaubte_quell_ip" "$gesperrte_quell_ip"
```

Der HTTP-Test erwartet auf Port 3128 ein kontrolliertes Ziel mit der Testzeile unter `/check`. Die Portprobe benötigt beide Quelladressen auf dem Helfer und erwartet beim gesperrten Zugang einen Timeout. Die Gegenprobe mit vertauschten Rollen nach der Umstellung schließt viele Routingfehler aus. Anmeldung, PF-Quelle und DNS-Zieladresse zusätzlich kontrollieren.

### Frische HTTPS-Anmeldung im isolierten Labor

Den Testhelfer `./tests/management-login` nach den Zielprüfungen separat für den OpenBSD-Helfer bauen. Er gehört nicht auf die Appliance. Den SHA-256-Fingerabdruck des tatsächlich eingerichteten Webzertifikats unabhängig an der vertrauenswürdigen Appliance-Konsole ermitteln, beispielsweise mit `openssl x509 -in /var/db/patchgate/webui.crt -noout -fingerprint -sha256`. Nur den hexadezimalen Wert übernehmen. Keinen aus der zu prüfenden Netzwerkverbindung gewonnenen Wert als Vertrauensanker einsetzen.

Auf dem Helfer ein ausschließlich für die Testkopie bestimmtes Lesekonto verwenden. Die folgenden Befehle in einer interaktiven ksh ohne Befehlsverfolgung ausführen. Die Variablen für Ziel, Quelle, Fingerabdruck und Benutzer vorher setzen.

```sh
stty -echo
IFS= read -r kennwort
stty echo
print -r -- "$kennwort" | ./management-login "$geraete_ip" "$erlaubte_quell_ip" "$fingerabdruck" "$benutzer"
unset kennwort
```

Jeder Aufruf bindet alle neuen TCP-Verbindungen an die angegebene IPv4-Quelle. Für das selbstsignierte Laborzertifikat prüft der Helfer die exakte Zertifikatsbindung und Gültigkeitsdauer. Eine Prüfung über öffentliche Zertifizierungsstellen oder DNS-Namen findet nicht statt. Der erste Abruf von `/clients` muss ohne Anmeldung HTTP 401 liefern, die Anmeldung danach eine Sitzung öffnen und der Abruf mit ihrem Cookie HTTP 200 liefern. Weiterleitungen werden nicht verfolgt. Die tatsächliche Quelle zusätzlich am PF-Zustand prüfen.

## Abnahme der Gesamtwiederherstellung

1. Auf der Quell-VM eine individuelle PF-Anpassung, eine zusätzliche eingebundene Konfigurationsdatei, einen Produktbenutzer und eine begrenzte Freigabe einrichten. Fingerabdrücke von Webzertifikat, SSH-Hostschlüssel und Inspektions-CA dokumentieren. Einen Testclient mit dieser CA einrichten.
2. Eine Gesamtdatei extern ablegen. Danach die Quell-VM abschalten. Auf einer leeren VM mit anderer Schnittstellenreihenfolge gateOS installieren.
3. Falsches Kennwort, beschädigte Sicherung und inkompatible Version separat prüfen. Der frische Installationsstand muss jeweils unverändert erreichbar bleiben.
4. Im Webdialog nur die gültige Datei und das Kennwort verwenden, Rollen zuordnen und den Import abschließen. Keine zweite Schlüsseldatei und kein manueller Nachbau von Regeln. Einen abgebrochenen Import in einem eigenen Durchlauf prüfen.
5. Nach Neustart die Zugänge, lokalen Änderungen, Fingerabdrücke und erlaubten sowie abgewiesenen Verbindungen vergleichen. Ein bisher vertrauender Client muss ein neu durch die wiederhergestellte Inspektions-CA ausgestelltes Testzertifikat akzeptieren. Der temporäre Installationszugang darf nicht mehr funktionieren.
