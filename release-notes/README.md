# Release Notes

Je Version eine Datei `<Version>.md`, z. B. `1.0.0.md`. `build/build.sh package` legt sie als
`RELEASE-NOTES.md` in das signierte Updatepaket; die Weboberfläche zeigt sie vor einem Update
an, erst nach der Signaturprüfung. Ohne diese Datei bricht der Bau eines Releases ab.

Jede Datei enthält den Satz: „gateOS basiert auf OpenBSD und ist nicht mit dem
OpenBSD-Projekt verbunden.“
