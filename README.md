# Mein Mailprogramm

Ein E-Mail-Programm für Windows, das mehrere Konten an einem Ort zusammenführt,
zum Beispiel GMX, Uni-Mail, Arbeits-Mail (Outlook / Microsoft 365) und Gmail.

- Oben gibt es eine Leiste mit einem eigenen Reiter für jedes Konto. Ein Klick wechselt das Konto,
  und jeder Reiter zeigt die Zahl der ungelesenen E-Mails.
- Die Konten sind getrennt. Jedes hat eigene Ordner, Entwürfe und gesendete E-Mails.
- Du kannst E-Mails empfangen, lesen und schreiben, antworten, weiterleiten, Anhänge mitschicken und suchen.
- Das Programm läuft nur auf deinem eigenen Computer. Die Passwörter werden mit dem Windows-Benutzerkonto verschlüsselt.

## Einrichten

1. Lade das Repository als ZIP herunter: **Code → Download ZIP**.
2. Entpacke die ZIP-Datei.
3. Doppelklicke auf **`INSTALLIEREN.bat`**.
   Die Einrichtung installiert Python bei Bedarf und legt das Symbol
   **„Mein Mailprogramm“** auf dem Desktop an.

Alle Einzelheiten stehen in [`ANLEITUNG.txt`](ANLEITUNG.txt).

## Dateien

| Datei | Zweck |
|---|---|
| `INSTALLIEREN.bat` | Startet die Einrichtung per Doppelklick |
| `installieren.py` | Kopiert das Programm und legt die Desktop-Verknüpfung an |
| `mailprogramm.py` | Das Programm selbst (lokaler Server, IMAP/SMTP) |
| `web/index.html` | Die Oberfläche |
| `web/mailprogramm.ico` | Programmsymbol |
| `ANLEITUNG.txt` | Anleitung für Nutzer |

Das Programm braucht nur Python 3.9 oder neuer und keine Zusatzpakete.
