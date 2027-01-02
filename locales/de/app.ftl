## Desktop application strings (German)
## Strings are organized by feature area. Brand names use terms defined in tray.ftl (-app-name, -server-name).

## Common actions and labels
common-cancel = Abbrechen
common-confirm = Bestätigen
common-confirm-password = Passwort bestätigen
common-master-password = Master-Passwort
common-deny = Ablehnen
common-approve = Genehmigen
common-quit = Beenden
common-copy = Kopieren
common-esc = Esc
common-return = Eingabe
common-fingerprint = FINGERABDRUCK
common-fingerprint-phrase = Fingerabdruck-Phrase
common-fingerprint-phrase-header = FINGERABDRUCK-PHRASE
common-request = Anfrage

## Browser pair prompt
browser-pair-window-title = Browser verbinden
browser-pair-title = { $browser } verbinden?
browser-pair-body = Die { -app-name }-Erweiterung ({ $browser }) möchte sich verbinden. Prüfen Sie, ob dieser Code mit dem in der Erweiterung übereinstimmt:
browser-pair-deny-tooltip = Verbindung ablehnen
browser-pair-approve-tooltip = Diesen Browser zulassen
browser-pair-approve = Verbinden

## Browser picker prompt
browser-picker-fill-card = Karte ausfüllen
browser-picker-fill-login = Login ausfüllen
browser-picker-insecure-http = Nicht verschlüsselt (http)
browser-picker-cancel-tooltip = Nicht ausfüllen
browser-picker-fill-anyway-tooltip = Trotz der Warnung ausfüllen
browser-picker-fill-anyway = Trotzdem ausfüllen
browser-picker-confirm-password-tooltip = Master-Passwort bestätigen
browser-picker-search-cards = Karten durchsuchen
browser-picker-search-vault = Tresor durchsuchen
browser-picker-no-matches = Keine Treffer
browser-picker-no-cards = Keine Karten
browser-picker-no-login-for-host = Kein Login für { $host }
browser-picker-add-card-hint = Karte in { -app-name } hinzufügen
browser-picker-type-to-search = Tippen zum Suchen
browser-picker-other-site = andere Website
browser-picker-return-biometric = Eingabe · dann { $biometric }
browser-picker-return-fill = Eingabe · ausfüllen

## Browser save / passkey prompt
browser-save-window-title = Login speichern
browser-save-title-passkey-save = Passkey speichern?
browser-save-title-passkey-sign-in = Mit einem Passkey anmelden?
browser-save-title-address = Diese Adresse hinzufügen?
browser-save-title-update = Passwort aktualisieren?
browser-save-title-save-password = Passwort speichern?
browser-save-title-new-login = Neuen Login speichern?
browser-save-title-login = Login speichern?
browser-save-password-step-hint = Geben Sie Ihr Master-Passwort ein, um fortzufahren.
browser-save-account-on-site = Konto auf der Website
browser-save-username-from-page = Benutzername von der Seite
browser-save-no-username = Kein Benutzername auf der Seite
browser-save-updating = Wird aktualisiert
browser-save-generated = Von { -app-name } generiertes Passwort
browser-save-add-host-to = { $host } hinzufügen zu
browser-save-so-it-matches = damit er nächstes Mal passt.
browser-save-label-save-in = Speichern in
browser-save-label-passkey = Passkey
browser-save-label-login-to-update = Zu ändernder Login
browser-save-click-to-answer = Zum Antworten klicken
browser-save-cancel-tooltip = Dem Browser überlassen
browser-save-never-tooltip = Für diese Website nie anbieten
browser-save-never = Nie für diese Website
browser-save-not-now-tooltip = Dieses Mal überspringen
browser-save-not-now = Nicht jetzt
browser-save-sign-in-tooltip = Mit Passkey anmelden
browser-save-add-tooltip = Zum Tresor hinzufügen
browser-save-update-tooltip = Gespeicherten Login aktualisieren
browser-save-save-tooltip = Im Tresor speichern
browser-save-sign-in = Anmelden
browser-save-add = Hinzufügen
browser-save-update = Ändern
browser-save-save = Speichern

## SSH sign prompt
ssh-window-title = SSH-Signaturanfrage
ssh-request-body = { $process } möchte { $key } verwenden
ssh-request-body-purpose = { $process } möchte { $key } verwenden ({ $purpose })
ssh-remember-label = Für diesen Schlüssel nicht mehr fragen
ssh-ask-every-time = Jedes Mal fragen
ssh-deny-tooltip = Signieren ablehnen
ssh-approve-tooltip = Signieren erlauben
ssh-approve-with-biometric = Mit { $biometric } genehmigen
ssh-denies-in = Wird in { $seconds } s automatisch abgelehnt

## Login request prompt
login-request-window-title = Anmeldeanfrage
login-request-title = Melden Sie sich gerade an?
login-request-body = { $device } möchte sich bei { $email } anmelden.
login-request-body-ip = { $device } möchte sich von { $ip } aus bei { $email } anmelden.
login-request-body-created = { $device } möchte sich bei { $email } anmelden ({ $created }).
login-request-body-ip-created = { $device } möchte sich von { $ip } aus bei { $email } anmelden ({ $created }).
login-request-confirm-hint = Bestätigen Sie nur, wenn das anfragende Gerät dieselbe Phrase anzeigt. Mit der Bestätigung erhält es Zugriff auf Ihren Tresor.
login-request-waiting = { $count ->
    [one] Danach noch { $count } weitere Anfrage
   *[other] Danach noch { $count } weitere Anfragen
}
login-request-deny-tooltip = Anmeldung ablehnen
login-request-deny-label = Anmeldung ablehnen
login-request-approve-tooltip = Anmeldung genehmigen
login-request-approve = Anmeldung bestätigen

## Startup refusal window
refusal-window-title = { -app-name } wurde nicht gestartet
refusal-start-anyway-tooltip = Trotz des Risikos ausführen
refusal-start-anyway = Trotzdem starten (nicht empfohlen)
refusal-quit-tooltip = { -app-name } beenden

## Shared UI controls & accessibility
common-show = Anzeigen
common-hide = Verbergen
common-show-field = Anzeigen: { $label }
common-reveal-field = Aufdecken: { $label }
common-hide-field = Verbergen: { $label }
common-close = Schließen
common-yes = Ja
common-no = Nein
common-delete = Löschen
common-delete-question = Löschen?
common-remove = Entfernen
common-reject = Ablehnen
common-restore = Zurückholen
common-back = Zurück
common-none = Keine
common-email = E-Mail
common-pin = PIN
common-password = Passwort
common-code = Code
common-settings = Einstellungen
common-lock = Sperren
common-unlock = Entsperren
common-log-out = Abmelden
common-log-in = Anmelden
common-accounts = Konten
common-empty-state = Leerer Zustand
common-copy-totp = TOTP kopieren
common-copy-totp-code = TOTP-Code kopieren
common-copy-value = Kopieren: { $value }
shortcut-press-prompt = Tastenkürzel drücken…
shortcut-hint-clearable = Klicken und ein Tastenkürzel drücken; Entf entfernt es
shortcut-hint = Klicken und ein Tastenkürzel drücken

## Security issues badge
security-badge-label = Sicherheitsprobleme übergangen
security-badge-accessible = Mit übergangenen Sicherheitsproblemen gestartet

## Account switcher
accounts-add = Konto hinzufügen
accounts-logout-question = Von { $email } abmelden? Die lokalen Daten dieses Kontos werden entfernt.
accounts-logout-tooltip = Von diesem Konto abmelden
accounts-logout-confirm = Abmelden bestätigen
accounts-logout-cancel-tooltip = Angemeldet bleiben
accounts-logout-cancel = Abmelden abbrechen
accounts-email-at-host = { $email } @ { $host }

## Lock & login windows
auth-lock-window-title = { -app-name } – gesperrt
auth-vault-locked = Tresor gesperrt
auth-unlock-with-biometric = Mit { $biometric } entsperren
auth-waiting-for-biometric = Warten auf { $biometric }…
auth-or-enter-pin = oder PIN eingeben
auth-or-enter-master-password = oder Master-Passwort eingeben
auth-use-master-password-instead = Stattdessen Master-Passwort verwenden
auth-get-hint = Passwort-Hinweis anfordern
auth-info-label = Meldung
auth-unlock-with-pin = Mit PIN entsperren
auth-unlock-error = Fehler beim Entsperren
auth-unlock-with-master-tooltip = Mit Master-Passwort entsperren
auth-unlocking = Wird entsperrt…
auth-settings-shortcut = Einstellungen  { $mod },
auth-login-window-title = { -app-name } – anmelden
auth-step-two-step = Zwei-Faktor-Anmeldung
auth-step-login-with-device = Mit Gerät anmelden
auth-step-verify-device = Dieses Gerät verifizieren
auth-server-url = Server-URL
auth-server-placeholder = https://tresor.example.com
auth-saved-servers = Gespeicherte Server
auth-server-error = Serverfehler
auth-server-warning = Serverwarnung
auth-server-status = Serverstatus
auth-email-placeholder = name@example.com
auth-two-step-provider = Zwei-Faktor-Anbieter
auth-two-step-hint = Hinweis zur Zwei-Faktor-Anmeldung
auth-open-duo = Duo im Browser öffnen
auth-duo-placeholder = Adresse der Seite, auf der Duo endete
auth-duo-label = Adresse der Duo-Seite
auth-verification-code = Verifizierungscode
auth-security-key-status = Status des Sicherheitsschlüssels
auth-security-key-pin = Schlüssel-PIN
auth-use-bluetooth-key = Bluetooth-Schlüssel
auth-send-email-code = Code per E-Mail senden
auth-remember-device = Dieses Gerät merken
auth-new-device-hint = Wir haben Ihnen einen Verifizierungscode per E-Mail geschickt, um dieses neue Gerät zu bestätigen.
auth-device-verification-code = Code zur Geräteverifizierung
auth-device-login-hint = Genehmigen Sie die Anfrage auf einem Gerät, auf dem Sie bereits angemeldet sind: im Web-Tresor, in einer mobilen App oder einer anderen Desktop-App. Genehmigen Sie nur, wenn dort diese Phrase steht:
auth-waiting-approval = Warten auf Genehmigung…
auth-login-error = Anmeldefehler
auth-continue = Weiter
auth-working = Bitte warten…
auth-waiting-for-key = Warten auf Schlüssel…
auth-use-security-key = Schlüssel verwenden
auth-back-tooltip = Zurückgehen
auth-cancel-signin-tooltip = Anmeldung abbrechen

## Quick search panel
quick-window-title = { -app-name }-Schnellsuche
quick-search-label = Schnellsuche
quick-use-master-password = Master-Passwort verwenden
quick-use-pin = PIN verwenden
quick-enter-pin-to-search = PIN eingeben, um zu suchen
quick-enter-master-to-search = Master-Passwort eingeben, um zu suchen
quick-hint-user = Benutzer
quick-hint-username = Benutzername
quick-hint-password = Passwort
quick-hint-totp = TOTP
quick-hint-type = tippen
quick-hint-auto-type = Auto-Type
quick-hint-open = öffnen
quick-hint-edit = ändern

## Auto-type row button
row-auto-type-label = Auto-type
row-auto-type-desc = Tippt Benutzername, Tab und Passwort in die App dahinter
row-auto-type-tooltip = Login per Auto-Type eingeben

## Password generator
generator-title = Passwortgenerator
generator-close-label = Generator schließen
generator-type-label = Generatortyp
generator-type-password = Passwort
generator-type-passphrase = Passphrase
generator-value-label = Generierter Wert
generator-copy-value-label = Generierten Wert kopieren
generator-regenerate = Neu generieren
generator-use-tooltip = Dieses Passwort eintragen
generator-use-button = Dieses Passwort verwenden
generator-length = Länge
generator-min-numbers = Ziffern (min.)
generator-min-special = Sonderzeichen (min.)
generator-num-words = Anzahl Wörter
generator-separator = Trennzeichen
generator-capitalize = Großschreibung
generator-include-number = Mit Ziffer
generator-avoid-ambiguous = Ähnliche Zeichen meiden
generator-unsaved-header = Nicht gespeicherte Passwörter von Websites
generator-copy-password-tooltip = Passwort kopieren
generator-copy-password-for = Passwort für { $host } kopieren
generator-save-as-login-tooltip = Als neuen Login speichern
generator-save-as-login = Als Login speichern
generator-save-as-login-for = Als Login für { $host } speichern
generator-remove-history-tooltip = Aus dem Verlauf entfernen
generator-remove-password-for = Passwort für { $host } entfernen

## Folder namer
folder-namer-offline = Offline: Änderungen brauchen den Server
folder-namer-exists = Ordner existiert: Die Einträge werden nach { $existing } verschoben
folder-namer-placeholder = Name oder Ordner/Unterordner
folder-namer-label = Name des neuen Ordners
folder-namer-status = Status des Ordnernamens
folder-namer-cancel-label = Neuen Ordner abbrechen
folder-namer-move-tooltip = In Ordner verschieben
folder-namer-create-tooltip = Ordner erstellen und verschieben
folder-namer-move = Verschieben
folder-namer-create-and-move = Erstellen
folder-namer-move-to = Nach { $existing } verschieben

## Item list bar
list-bar-move-tooltip = In Ordner verschieben
list-bar-move = In Ordner
list-bar-move-selected-label = Ausgewählte Einträge in einen Ordner verschieben
list-bar-new-folder = Neuer Ordner…
list-bar-item-count = { $count ->
    [one] { $count } Eintrag
   *[other] { $count } Einträge
}
list-bar-trash-count = { $count ->
    [one] { $count } Eintrag im Papierkorb
   *[other] { $count } Einträge im Papierkorb
}
list-bar-select-tooltip = Mehrere Einträge auswählen
list-bar-select = Auswählen
list-bar-select-label = Einträge auswählen
list-bar-empty-trash-tooltip = Gesamten Papierkorb endgültig löschen
list-bar-empty-trash = Papierkorb leeren
list-bar-confirm-empty-trash = { $count ->
    [one] { $count } Eintrag endgültig löschen? Das kann nicht rückgängig gemacht werden
   *[other] { $count } Einträge endgültig löschen? Das kann nicht rückgängig gemacht werden
}
list-bar-confirm-empty-trash-label = Leeren des Papierkorbs bestätigen
list-bar-cancel-empty-trash-label = Leeren des Papierkorbs abbrechen
list-bar-select-all = Alle auswählen
list-bar-deselect-all = Auswahl aufheben
list-bar-selected = { $count } ausgewählt
list-bar-selected-hidden = { $count } ausgewählt ({ $hidden } ausgeblendet)
list-bar-selection-label = Auswahl
list-bar-leave-select-mode = Auswahlmodus beenden
list-bar-archive-tooltip = Auswahl archivieren
list-bar-archive = Archivieren
list-bar-archive-label = Ausgewählte Einträge archivieren
list-bar-unarchive-tooltip = Auswahl dearchivieren
list-bar-unarchive = Aus Archiv
list-bar-unarchive-label = Ausgewählte Einträge dearchivieren
list-bar-trash-tooltip = Auswahl in den Papierkorb verschieben
list-bar-trash-label = Ausgewählte Einträge in den Papierkorb verschieben
list-bar-restore-tooltip = Auswahl wiederherstellen
list-bar-restore-label = Ausgewählte Einträge wiederherstellen
list-bar-delete-perm-tooltip = Auswahl endgültig löschen
list-bar-delete-perm = Endgültig löschen
list-bar-delete-perm-label = Ausgewählte Einträge endgültig löschen
list-bar-confirm-move-trash = { $items } in den Papierkorb?
list-bar-confirm-delete-perm = { $items } endgültig löschen? Das kann nicht rückgängig gemacht werden
list-bar-confirm-move-trash-label = Verschieben in den Papierkorb bestätigen
list-bar-cancel-move-trash-label = Verschieben in den Papierkorb abbrechen
list-bar-confirm-delete-perm-label = Endgültiges Löschen bestätigen
list-bar-cancel-delete-perm-label = Endgültiges Löschen abbrechen
list-bar-purpose-move = Ordner erstellen und { $items } verschieben
list-bar-one-item-hidden = 1 Eintrag ({ $hidden } nicht angezeigt)
list-bar-many-items-hidden = { $count } Einträge ({ $hidden } nicht angezeigt)

## System protection (Settings — Security)
security-protection-intro = Was { -app-name } auf diesem Computer nutzt, um Ihren Tresor vor anderen Programmen zu schützen.
security-protection-summary-label = Systemschutz: { $summary }
security-recheck-tooltip = Erneut prüfen
security-checking = Wird geprüft…
security-checking-label = Wird geprüft
security-recheck = Erneut prüfen
security-copy-report-tooltip = Bericht kopieren
security-copy-details = Details kopieren
security-open-help-tooltip = Hilfe öffnen
security-learn-more = Mehr erfahren
security-accepted-issues-header = AKZEPTIERTE PROBLEME
security-accepted-next-start = Wirkt ab dem nächsten Start
security-forget-tooltip = Dieses Problem verwerfen
security-forget = Vergessen
security-forget-issue = { $name } vergessen
security-row-action-label = { $action } { $title }

## Inline confirm accessible labels (used across panes)
confirm-delete-label = Löschen bestätigen
cancel-delete-label = Löschen abbrechen
confirm-delete-folder-label = Löschen des Ordners bestätigen
cancel-delete-folder-label = Löschen des Ordners abbrechen
confirm-delete-attachment-label = Löschen von { $name } bestätigen
cancel-delete-attachment-label = Löschen von { $name } abbrechen
confirm-restore-history-label = Wiederherstellen des bis { $date } verwendeten Passworts bestätigen
cancel-restore-history-label = Wiederherstellen des bis { $date } verwendeten Passworts abbrechen
confirm-delete-send-label = Löschen des Sends bestätigen
cancel-delete-send-label = Löschen des Sends abbrechen
confirm-remove-password-label = Entfernen des Passworts bestätigen
cancel-remove-password-label = Entfernen des Passworts abbrechen
confirm-removal-label = Entfernen bestätigen
cancel-removal-label = Entfernen abbrechen
confirm-rejection-label = Ablehnung bestätigen
cancel-rejection-label = Ablehnung abbrechen

## Settings window & Generator window
settings-window-title = { -app-name } – Einstellungen
settings-generator-window-title = { -app-name } – Passwortgenerator
settings-sections-label = Einstellungsbereiche
settings-tab-general = Allgemein
settings-tab-appearance = Darstellung
settings-tab-security = Sicherheit
settings-tab-browsers = Browser
settings-tab-shortcuts = Tastenkürzel
settings-tab-backup = Backup
settings-tab-ssh-cli = SSH & CLI
settings-error-label = Einstellungsfehler
settings-auto-update-default-desc = Prüft täglich GitHub und installiert, sobald der Tresor gesperrt ist
settings-quick-unlock-pin = die PIN
settings-quick-unlock-biometric-or-pin = { $biometric } oder die PIN

## Settings — General
settings-general-account = KONTO
settings-general-server = Server
settings-general-server-software = Serversoftware
settings-general-encryption = Verschlüsselung
settings-general-upgrade = Umstellen
settings-general-upgrading = Wird umgestellt…
settings-general-upgrade-label = Auf die neue Verschlüsselung umstellen
settings-general-upgrade-tooltip = Dieses Konto auf die neue Verschlüsselung (V2) von Bitwarden umstellen
settings-general-upgrade-explain = Das Konto wird auf die neue Verschlüsselung (V2) von Bitwarden umgestellt, wie es auch die offiziellen Apps tun. Ihre Einträge, Ordner, Sends und Anhänge bleiben unverändert, und das Entsperren mit PIN, Touch ID und Windows Hello funktioniert weiter. Melden Sie sich danach in allen anderen Apps und Browser-Erweiterungen mit diesem Konto ab und wieder an: Bis dahin zeigen sie Verschlüsselungsfehler und können nicht synchronisieren. Geben Sie Ihr Master-Passwort ein, um fortzufahren.
settings-general-upgrade-error-label = Fehler bei der Umstellung
settings-general-upgraded = Das Konto verwendet jetzt die neue Verschlüsselung
settings-general-upgraded-relogin = Das Konto verwendet jetzt die neue Verschlüsselung. Melden Sie sich in allen anderen Apps und Browser-Erweiterungen mit diesem Konto ab und wieder an: Bis dahin zeigen sie Verschlüsselungsfehler und können nicht synchronisieren.
account-encryption-v1 = V1
account-encryption-v2 = V2
account-encryption-v2-security = V2 (Sicherheitsversion { $version })
settings-general-startup = START
settings-general-start-at-login = Beim Anmelden starten
settings-general-auto-update = Automatisch aktualisieren
settings-general-updates = Updates
settings-general-ask-unlock = Entsperrabfrage beim Start
settings-general-about = INFO
settings-general-app-version = { -app-name }-Version
settings-general-website = Website

## Settings — Appearance
settings-appearance-language = Sprache
settings-appearance-language-system = System (Standard)
settings-appearance-language-machine = Diese Sprache wurde maschinell übersetzt. Bitte melden Sie Fehler auf GitHub.
settings-appearance-language-report = Fehler melden
settings-appearance-theme = Design
settings-appearance-theme-system = System
settings-appearance-theme-light = Hell
settings-appearance-theme-dark = Dunkel
settings-appearance-tray-icon-default = Menüleistensymbol
settings-appearance-tray-auto = Auto
settings-appearance-tray-white = Weiß
settings-appearance-tray-black = Schwarz
settings-appearance-tray-blue = Blau
settings-appearance-text-size = Textgröße
settings-appearance-size-default = Standard
settings-appearance-size-large = Groß
settings-appearance-size-larger = Größer
settings-appearance-site-icons = Website-Symbole
settings-appearance-site-icons-desc = Werden über Ihren Server geladen, der dadurch Ihre Websites erfährt und sie an seinen Symboldienst weitergeben kann
settings-appearance-shortcuts = Tastenkürzel zeigen
settings-appearance-shortcuts-desc = Hinweise neben Schaltflächen und in Feldern; die Tastenkürzel funktionieren in jedem Fall

## Settings — Security
settings-security-locking = SPERREN
settings-security-lock-after = Sperren nach
settings-security-logout-on-timeout = Abmelden statt sperren
settings-security-logout-on-timeout-desc = Nach Ablauf der Zeit wird das Konto von diesem Computer entfernt, auch wenn der Tresor schon gesperrt war. Für die erneute Anmeldung brauchen Sie den Server, Ihr Master-Passwort und gegebenenfalls einen Zwei-Faktor-Code.
settings-security-lock-on-sleep = Bei Ruhezustand/Bildschirmsperre sperren
settings-security-clear-clipboard = Zwischenablage leeren
settings-security-hide-capture = { -app-name } bei Screenshots und Bildschirmfreigabe verbergen
settings-security-hide-capture-desc = Windows zeigt die Fenster in Aufnahmen schwarz an und hält sie aus Recall heraus
settings-security-unlock = ENTSPERREN
settings-security-require-master = Master-Passwort beim App-Start
settings-security-require-master-desc = Aus: Nach einem Neustart genügt { $method } zum Entsperren
settings-security-biometric-enrolled = { $biometric } ist eingerichtet
settings-security-biometric-unavailable = { $biometric } ist nicht verfügbar
settings-security-enrol-tooltip = { $biometric } einrichten
settings-security-enrol = Einrichten
settings-security-enrol-label = { $biometric } einrichten
settings-security-remove-biometric-tooltip = { $biometric } ausschalten
settings-security-remove-biometric-label = { $biometric } entfernen
settings-security-biometric-right-away = Sofort mit { $biometric } entsperren
settings-security-biometric-right-away-desc = Überspringt den Sperrbildschirm; er öffnet sich, wenn { $biometric } abgebrochen wird
settings-security-biometric-enrol-hint = Dafür { $biometric } einrichten
settings-security-pin-on = PIN-Entsperrung ist an
settings-security-pin-change-tooltip = PIN ändern
settings-security-pin-set-tooltip = Mit einer PIN entsperren
settings-security-pin-change = PIN ändern
settings-security-pin-set = PIN festlegen
settings-security-pin-remove-tooltip = Entsperren mit PIN ausschalten
settings-security-pin-remove-label = PIN entfernen
settings-security-new-pin-placeholder = Neue PIN (mindestens 4 Zeichen)
settings-security-new-pin-label = Neue PIN
settings-security-repeat-pin-placeholder = PIN wiederholen
settings-security-repeat-pin-label = PIN wiederholen
settings-security-pin-error-label = PIN-Fehler
settings-security-save-pin = PIN speichern
settings-security-pin-note = Die PIN entsperrt nur diesen Computer. Nach fünf falschen PINs ist sie aus, bis Sie sie neu festlegen. Ist „Master-Passwort beim App-Start“ an, braucht das erste Entsperren nach einem Start weiterhin das Master-Passwort.
password-change-tooltip = Das Passwort für Ihre Anmeldung ändern
password-change-explain = Ihre anderen Geräte und Browser-Erweiterungen werden abgemeldet und brauchen dann das neue Passwort. PIN, Touch ID und Windows Hello entsperren diesen Computer weiterhin. Der Hinweis ersetzt den auf dem Server; leer entfernt ihn. Ein vergessenes Master-Passwort kann niemand wiederherstellen.
password-change-current = Aktuelles Master-Passwort
password-change-hint = Passwort-Hinweis (optional)
password-change-error-label = Fehler beim Master-Passwort
password-change-changing = Wird geändert…
password-change-done = Master-Passwort geändert
password-change-log-in = Das Master-Passwort ist geändert. Schließen Sie die Anmeldung damit ab, um fortzufahren
password-change-same = Das neue Master-Passwort ist dasselbe wie das aktuelle
password-change-hint-is-password = Der Hinweis darf nicht das Passwort selbst sein
password-change-hint-too-long = Der Hinweis darf höchstens 50 Zeichen lang sein
settings-security-breach-checks = DATENLECKS
settings-security-check-exposed = Passwörter mit bekannten Datenlecks abgleichen
settings-security-check-exposed-desc = Der Bericht „Geleakt“ sendet dann die ersten 5 Zeichen des SHA-1-Hashs jedes Passworts an api.pwnedpasswords.com, nie das Passwort selbst
settings-security-check-sites = Meine Websites mit bekannten Datenlecks abgleichen
settings-security-check-sites-desc = Der Bericht „Datenlecks“ lädt die öffentliche Liste betroffener Websites von haveibeenpwned.com und vergleicht sie auf diesem Computer; aus dem Tresor wird nichts gesendet
settings-security-system-protection = SYSTEMSCHUTZ

## Settings — Shortcuts
settings-shortcuts-note-label = Hinweis zu { $label }
settings-shortcuts-quick-panel = Quick Panel
settings-shortcuts-generator = Passwortgenerator
settings-shortcuts-new-send = Neues Send
settings-shortcuts-open-system-tooltip = Tastenkürzel des Systems öffnen
settings-shortcuts-change-system = In Systemeinstellungen ändern…
settings-shortcuts-binding-lines-label = Zeilen für Tastenkürzel
settings-shortcuts-copy-bindings-tooltip = Tastenkürzel-Zeilen kopieren
settings-shortcuts-copy-bindings-label = Zeilen für Tastenkürzel kopieren

## Settings — Browsers
settings-browsers-integration = Browser-Integration
settings-browsers-detected-header = ERKANNTE BROWSER
settings-browsers-extension-notice = Jeder Browser braucht außerdem die { -app-name }-Erweiterung: aus dem Chrome Web Store (Chrome, Edge und andere Chromium-Browser), von Firefox Add-ons (Firefox und darauf basierende Browser wie LibreWolf, Waterfox, Zen, Floorp und IceCat) oder von der GitHub-Release-Seite (github.com/avbel/vaultkeeper/releases).
settings-browsers-extension-notice-label = Hinweis zur Erweiterung
settings-browsers-none-found = Kein unterstützter Browser auf diesem Computer gefunden
settings-browsers-use-with = Mit { $name } verwenden
settings-browsers-allow-unverified = Nicht verifizierte Browser zulassen
settings-browsers-allow-unverified-desc = Für Chromium-basierte Browser, deren App { -app-name } nicht verifizieren kann, etwa portable oder selbst gebaute. Lassen Sie dies aus, wenn Sie keinen solchen Browser brauchen.
settings-browsers-unverified-warning = Schwache Sicherheit: Jedes Programm, das unter Ihrem Konto läuft, kann sich als Browser ausgeben und eine Verbindung anfragen. Genehmigen Sie nur einen Browser, den Sie gerade selbst eingerichtet haben. Nicht verifizierte Browser zeigen immer die Auswahl und füllen nie von selbst aus.
settings-browsers-warning-label = Warnung
settings-browsers-filling-header = AUSFÜLLEN
settings-browsers-require-biometric = { $biometric } zum Ausfüllen verlangen
settings-browsers-save-prompts = Speichern von Logins anbieten
settings-browsers-copy-totp = TOTP-Code nach dem Ausfüllen kopieren
settings-browsers-fill-single = Sofort ausfüllen, wenn nur ein Login passt
settings-browsers-fill-single-desc = Überspringt die Auswahl, wenn genau ein gespeicherter Login zu einer Website passt, für die Sie in diesem Browser schon einen gewählt haben. { $biometric } gilt weiterhin.
settings-browsers-autofill = Gemerkte Logins beim Öffnen einer Seite ausfüllen
settings-browsers-autofill-desc = Füllt einen zuvor gewählten Login beim Laden der Seite aus, nur wenn entsperrt und { $biometric } aus ist. Skripte auf der Seite können ihn lesen.
settings-browsers-passkeys = Passkeys verwenden
settings-browsers-passkeys-desc = Websites erstellen Passkeys im Tresor und melden Sie damit an, nach { $biometric } oder, falls nicht vorhanden, Ihrem Master-Passwort. Aus: Die Passkeys des Browsers antworten.
settings-browsers-match-by = Abgleich nach
settings-browsers-match-domain = Domain
settings-browsers-match-exact = Exakter Host
settings-browsers-paired-header = GEKOPPELTE BROWSER
settings-browsers-none-paired = Noch kein Browser verbunden
settings-browsers-last-use-label = { $name }: letzte Verwendung
settings-browsers-fingerprint-label = { $name }: Fingerabdruck
settings-browsers-unpair-tooltip = Diesen Browser entkoppeln
settings-browsers-remove-label = { $name } entfernen

## Settings — Backup
settings-backup-password-error-label = Fehler beim Backup-Passwort
settings-backup-password-placeholder = Backup-Passwort
settings-backup-repeat-placeholder = Backup-Passwort wiederholen
settings-backup-repeat-label = Backup-Passwort wiederholen
settings-backup-remove-password-tooltip = Backup-Passwort entfernen
settings-backup-remove-password = Passwort entfernen
settings-backup-discard-tooltip = Änderungen verwerfen
settings-backup-save-password-tooltip = Backup-Passwort speichern
settings-backup-save-password = Passwort speichern
settings-backup-export-master-label = Master-Passwort für den Export
settings-backup-export-password-placeholder = Passwort für die Exportdatei
settings-backup-export-password-label = Passwort der Exportdatei
settings-backup-export-repeat-placeholder = Export-Passwort wiederholen
settings-backup-export-repeat-label = Passwort der Exportdatei wiederholen
settings-backup-export-error-label = Exportfehler
settings-backup-export-cancel-tooltip = Export abbrechen
settings-backup-export-pick-tooltip = Ordner wählen und exportieren
settings-backup-export-pick = Ordner wählen und exportieren…
settings-backup-restore-protected = { $file } ist passwortgeschützt
settings-backup-restore-password-label = Passwort der Datei
settings-backup-restore-error-label = Fehler beim Wiederherstellen
settings-backup-restore-cancel-tooltip = Wiederherstellung abbrechen
settings-backup-restore-cancel-label = Wiederherstellung abbrechen
settings-backup-restore-selected-tooltip = Datei öffnen und Einträge hinzufügen
settings-backup-auto = Automatisch sichern
settings-backup-auto-desc = Solange der Tresor entsperrt ist: eine passwortgeschützte Bitwarden-JSON-Datei und eine ZIP-Datei mit den Anhängen in einem Ordner Ihrer Wahl
settings-backup-folder = Ordner
settings-backup-none-chosen = Keiner gewählt
settings-backup-folder-label = Backup-Ordner
settings-backup-choose-tooltip = Backup-Ordner wählen
settings-backup-choose = Wählen…
settings-backup-choose-label = Backup-Ordner wählen
settings-backup-frequency = Häufigkeit
settings-backup-daily = Täglich
settings-backup-weekly = Wöchentlich
settings-backup-keep = Aufzubewahrende Backups
settings-backup-password-set = Backup-Passwort ist festgelegt
settings-backup-change-tooltip = Backup-Passwort ändern
settings-backup-encrypt-tooltip = Backups verschlüsseln
settings-backup-change = Ändern
settings-backup-change-label = Backup-Passwort ändern
settings-backup-set-password = Passwort festlegen
settings-backup-set-label = Backup-Passwort festlegen
settings-backup-password-note = Bitwarden und { -server-name } fragen beim Import eines Backups nach diesem Passwort. Niemand kann es wiederherstellen: Wenn Sie es vergessen, lassen sich die Backups nicht mehr öffnen.
settings-backup-status-label = Backup-Status
settings-backup-run-now-tooltip = Jetzt ein Backup erstellen
settings-backup-run-now = Jetzt sichern
settings-backup-export-once = Tresor einmalig exportieren
settings-backup-export-tooltip = Tresor in eine Datei exportieren
settings-backup-export-button = Tresor exportieren…
settings-backup-restore-row = Wiederherstellen oder importieren
settings-backup-restore-button = Datei wählen…
settings-backup-restore-choose-label = Datei zum Wiederherstellen oder Importieren wählen
settings-backup-restore-note = Ergänzt, was in diesem Tresor fehlt: aus einem Bitwarden-Export (.json oder .zip), einem { -app-name }-Backup (.json, mit der ZIP-Datei der Anhänge daneben), einer KeePass-Datenbank (.kdbx) mit Passwort oder einem CSV-Export eines Browsers oder anderen Passwortmanagers. Bereits vorhandene Einträge bleiben unverändert. Löschen Sie eine CSV-Datei danach: Ihre Passwörter sind nicht verschlüsselt.

## Settings — SSH & CLI
settings-ssh-header = SSH-AGENT
settings-ssh-agent = SSH-Agent
settings-ssh-error-label = Fehler des SSH-Agents
settings-ssh-pipe = Pipe
settings-ssh-socket = Socket
settings-ssh-copy-socket = Socket-Pfad kopieren
settings-ssh-config-hint = Zur Nutzung in ~/.ssh/config eintragen:
settings-ssh-config-lines-label = SSH-Konfigurationszeilen
settings-ssh-copy-config-tooltip = SSH-Konfiguration kopieren
settings-ssh-copy-config-label = SSH-Konfigurationszeilen kopieren
settings-ssh-approval = SSH erfordert Genehmigung
settings-ssh-approval-always = Immer
settings-ssh-approval-remember = Merken erlauben
settings-ssh-approval-remember-desc = Jede Anfrage bietet dann „Für diesen Schlüssel nicht mehr fragen“ für einige Minuten oder bis zum Sperren des Tresors an. Gemerkte Genehmigungen enden mit dem Sperren des Tresors und gelten höchstens 1 Stunde, falls er sich nie von selbst sperrt. Ein für lokale Anfragen genehmigter Schlüssel fragt bei weitergeleiteten trotzdem nach.
settings-ssh-approval-always-desc = Jede Signaturanfrage braucht eine Genehmigung.
settings-ssh-approval-label = SSH-Genehmigung
settings-ssh-remembered-header = GEMERKTE SCHLÜSSEL
settings-ssh-forget-all-tooltip = Bei jedem gemerkten Schlüssel wieder fragen
settings-ssh-forget-all = Alle vergessen
settings-ssh-forget-all-label = Alle gemerkten SSH-Genehmigungen vergessen
settings-ssh-none-remembered = Keine Schlüssel gemerkt. Wählen Sie in der SSH-Anfrage eine Dauer, um wiederholte Genehmigungen zu sparen.
settings-ssh-remembered-label = { $name } gemerkt
settings-ssh-forget-key-tooltip = Bei diesem Schlüssel wieder fragen
settings-ssh-forget-key-label = Genehmigung für { $name } vergessen
settings-ssh-require-biometric = SSH erfordert { $biometric }
settings-ssh-exceptions-biometric = SSH-Schlüssel, die in ihrem Bearbeitungsformular als „Ohne Genehmigung verwenden“ markiert sind, signieren ohne Nachfrage und ohne { $biometric }.
settings-ssh-exceptions-plain = SSH-Schlüssel, die in ihrem Bearbeitungsformular als „Ohne Genehmigung verwenden“ markiert sind, signieren ohne Nachfrage.
settings-ssh-exceptions-label = Ausnahmen von der SSH-Genehmigung
settings-cli-header = CLI-ZUGRIFF
settings-cli-enable = CLI-Zugriff aktivieren
settings-cli-enable-desc = Wenn aktiviert, können CLI-Befehle Logins lesen, die mit „CLI-Zugriff erlauben“ markiert sind. { -app-name } fordert Sie bei Bedarf auf, den Tresor zu entsperren.
settings-cli-sends = CLI darf Sends erstellen
settings-cli-sends-desc = vaultkeeper send --send-immediately erstellt ein Send und kopiert seinen Link ohne Fenster. Jedes Programm, das unter Ihrem Konto läuft, kann dann Text über Ihr Konto veröffentlichen.
settings-cli-note = Abgesehen vom Erstellen von Sends ist der CLI-Zugriff nur lesend. Programme können gelesene Zugangsdaten behalten. Verwalten Sie den Zugriff in { -app-name }.
settings-cli-setup-label = CLI-Einrichtungsbefehl
settings-cli-copy-setup-tooltip = Einrichtungsbefehl kopieren
settings-cli-copy-setup-label = CLI-Einrichtungsbefehl kopieren

## Common status & editing
common-edit = Bearbeiten
common-save = Speichern
common-saving = Speichert…
common-uploading = Lädt hoch…
common-status = Status
common-offline-changes-hint = Offline · Änderungen brauchen den Server; sie sind deaktiviert, bis er erreichbar ist
common-edit-error-label = Fehler beim Bearbeiten
common-discard-changes = Änderungen verwerfen
common-reveal = Aufdecken
common-warning = Warnung
common-hidden = verborgen

## Manager window
manager-new-item = Neuer Eintrag
manager-kind-login = Login
manager-kind-note = Sichere Notiz
manager-kind-card = Karte
manager-kind-identity = Identität
manager-kind-ssh = SSH-Schlüssel
manager-kind-bank = Bankkonto
manager-kind-license = Führerschein
manager-kind-passport = Reisepass
manager-kind-send = Send
manager-clipboard-label = Zwischenablage
manager-clipboard-clears-in = { $label } · wird in { $seconds } s gelöscht
manager-no-items = Leer
manager-lock-vault = Tresor sperren
manager-empty-title = Noch keine Einträge
manager-empty-body = Ersten Login hinzufügen
manager-empty-action = + Neu
manager-no-results-title = Keine Ergebnisse für „{ $query }“
manager-no-results-body = Prüfen Sie die Schreibweise oder durchsuchen Sie alle Einträge
manager-clear-filters = Filter löschen
manager-show-all-items = Alle anzeigen
manager-no-sends-title = Noch keine Sends
manager-no-sends-body = Teilen Sie Text über einen verschlüsselten Link, der sich selbst löscht
manager-new-send-action = + Neues Send
manager-select-item-title = Eintrag auswählen
manager-selecting-count = { $count ->
    [one] { $count } Eintrag ausgewählt
   *[other] { $count } Einträge ausgewählt
}
manager-selecting-hint = Einträge zum Markieren anklicken · { $mod }A alle · Esc bricht ab
manager-select-item-hint = ↑↓ bewegen · Eingabe kopiert das Passwort · { $mod }E bearbeiten
manager-select-send-title = Send auswählen
manager-select-send-hint = ↑↓ bewegen · Eingabe kopiert den Link · { $mod }E bearbeiten
manager-batch-progress-label = Sammelaktion läuft

## Sidebar
sidebar-new-subfolder = Neuer Unterordner
sidebar-rename = Umbenennen
sidebar-new-folder = Neuer Ordner
sidebar-folder-name-label = Ordnername
sidebar-folder-actions = Ordneraktionen
sidebar-folder-actions-for = Ordneraktionen für { $path }
sidebar-delete-folder-subfolders = Ordner löschen? Einträge kommen nach „Kein Ordner“, Unterordner eine Ebene höher
sidebar-delete-folder = Ordner löschen? Einträge kommen nach „Kein Ordner“
sidebar-show-sidebar = Seitenleiste einblenden
sidebar-hide-sidebar = Seitenleiste ausblenden
sidebar-creating-folder = Ordner wird erstellt…

## Item detail & edit form
detail-totp-code-label = TOTP-Code
detail-open-in-browser = Im Browser öffnen
detail-open-field = { $label } öffnen
detail-copy-field = Kopieren: { $label }
detail-reprompt-hint = Dieser Eintrag fragt nach Ihrem Master-Passwort, bevor Geheimnisse angezeigt oder kopiert werden.
detail-reprompt-master-label = Master-Passwort erneut eingeben
detail-cancel-reprompt = Erneute Abfrage abbrechen
detail-reprompt-error-label = Fehler bei der erneuten Abfrage
detail-organization = Organisation
detail-no-collections = Keine Sammlungen, zu denen Sie Einträge hinzufügen können
detail-save-collections = Sammlungen speichern
detail-move-to-org = In Organisation verschieben
detail-cancel-collections = Ändern der Sammlungen abbrechen
detail-password-history-header = PASSWORTVERLAUF
detail-close-history-tooltip = Verlauf schließen
detail-close-history-label = Passwortverlauf schließen
detail-history-password-label = Bis { $date } verwendetes Passwort
detail-history-hide-password = Bis { $date } verwendetes Passwort verbergen
detail-history-reveal-password = Bis { $date } verwendetes Passwort aufdecken
detail-history-copy-tooltip = Altes Passwort kopieren
detail-history-copy-label = Bis { $date } verwendetes Passwort kopieren
detail-history-make-current-tooltip = Zum aktuellen Passwort machen
detail-history-restore-label = Bis { $date } verwendetes Passwort wiederherstellen
detail-history-make-current-question = Zum aktuellen Passwort machen?
detail-attachments-header = ANHÄNGE
detail-attach-file-tooltip = Datei anhängen
detail-attach-file-label = Datei anhängen
detail-attachments-offline = Offline · Anhänge brauchen eine Serververbindung
detail-no-attachments = Keine Anhänge
detail-save-file-tooltip = Datei speichern
detail-save-attachment-label = { $name } speichern
detail-delete-file-tooltip = Datei löschen
detail-delete-attachment-label = { $name } löschen
detail-delete-attachment-question = { $name } löschen?
detail-item-name-label = Name des Eintrags
detail-unfavorite = Kein Favorit mehr
detail-favorite = Favorit
detail-remove-favorite-label = Aus Favoriten entfernen
detail-add-favorite-label = Zu Favoriten hinzufügen
detail-breach-warning-label = Datenleck-Warnung
detail-collections = Sammlungen
detail-change-collections = Sammlungen ändern
detail-change-ellipsis = Ändern…
detail-move-to-org-ellipsis = In Organisation verschieben…
detail-purpose-move-item = Ordner erstellen, Eintrag verschieben
detail-edit-item = Eintrag bearbeiten
detail-clone-item = Eintrag duplizieren
detail-clone = Duplizieren
detail-share-tooltip = Per Send-Link teilen
detail-share = Teilen
detail-share-label = Als einmaligen Send-Link teilen
detail-history-hide-tooltip = Passwortverlauf ausblenden
detail-history-show-tooltip = Passwortverlauf anzeigen
detail-history-button = Verlauf ({ $count })
detail-restore-from-trash = Aus dem Papierkorb wiederherstellen
detail-archive-item = Eintrag archivieren
detail-unarchive-item = Eintrag dearchivieren
detail-delete-forever-tooltip = Endgültig löschen
detail-move-to-trash-tooltip = In den Papierkorb verschieben
detail-delete-forever-question = Endgültig löschen?
detail-unsaved-changes = Ungespeicherte Änderungen
detail-leave-save-tooltip = Speichern, dann wechseln
detail-leave-save-label = Änderungen speichern und wechseln
detail-leave-discard-tooltip = Verwerfen, dann wechseln
detail-leave-discard = Verwerfen
detail-leave-discard-label = Änderungen verwerfen und wechseln
detail-leave-cancel-tooltip = Weiter bearbeiten
detail-custom-field-name = Name des eigenen Felds
detail-remove-field-tooltip = Feld entfernen
detail-checked = Aktiviert
detail-generate-tooltip = Neuen Wert generieren
detail-generate-field = { $label } generieren
detail-add-uri-tooltip = Website hinzufügen
detail-add-uri = + URI
detail-match-rule-label = Abgleichregel für { $label }
detail-match-default = Standard
detail-match-domain = Basisdomain
detail-match-host = Host
detail-match-starts-with = Beginnt mit
detail-match-exact = Exakt
detail-match-regex = Regulärer Ausdruck
detail-match-never = Nie
detail-match-regex-hint = { -app-name } ignoriert Muster; andere Bitwarden-Apps nutzen sie
detail-match-domain-hint = Einstellungen → Browser gleicht nach exaktem Host ab, daher gilt das auch für diese Adresse
detail-add-text-tooltip = Textfeld hinzufügen
detail-add-text = + Textfeld
detail-add-hidden-tooltip = Verborgenes Feld hinzufügen
detail-add-hidden = + Verborgenes Feld
detail-add-checkbox-tooltip = Ankreuzfeld hinzufügen
detail-add-checkbox = + Ankreuzfeld
detail-add-linked-tooltip = Verknüpftes Feld hinzufügen
detail-add-linked = + Verknüpftes Feld
detail-linked-target = Verknüpft mit
detail-passkey = Passkey
detail-passkey-created = Erstellt am { $date }
detail-passkey-saved = In diesen Zugangsdaten gespeichert
detail-passkey-remove-tooltip = Passkey entfernen
detail-passkey-removed = Wird beim Speichern gelöscht
detail-passkey-keep = Behalten
detail-passkey-keep-tooltip = Passkey behalten
detail-ask-master-password = Master-Passwort abfragen
detail-allow-cli-access = CLI-Zugriff erlauben
detail-skip-ssh-approval = Ohne Genehmigung verwenden
detail-skip-ssh-forwarding = Auch bei Weiterleitung
detail-ssh-skip-biometric-warning = „SSH erfordert { $biometric }“ ist an, aber { $biometric } wird bei diesem Schlüssel übersprungen.
detail-ssh-warning-label = Warnung zur SSH-Genehmigung
detail-save-changes-tooltip = Änderungen speichern

## Send detail & edit form
send-name-label = Name des Sends
send-status-label = Status des Sends
send-copy-link-tooltip = Send-Link kopieren
send-copy-link = Link kopieren
send-text = Text
send-text-label = Text des Sends
send-hide-text-label = Text verbergen
send-reveal-text-label = Text aufdecken
send-copy-text = Text kopieren
send-file = Datei
send-deletes = Löschung
send-expires = Läuft ab
send-views = Aufrufe
send-required = Erforderlich
send-hidden-from-recipients = Vor Empfängern verborgen
send-private-note = Private Notiz
send-edit-tooltip = Send bearbeiten
send-remove-password-tooltip = Passwort des Sends entfernen
send-remove-password = Passwort entfernen
send-delete-tooltip = Send löschen
send-delete-question = Löschen? Der Link wird ungültig
send-remove-password-question = Passwort entfernen? Dann kann es jeder mit dem Link öffnen
send-type-label = Art des Sends
send-name = Name
send-name-placeholder = Was Sie teilen
send-text-to-share = Zu teilender Text
send-hide-until-revealed = Text verbergen, bis der Empfänger ihn aufdeckt
send-file-to-share = Zu teilende Datei
send-pick-file-tooltip = Datei auswählen
send-choose-file = Datei wählen…
send-change-file = Datei ändern…
send-selected-file-label = Ausgewählte Datei
send-max-file-size = Die maximale Dateigröße beträgt 100 MB.
send-deletion = Löschung
send-deletion-date-label = Löschdatum
send-deletion-hint = Das Send und sein Link werden zu diesem Zeitpunkt endgültig gelöscht.
send-new-password = Neues Passwort
send-password-label = Passwort des Sends
send-password-keep-placeholder = Leer lassen, um das aktuelle zu behalten
send-password-optional-placeholder = Optional
send-generate-password = Passwort generieren
send-password-hint = Empfänger brauchen es, um den Link zu öffnen. Teilen Sie es auf einem anderen Weg als den Link.
send-max-views = Maximale Aufrufe
send-no-limit = Unbegrenzt
send-hide-email = Meine E-Mail-Adresse vor Empfängern verbergen
send-private-note-hint = Nur Sie sehen die Notiz; sie wird nicht geteilt.
send-save-tooltip = Send speichern

## Emergency access
emergency-error-label = Fehler beim Notfallzugriff
emergency-title = Notfallzugriff
emergency-empty-body = Wählen Sie einen Kontakt aus oder laden Sie eine Vertrauensperson ein, die Ihr Konto wiederherstellen kann
emergency-row-accessible = { $name }, { $badge }
emergency-enter-invite-tooltip = Einladung eingeben
emergency-accept-invitation-ellipsis = Einladung annehmen…
emergency-invite-tooltip = Vertrauenskontakt einladen
emergency-invite-button = + Kontakt einladen
emergency-refresh = Aktualisieren
emergency-refresh-label = Notfallzugriff aktualisieren
emergency-contact-name-label = Name des Kontakts
emergency-access-request-label = Zugriffsanfrage
emergency-access = Zugriff
emergency-wait-time = Wartezeit
emergency-confirm-fingerprint-hint = Prüfen Sie vor dem Bestätigen, ob dies mit dem übereinstimmt, was { $email } in der eigenen { -app-name }- oder Bitwarden-App sieht
emergency-confirm-contact-tooltip = Kontakt bestätigen
emergency-change-access = Zugriff ändern
emergency-access-type-label = Art des Zugriffs
emergency-access-view = Ansehen
emergency-access-takeover = Übernahme
emergency-save-access-tooltip = Zugriffseinstellungen speichern
emergency-save-changes = Speichern
emergency-grant-now-tooltip = Zugriff jetzt gewähren
emergency-reject-tooltip = Anfrage ablehnen
emergency-resend-tooltip = Einladung erneut senden
emergency-resend = Erneut senden
emergency-confirm-this-contact-tooltip = Diesen Kontakt bestätigen
emergency-confirm-ellipsis = Bestätigen…
emergency-request-access-tooltip = Zugriff auf den Tresor anfragen
emergency-request-access = Zugriff anfragen
emergency-view-vault-tooltip = Geteilten Tresor öffnen
emergency-view-vault = Tresor ansehen
emergency-takeover-tooltip = Passwort des Besitzers zurücksetzen
emergency-takeover-button = Konto übernehmen…
emergency-remove-contact-tooltip = Kontakt entfernen
emergency-leave-question = Verlassen? Sie verlieren den Notfallzugriff auf dieses Konto
emergency-remove-question = Entfernen? { $name } verliert den Notfallzugriff
emergency-reject-question = Ablehnen? { $name } muss dann wieder warten
emergency-invite-title = Notfallkontakt einladen
emergency-contact-email-label = E-Mail des Kontakts
emergency-contact-email-placeholder = name@example.com
emergency-access-view-hint = Ansehen: kann Ihre Tresoreinträge lesen, sobald der Zugriff besteht, und nichts ändern.
emergency-access-takeover-hint = Übernahme: kann ein neues Master-Passwort festlegen und Ihr Konto übernehmen.
emergency-wait-time-hint = So lange können Sie eine Anfrage ablehnen, bevor der Zugriff von selbst gewährt wird.
emergency-send-invite-tooltip = Einladung senden
emergency-send-invite = Einladung senden
emergency-accept-title = Einladung annehmen
emergency-accept-intro = Jemand hat Sie als Notfallkontakt eingeladen. Öffnen Sie die E-Mail und fügen Sie hier den Link der Schaltfläche ein.
emergency-accept-link-prompt = Einladungslink aus der E-Mail einfügen
emergency-accept-link-label = Einladungslink
emergency-accept-link-placeholder = https://…/#/accept-emergency?id=…&token=…
emergency-accept = Annehmen
emergency-takeover-title = { $email } übernehmen
emergency-takeover-warning = Das kann nicht rückgängig gemacht werden. Das Master-Passwort von { $email } wird geändert. Die Person ist ausgesperrt, bis sie das neue verwendet.
emergency-new-master = Neues Master-Passwort
emergency-repeat-new-master = Neues Master-Passwort wiederholen
emergency-set-master-tooltip = Neues Master-Passwort festlegen
emergency-change-master = Master-Passwort ändern
emergency-cancel-takeover-tooltip = Übernahme abbrechen
emergency-back-to-contact = Zurück zum Kontakt
emergency-vault-owner-label = Besitzer des Tresors
emergency-unreadable-items-label = Nicht lesbare Einträge
emergency-no-readable-items = Keine lesbaren Einträge

## Browser integration status (Settings — Browsers)
browser-status-off = Aus
browser-status-on = An
browser-status-signed-build = Start nicht möglich: erfordert den signierten App-Build
browser-status-unhardened = Start nicht möglich: Prozesshärtung fehlgeschlagen

## Assign collections panel
assign-ownership-warning = Der Eintrag geht in den Besitz von { $org } über. Er kann nicht in Ihren persönlichen Tresor zurückverschoben werden.

## Sidebar entries & reports
sidebar-all-items = Alle Einträge
sidebar-favorites = Favoriten
sidebar-types-header = Typen
sidebar-folders-header = Ordner
sidebar-no-folder = Kein Ordner
sidebar-reports-header = Berichte
sidebar-send = Send
sidebar-emergency-access = Notfallzugriff
sidebar-archive = Archiv
sidebar-trash = Papierkorb
sidebar-kind-logins = Logins
sidebar-kind-cards = Karten
sidebar-kind-identities = Identitäten
sidebar-kind-notes = Sichere Notizen
sidebar-kind-ssh-keys = SSH-Schlüssel
sidebar-kind-bank-accounts = Bankkonten
sidebar-kind-drivers-licenses = Führerscheine
sidebar-kind-passports = Reisepässe
report-exposed = Geleakt
report-breached = Datenlecks
report-reused = Mehrfach
report-weak = Schwach

## Item kinds & viewmodel copy labels
kind-login = Login
kind-note = Sichere Notiz
kind-card = Karte
kind-identity = Identität
kind-ssh-key = SSH-Schlüssel
kind-bank-account = Bankkonto
kind-drivers-license = Führerschein
kind-passport = Reisepass
kind-unsupported = Unbekannter Typ
copy-button-label = Kopieren: { $label }
copy-label-username = Benutzername
copy-label-password = Passwort
copy-label-totp = TOTP
copy-label-uri = URI
copy-label-notes = Notizen
copy-label-card-number = Kartennummer
copy-label-security-code = Sicherheitscode
copy-label-email = E-Mail
copy-label-phone = Telefon
copy-label-public-key = Öffentlicher Schlüssel
copy-label-private-key = Privater Schlüssel
copy-label-field = Feld

## Sync & footer status line
sync-not-yet = Nicht synchronisiert
sync-just-now = Gerade synchronisiert
sync-minutes-ago = Sync vor { $minutes } Min.
sync-hours-ago = Sync vor { $hours } Std.
sync-days-ago = Sync vor { $days } T.
sync-failed = Sync-Fehler: { $error }
status-offline-cached = Offline – lokale Kopie
status-line = { $sync } · { $items } · { $ssh }
status-ssh-keys = { $count ->
    [one] SSH-Agent: { $count } Schlüssel
   *[other] SSH-Agent: { $count } Schlüssel
}
status-ssh-off = SSH-Agent aus

## Account badges
account-badge-logged-out = abgemeldet
account-badge-locked = gesperrt

## Server probe & errors
probe-reachable = Erreichbar
probe-reachable-software = Erreichbar · { $software }
server-software-unknown = Unbekannt
error-locked = Der Tresor ist gesperrt
error-logged-out = Nicht angemeldet
error-invalid-password = Falsches Master-Passwort
error-not-found = Eintrag fehlt
error-no-such-field = Nichts zu kopieren
error-read-only = Eintrag ist schreibgeschützt
error-decryption-failed = Entschlüsselung fehlgeschlagen
error-storage = Speicherfehler: { $error }
error-cache-damaged = Der lokale Zwischenspeicher ist beschädigt; synchronisieren Sie erneut
error-logout-single = Abgemeldet, aber ein Schritt ist fehlgeschlagen: { $error }
error-logout-multiple = Abgemeldet, aber { $count } Schritte sind fehlgeschlagen
error-sandbox-file-refused = Die Sandbox von { -app-name } (VAULTKEEPER_LANDLOCK) kann keine Dateien außerhalb der eigenen Ordner lesen: Verschieben Sie die Datei nach ~/.cache oder starten Sie ohne Sandbox neu
error-cant-reach-server = Server nicht erreichbar
error-not-compatible-server = Kein Bitwarden-kompatibler Server
error-untrusted-host = Anfrage an nicht vertrauenswürdigen Host { $host } blockiert
error-invalid-server-url = Keine gültige Server-URL
error-server-url-refused = Server-URL abgelehnt: { $reason }
error-session-expired = Sitzung abgelaufen; neu anmelden
error-tls-failed = Sichere Verbindung fehlgeschlagen: { $detail }
error-not-valid-url = Keine gültige URL
error-wrong-credentials = E-Mail oder Master-Passwort falsch
error-offline = Offline: Der Tresor ist schreibgeschützt, bis der Server erreichbar ist
error-conflict = Dieser Eintrag wurde seit dem Öffnen anderswo geändert; Ihre Änderungen wurden nicht gespeichert
error-kdf-downgrade = Der Server verlangt eine schwächere Verschlüsselung des Master-Passworts, als dieses Konto bisher verwendet hat; das Passwort wurde deshalb nicht gesendet. Wenn Sie sie selbst herabgesetzt haben, melden Sie sich in vaultkeeper von diesem Konto ab und wieder an
error-password-change-unconfirmed = Der Server hat die Änderung nicht bestätigt, daher kann jetzt jedes der beiden Passwörter das richtige sein. Melden Sie sich ab und mit dem neuen wieder an; lehnt der Server es ab, nehmen Sie das alte
error-other-server = Dieses Konto ist auf diesem Gerät bereits mit der Serveradresse { $server } vorhanden. Wenn Ihr Server umgezogen ist, melden Sie sich zuerst von diesem Konto ab und dann hier an. Andernfalls vertrauen Sie diesem Server nicht
error-unverified-address = „{ $login }“ enthält eine Webadresse, die nicht überprüft werden kann. Bearbeiten Sie den Login (stellen Sie ihn zuerst wieder her, falls er im Papierkorb liegt), geben Sie die Adresse in das leere Adressfeld ein, speichern Sie und versuchen Sie es erneut
error-pin-unavailable = Entsperren mit PIN ist für dieses Konto aus. Entsperren Sie mit Ihrem Master-Passwort und legen Sie in den Einstellungen eine PIN fest
error-account-v2-unsupported = { -app-name } kann dieses Konto noch nicht öffnen: Es verwendet die neuere Kontoverschlüsselung von Bitwarden. Aktualisieren Sie { -app-name } oder nutzen Sie vorerst die offiziellen Bitwarden-Apps
error-key-algorithm-unsupported = Der Verschlüsselungsschlüssel dieses Kontos verwendet einen Algorithmus, den { -app-name } nicht unterstützt ({ $alg })
error-account-keys-tampered = Der Server hat Kontoschlüssel mit ungültiger Signatur gesendet; der Tresor wurde deshalb nicht entsperrt. Wenden Sie sich an Ihren Server-Administrator
error-account-keys-changed = Die Verschlüsselungsschlüssel Ihres Kontos wurden auf einem anderen Gerät geändert. Entsperren Sie erneut mit Ihrem Master-Passwort
error-item-date-invalid = Dieser Eintrag enthält ein Datum in einer Form, die das neue Eintragsformat nicht speichern kann; er wurde deshalb nicht gespeichert. Bearbeiten Sie ihn in der offiziellen Bitwarden-App
error-security-version-newer = Die Sicherheitsstufe dieses Kontos (Version { $version }) ist neuer, als { -app-name } unterstützt; der Tresor ist deshalb schreibgeschützt
error-item-newer-format = Dieser Eintrag wurde in einem neueren Format gespeichert. Bearbeiten Sie ihn in der offiziellen Bitwarden-App
error-emergency-takeover-v2 = Die Übernahme eines Kontos mit der neuen Verschlüsselung wird noch nicht unterstützt. Nutzen Sie die offizielle Bitwarden-App
error-upgrade-blocked = Das Konto wurde nicht auf die neue Verschlüsselung umgestellt: { $reason }
error-upgrade-syncing = Die Umstellung auf die neue Verschlüsselung wird gerade abgeschlossen, deshalb lassen sich Änderungen noch nicht speichern. Das geht wieder, sobald der Tresor synchronisiert ist, was von selbst geschieht, wenn der Server erreichbar ist
error-upgrade-unfinished = Die Umstellung auf die neue Verschlüsselung wurde nicht abgeschlossen, deshalb lassen sich Änderungen noch nicht speichern. Öffnen Sie Einstellungen › Allgemein und klicken Sie auf „Umstellen“, um sie abzuschließen
upgrade-blocked-old-attachments = ein Eintrag hat einen Anhang in einem älteren Format; öffnen Sie den Eintrag in der offiziellen Bitwarden-App und speichern Sie den Anhang erneut
upgrade-blocked-private-key = der private Schlüssel des Kontos lässt sich nicht öffnen
upgrade-blocked-items-unreadable = einige Einträge sind nicht entschlüsselbar
upgrade-blocked-no-master-password = das Konto hat kein Master-Passwort
upgrade-blocked-account-recovery = das Konto ist für die Kontowiederherstellung einer Organisation registriert
upgrade-blocked-emergency-access = das Konto gewährt jemandem Notfallzugriff
upgrade-blocked-item-not-convertible = ein Eintrag enthält Daten, die das neue Eintragsformat nicht speichern kann, etwa ein Datum in ungewöhnlicher Form
item-newer-format = Eintrag mit einer neueren Bitwarden-Version gespeichert

## Scheduled backups status & tray warnings
backup-tray-not-set-up = Backups sind nicht eingerichtet – Einstellungen öffnen
backup-tray-failed = Backup fehlgeschlagen: { $error }
backup-tray-no-backup-yet = Noch kein Backup – zum Sichern entsperren
backup-tray-days-ago = Letztes Backup vor { $days } Tagen
backup-tray-skipped = Im letzten Backup fehlen { $count } nicht lesbare Einträge, Webadressen oder Dateien
backup-password-mismatch = Passwörter sind verschieden
backup-password-too-short = Verwenden Sie mindestens 8 Zeichen
backup-status-failed = Letztes Backup fehlgeschlagen: { $error }
backup-status-set-password = Zum Start ein Backup-Passwort festlegen
backup-status-none-yet = Noch kein Backup
backup-status-today = Letztes Backup heute, { $time }
backup-status-at = Letztes Backup { $time }
sidebar-collections-header = Sammlungen
sidebar-kind-other = Sonstige

## Settings timeout labels
settings-minutes = { $count ->
    [one] { $count } Minute
   *[other] { $count } Minuten
}
settings-after-seconds = Nach { $seconds } s
settings-never = Nie

## Send views & forms
send-preset-1h = 1 Stunde
send-preset-1d = 1 Tag
send-preset-2d = 2 Tage
send-preset-3d = 3 Tage
send-preset-7d = 7 Tage
send-preset-14d = 14 Tage
send-preset-30d = 30 Tage
send-span-under-minute = unter einer Minute
send-span-minutes = { $count } Min.
send-span-hours = { $count } Std.
send-span-days = { $count ->
    [one] { $count } Tag
   *[other] { $count } Tagen
}
send-unavailable-disabled = Deaktiviert
send-unavailable-pending-deletion = Löschung ausstehend
send-unavailable-expired = Abgelaufen
send-unavailable-view-limit = Aufruflimit erreicht
send-views-of = { $count } von { $max }
send-views-count = { $count ->
    [one] { $count } Aufruf
   *[other] { $count } Aufrufe
}
send-subtitle-deletes-in = Wird gelöscht in { $span }
send-subtitle-views = { $count }/{ $max } Aufrufe
send-subtitle-password = Passwort
send-kind-text = Text-Send
send-kind-file = Datei-Send
send-kind-other = Send
send-status-link-works = Link funktioniert
send-deletion-in = { $date } (in { $span })
send-deletion-keep = Bleibt · { $date }
send-err-name-required = Geben Sie dem Send einen Namen
send-err-text-required = Text zum Teilen eingeben
send-err-max-views = Die maximalen Aufrufe müssen eine ganze Zahl von mindestens 1 sein

## Emergency access views
emergency-not-invitation = Das ist kein Einladungslink für den Notfallzugriff
emergency-empty-invitation = Fügen Sie den Einladungslink aus der E-Mail ein
emergency-days = { $count ->
    [one] { $count } Tag
   *[other] { $count } Tage
}
emergency-status-invited = Eingeladen
emergency-status-accepted = Angenommen
emergency-status-confirmed = Bestätigt
emergency-status-recovery-initiated = Zugriff angefragt
emergency-status-recovery-approved = Zugriff genehmigt
emergency-remove-label-remove = Entfernen
emergency-remove-label-leave = Verlassen
emergency-notice-asked = { $name } hat Zugriff angefragt
emergency-info-waiting-accept = Warten, bis { $name } die Einladung aus der E-Mail annimmt
emergency-info-waiting-confirm = Warten auf Bestätigung durch { $name }
emergency-info-waiting-recovery = Warten: Der Zugriff wird nach Ablauf der Wartezeit ({ $wait }) gewährt, falls er nicht früher genehmigt wird
emergency-info-approved = { $name } hat Ihre Anfrage genehmigt
emergency-group-trusted = Vertrauenskontakte
emergency-empty-trusted = Noch niemand kann Ihr Konto wiederherstellen
emergency-group-granted = Ihnen vertrauen
emergency-empty-granted = Noch vertraut Ihnen niemand
emergency-err-invite-empty = Geben Sie die E-Mail-Adresse des Kontakts ein
emergency-err-invite-invalid = Das sieht nicht wie eine E-Mail-Adresse aus
emergency-err-password-empty = Geben Sie das neue Master-Passwort ein
emergency-err-password-mismatch = Die Passwörter stimmen nicht überein
emergency-err-password-short = Das Master-Passwort muss mindestens 12 Zeichen lang sein

## Refusal notification
refusal-summary = Vaultkeeper wurde nicht gestartet

## Item fields & edit errors
field-name = Name
field-title = Anrede
field-first-name = Vorname
field-middle-name = Zweiter Vorname
field-full-name = Vollständiger Name
field-last-name = Nachname
field-company = Firma
field-email = E-Mail
field-phone = Telefon
field-address = Adresse
field-address-1 = Adresse 1
field-address-2 = Adresse 2
field-address-3 = Adresse 3
field-city = Stadt
field-state = Bundesland
field-postal-code = Postleitzahl
field-country = Land
field-username = Benutzername
field-password = Passwort
field-totp = TOTP
field-totp-key = Authenticator-Schlüssel (TOTP)
field-uri = URI
field-uri-numbered = URI { $number }
field-url = URL
field-ssn = Soz.-Vers.-Nr.
field-passport = Reisepass
field-passport-number = Reisepassnummer
field-license = Führerschein
field-license-number = Führerschein-Nr.
field-cardholder = Karteninhaber
field-cardholder-name = Name des Karteninhabers
field-brand = Marke
field-number = Nummer
field-expires = Läuft ab
field-exp-month = Ablaufmonat
field-exp-year = Ablaufjahr
field-security-code = Sicherheitscode
field-public-key = Öffentl. Schlüssel
field-private-key = Privater Schlüssel
field-fingerprint = Fingerabdruck
field-notes = Notizen
field-custom-field = Eigenes Feld
field-ssh-approval = SSH-Genehmigung
detail-ssh-approval-forwarded = Keine Nachfrage, auch bei Agent-Weiterleitung
detail-ssh-approval-only = Keine Nachfrage (bei Agent-Weiterleitung schon)
detail-checkbox-checked = Aktiviert
detail-checkbox-unchecked = Deaktiviert
detail-linked = Verknüpft: { $field }
detail-linked-unknown = Mit einem unbekannten Feld verknüpft
edit-err-name-required = Name fehlt
edit-err-custom-name-required = Name des eigenen Felds fehlt
edit-err-reserved-custom-name = Dieser Feldname ist für die Optionen unten reserviert
edit-err-unsupported = Eintrag dieses Typs ist nicht bearbeitbar

## Password breach notice
report-breach-with-date = Datenleck bei { $title } am { $date } · Passwort zuletzt festgelegt: { $set }. Ändern Sie dieses Passwort.
report-breach-unknown-date = Datenleck bei { $title } am { $date } · der Tresor weiß nicht, wann dieses Passwort festgelegt wurde. Ändern Sie es, falls Sie das seit dem Datenleck noch nicht getan haben.

## Server URL validation
server-url-http-warning = Unverschlüsseltes http: nur in einem vertrauenswürdigen lokalen Netzwerk oder zum Testen verwenden.
server-url-err-empty = Geben Sie die Server-URL ein
server-url-err-invalid = Keine gültige URL
server-url-err-insecure-public = Verwenden Sie https:// – http ist nur für localhost und private Netzwerke erlaubt
server-url-err-unsupported-scheme = Nur https://-Server-URLs werden unterstützt

## Shortcut recorder notices
hotkey-unavailable-macos = Dieses Tastenkürzel wird von einer anderen App verwendet oder ist von macOS reserviert. Wählen Sie ein anderes.
hotkey-unavailable-windows = Dieses Tastenkürzel wird von einer anderen App verwendet oder ist von Windows reserviert. Wählen Sie ein anderes.
hotkey-unavailable-other = Dieses Tastenkürzel wird von einer anderen App verwendet oder ist von Ihrem Desktop reserviert. Wählen Sie ein anderes.
hotkey-altgr-warning = Strg+Alt wirkt auf manchen Tastaturlayouts wie AltGr und kann die Eingabe von Zeichen wie @ blockieren. Nehmen Sie am besten die Umschalttaste hinzu.
hotkey-err-needs-modifier = { $modifiers } zum Tastenkürzel hinzufügen
hotkey-err-unsupported-key = Diese Taste kann kein globales Tastenkürzel sein

## Auth & Login controllers
auth-provider-authenticator = Authenticator-App
auth-provider-email = E-Mail
auth-provider-recovery-code = Wiederherstellungscode
auth-provider-yubikey = YubiKey OTP
auth-provider-duo = Duo
auth-provider-duo-org = Duo (Organisation)
auth-hint-yubikey = Klicken Sie in das Feld, stecken Sie dann Ihren YubiKey ein und berühren Sie ihn: Er tippt den Code.
auth-hint-duo = Genehmigen Sie die Anmeldung in Duo, kopieren Sie dann die Adresse der Seite, auf der Ihr Browser landet, und fügen Sie sie hier ein. Falls Ihr Browser anbietet, Bitwarden zu öffnen, lehnen Sie ab.
auth-wrong-pin = { $count ->
    [one] Falsche PIN · noch { $count } Versuch, bevor das Entsperren mit PIN ausgeschaltet wird
   *[other] Falsche PIN · noch { $count } Versuche, bevor das Entsperren mit PIN ausgeschaltet wird
}
auth-wrong-password-attempt = Falsches Master-Passwort (Versuch { $attempts }) · prüfen Sie die Feststelltaste und versuchen Sie es erneut
auth-biometric-failed = { $biometric } fehlgeschlagen: { $error } · verwenden Sie Ihr Master-Passwort
auth-enter-credentials = Geben Sie Ihre E-Mail-Adresse und Ihr Master-Passwort ein
auth-hint-enter-email = Geben Sie zuerst Ihre E-Mail-Adresse ein
auth-hint-sent = Wenn dieses Konto einen Passwort-Hinweis hat, sendet der Server ihn per E-Mail an { $email }
auth-hint-shown = Passwort-Hinweis für { $email }: { $hint }
auth-enter-code = Code eingeben
auth-paste-duo-url = Fügen Sie die vollständige Adresse der Seite ein, zu der Duo Ihren Browser geleitet hat
auth-unsupported-2fa = Dieses Konto braucht eine Zwei-Faktor-Methode, die Vaultkeeper noch nicht unterstützt
auth-enter-email = E-Mail eingeben
auth-duo-no-prompt = Der Server hat keine verwendbare Duo-Abfrage gesendet
auth-duo-no-browser = Der Browser konnte nicht geöffnet werden

## Auto-type toasts
autotype-accessibility-needed = Erlauben Sie Vaultkeeper unter Systemeinstellungen → Datenschutz & Sicherheit → Bedienungshilfen und versuchen Sie es erneut
autotype-no-target = Keine App zum Hineintippen: Öffnen Sie das Quick Panel aus dieser App heraus
autotype-keys-held = Lassen Sie die Tasten des Tastenkürzels los und versuchen Sie es erneut
autotype-no-password = Dieser Login hat kein Passwort zum Tippen
autotype-locked-while-typing = Auto-Type gestoppt: Der Tresor wurde gesperrt
autotype-control-characters = Das Feld „{ $field }“ dieses Logins enthält Steuerzeichen (etwa einen Zeilenumbruch) und wurde nicht eingetippt, damit keine unerwarteten Tastendrücke gesendet werden
autotype-field-username = Benutzername
autotype-field-password = Passwort

## Browser prompts
browser-another-site = eine andere Website
browser-confirm-other-site = { $item } ist für { $savedHost } gespeichert, nicht für { $pageHost }. Trotzdem hier ausfüllen?
browser-wrong-password = Falsches Master-Passwort · erneut versuchen
browser-password-check-failed = Passwort nicht prüfbar · erneut versuchen
browser-new-login-choice = Neuer Login

## Clipboard & copy feedback
copy-waiting-permission = Warten auf die Berechtigung für die Zwischenablage: Schalten Sie im Systemdialog „Fernzugriff zulassen“ ein und klicken Sie dann auf „Freigeben“
copy-waiting-clipboard = Warten auf die Zwischenablage…
copy-nothing = Nichts zu kopieren
copy-copied = Kopiert: { $label }
copy-failed = Kopierfehler: { $error }
copy-label-generated-password = generiertes Passwort

## Generated passwords list
generated-saved-login = Als Login gespeichert. Ergänzen Sie den Benutzernamen im Tresor.
generated-password-copied = Passwort kopiert
generated-copy-failed = Kopieren nicht möglich: { $error }
generated-save-failed = Speichern nicht möglich: { $error }
generated-remove-failed = Entfernen nicht möglich: { $error }
generated-age-just-now = Gerade eben
generated-age-minutes = vor { $count } Min.
generated-age-hours = vor { $count } Std.

## Login requests
login-request-confirmed = Anmeldung bestätigt
login-request-denied = Anmeldung abgelehnt

## Reprompt
reprompt-confirm-in-manager-mac = Im Hauptfenster öffnen (⌘O), um Ihr Master-Passwort zu bestätigen
reprompt-confirm-in-manager-other = Im Hauptfenster öffnen (Strg+O), um Ihr Master-Passwort zu bestätigen

## App-wide toasts
toast-offline = Offline-Modus – zwischengespeicherter Tresor wird angezeigt
toast-synced = Tresor synchronisiert
toast-settings-reset = Die Einstellungen konnten nicht gelesen werden und wurden zurückgesetzt; die alte Datei bleibt als settings.json.broken erhalten

## Manager list, empty states & actions
manager-empty-checking = Passwörter werden geprüft…
manager-empty-exposed-unchecked = Nicht mit bekannten Datenlecks abgeglichen
manager-empty-breached-unavailable = Die Liste betroffener Websites ist nicht verfügbar
manager-empty-nothing-found = Nichts gefunden
manager-empty-trash = Papierkorb ist leer
manager-empty-archive = Archiv ist leer
manager-empty-ssh = Keine SSH-Schlüssel
manager-collections-saved = Sammlungen gespeichert
manager-moved-to-org = In die Organisation verschoben

## Manager batch actions
batch-moving-to = { $count ->
    [one] { $count } Eintrag wird nach { $folder } verschoben…
   *[other] { $count } Einträge werden nach { $folder } verschoben…
}
batch-removing-from-folders = { $count ->
    [one] { $count } Eintrag wird aus seinem Ordner genommen…
   *[other] { $count } Einträge werden aus ihren Ordnern genommen…
}
batch-trashing = { $count ->
    [one] { $count } Eintrag wird in den Papierkorb verschoben…
   *[other] { $count } Einträge werden in den Papierkorb verschoben…
}
batch-restoring = { $count ->
    [one] { $count } Eintrag wird wiederhergestellt…
   *[other] { $count } Einträge werden wiederhergestellt…
}
batch-archiving = { $count ->
    [one] { $count } Eintrag wird archiviert…
   *[other] { $count } Einträge werden archiviert…
}
batch-unarchiving = { $count ->
    [one] { $count } Eintrag wird dearchiviert…
   *[other] { $count } Einträge werden dearchiviert…
}
batch-deleting = { $count ->
    [one] { $count } Eintrag wird endgültig gelöscht…
   *[other] { $count } Einträge werden endgültig gelöscht…
}
batch-done-moved = { $count ->
    [one] { $count } Eintrag verschoben
   *[other] { $count } Einträge verschoben
}
batch-done-partial-moved = { $count ->
    [one] { $count } Eintrag verschoben; { $left } anderswo geändert oder bereits erledigt
   *[other] { $count } Einträge verschoben; { $left } anderswo geändert oder bereits erledigt
}
batch-done-trashed = { $count ->
    [one] In den Papierkorb verschoben: { $count } Eintrag
   *[other] In den Papierkorb verschoben: { $count } Einträge
}
batch-done-partial-trashed = { $count ->
    [one] In den Papierkorb verschoben: { $count } Eintrag; { $left } anderswo geändert oder bereits erledigt
   *[other] In den Papierkorb verschoben: { $count } Einträge; { $left } anderswo geändert oder bereits erledigt
}
batch-done-restored = { $count ->
    [one] { $count } Eintrag wiederhergestellt
   *[other] { $count } Einträge wiederhergestellt
}
batch-done-partial-restored = { $count ->
    [one] { $count } Eintrag wiederhergestellt; { $left } anderswo geändert oder bereits erledigt
   *[other] { $count } Einträge wiederhergestellt; { $left } anderswo geändert oder bereits erledigt
}
batch-done-archived = { $count ->
    [one] { $count } Eintrag archiviert
   *[other] { $count } Einträge archiviert
}
batch-done-partial-archived = { $count ->
    [one] { $count } Eintrag archiviert; { $left } anderswo geändert oder bereits erledigt
   *[other] { $count } Einträge archiviert; { $left } anderswo geändert oder bereits erledigt
}
batch-done-unarchived = { $count ->
    [one] { $count } Eintrag dearchiviert
   *[other] { $count } Einträge dearchiviert
}
batch-done-partial-unarchived = { $count ->
    [one] { $count } Eintrag dearchiviert; { $left } anderswo geändert oder bereits erledigt
   *[other] { $count } Einträge dearchiviert; { $left } anderswo geändert oder bereits erledigt
}
batch-done-deleted = { $count ->
    [one] Endgültig gelöscht: { $count } Eintrag
   *[other] Endgültig gelöscht: { $count } Einträge
}
batch-done-partial-deleted = { $count ->
    [one] Endgültig gelöscht: { $count } Eintrag; { $left } anderswo geändert oder bereits erledigt
   *[other] Endgültig gelöscht: { $count } Einträge; { $left } anderswo geändert oder bereits erledigt
}

## Manager detail & edit
detail-offline-changes = Sie sind offline: Änderungen brauchen den Server
detail-attachments-need-server = Anhänge brauchen eine Serververbindung
detail-saving-file = Speichert { $name }…
detail-deleting-file = Löscht { $name }…
detail-uploading-file = Lädt { $name } hoch…
edit-offline-save = Sie sind offline: Speichern braucht den Server
edit-conflict-hint = { $message } · „Abbrechen“ lädt die neueste Version
edit-clone-name = { $name } - Kopie
edit-clone-notice-passkey = Der Passkey wird nicht kopiert
edit-clone-notice-both = Anhänge und Passkey werden nicht kopiert
edit-clone-notice-attachments = Anhänge werden nicht kopiert
edit-title-new-login = Neuer Login
edit-title-edit-login = Login bearbeiten
edit-title-new-note = Neue sichere Notiz
edit-title-edit-note = Sichere Notiz bearbeiten
edit-title-new-card = Neue Karte
edit-title-edit-card = Karte bearbeiten
edit-title-new-identity = Neue Identität
edit-title-edit-identity = Identität bearbeiten
edit-title-new-ssh-key = Neuer SSH-Schlüssel
edit-title-edit-ssh-key = SSH-Schlüssel bearbeiten
edit-title-new-bank-account = Neues Bankkonto
edit-title-edit-bank-account = Bankkonto bearbeiten
edit-title-new-drivers-license = Neuer Führerschein
edit-title-edit-drivers-license = Führerschein bearbeiten
edit-title-new-passport = Neuer Reisepass
edit-title-edit-passport = Reisepass bearbeiten
edit-title-new-unsupported = Neuer Eintrag (unbekannter Typ)
edit-title-edit-unsupported = Eintrag (unbekannter Typ)

## Manager emergency access toasts
emergency-offline-write = Der Notfallzugriff kann offline nicht geändert werden
emergency-role-trusted = Kann Ihr Konto wiederherstellen
emergency-role-granted = Sie können dieses Konto wiederherstellen
emergency-invite-resent = Einladung erneut gesendet
emergency-access-approved = Zugriff genehmigt
emergency-request-rejected = Anfrage abgelehnt
emergency-access-requested = Zugriff angefragt
emergency-left = Verlassen
emergency-contact-removed = Kontakt entfernt
emergency-contact-confirmed = Kontakt bestätigt
emergency-changes-saved = Änderungen gespeichert
emergency-invite-sent = Einladung gesendet
emergency-invite-accepted = Einladung angenommen. Warten auf Bestätigung durch den Kontakt
emergency-master-changed = Master-Passwort geändert
emergency-vault-unreadable = { $count ->
    [one] { $count } Eintrag konnte nicht entschlüsselt werden
   *[other] { $count } Einträge konnten nicht entschlüsselt werden
}
emergency-vault-owner-title = Tresor von { $owner }

## Manager history
history-copy-label-old-password = altes Passwort
history-password-restored = Passwort wiederhergestellt · das ersetzte steht jetzt im Verlauf

## Manager new folder
folder-creating-and-moving = { $count ->
    [one] { $name } wird erstellt und { $count } Eintrag verschoben…
   *[other] { $name } wird erstellt und { $count } Einträge verschoben…
}
folder-moved-to-new = In neuen Ordner { $folder } verschoben
folder-moved = { $count ->
    [one] { $count } Eintrag nach { $folder } verschoben
   *[other] { $count } Einträge nach { $folder } verschoben
}
folder-moved-new = { $count ->
    [one] { $count } Eintrag in neuen Ordner { $folder } verschoben
   *[other] { $count } Einträge in neuen Ordner { $folder } verschoben
}
folder-moved-partial = { $count ->
    [one] { $count } Eintrag nach { $folder } verschoben; { $left } anderswo geändert oder bereits erledigt
   *[other] { $count } Einträge nach { $folder } verschoben; { $left } anderswo geändert oder bereits erledigt
}
folder-moved-new-partial = { $count ->
    [one] { $count } Eintrag in neuen Ordner { $folder } verschoben; { $left } anderswo geändert oder bereits erledigt
   *[other] { $count } Einträge in neuen Ordner { $folder } verschoben; { $left } anderswo geändert oder bereits erledigt
}
folder-created-move-failed = { $folder } erstellt, aber das Verschieben ist fehlgeschlagen: { $error }
folder-create-failed = Der Ordner konnte nicht erstellt werden: { $error }

## Manager report warnings
report-exposed-unchecked = Die Passwörter konnten nicht mit bekannten Datenlecks abgeglichen werden
report-sites-unchecked = Die Liste betroffener Websites konnte nicht geladen werden
report-sites-stale = Die Liste betroffener Websites konnte nicht aktualisiert werden; verwendet wird die vom { $date }

## Manager Sends
send-save-or-cancel-first = Speichern Sie zuerst das Send oder brechen Sie ab
send-copy-label-link = Send-Link
send-copy-label-text = Text des Sends
send-offline-write = Sends können offline nicht geändert werden
send-only-text-editable = Hier lassen sich nur Text-Sends bearbeiten
send-save-or-cancel-edit-first = Speichern Sie zuerst die Bearbeitung oder brechen Sie ab
send-form-already-open = Ein Send-Formular ist bereits offen. Speichern Sie es oder brechen Sie ab und führen Sie vaultkeeper send dann erneut aus
send-edit-title = Send bearbeiten
send-new-title = Neues Send
send-views-hint = Bisher geöffnet: { $views }
send-choose-regular-file = Wählen Sie eine normale Datei zum Teilen
send-file-too-large = Datei-Sends sind auf 100 MB begrenzt
send-file-unreadable = Die ausgewählte Datei konnte nicht gelesen werden
send-choose-file-error = Wählen Sie eine Datei zum Teilen
send-created-copied = Send erstellt · Link kopiert

## Manager share & trash & sidebar
share-copy-label-link = Freigabelink
share-copied-toast = { $shown } wurde in die Zwischenablage kopiert
trash-empty-none = Nichts gelöscht: Die übrigen Einträge im Papierkorb sind schreibgeschützt
trash-empty-done = { $count ->
    [one] { $count } Eintrag endgültig gelöscht
   *[other] { $count } Einträge endgültig gelöscht
}
sidebar-offline-folders = Ordner können offline nicht geändert werden

## Settings — Backup
settings-backup-unchanged = Seit dem letzten Backup hat sich nichts geändert
settings-backup-saved-both = { $file } und { $attachments } gespeichert
settings-backup-saved-one = { $file } gespeichert
settings-backup-left-out = { $saved }. Ausgelassen, da nicht lesbar oder nicht überprüfbar: { $items } Einträge oder Webadressen und { $attachments } Anhänge
settings-backup-restored = Hinzugefügt: { $items } Einträge, { $folders } Ordner und { $attachments } Anhänge
# Two sentences of one restore result.
settings-backup-sentences = { $first }. { $second }
settings-backup-already-present = Bereits im Tresor: { $count }
settings-backup-in-trash = Im Papierkorb: { $count } (dort wiederherstellen)
settings-backup-restore-left-out = Ausgelassen, da nicht lesbar oder nicht zuzuordnen: { $items } Einträge und { $attachments } Anhänge
settings-backup-attachments-missing = Die ZIP-Datei der Anhänge wurde nicht unter ihrem ursprünglichen Namen neben dem Backup gefunden
settings-backup-restore-stopped = Angehalten: { $reason }. Wählen Sie die Datei erneut, um fortzufahren. { $summary }
settings-backup-enter-master = Geben Sie Ihr Master-Passwort ein
settings-backup-failed = Backup fehlgeschlagen: { $error }
settings-backup-enter-password = Geben Sie das Passwort der Datei ein
settings-backup-wrong-password = Falsches Passwort für diese Datei
settings-backup-password-required = Geben Sie das Passwort ein, mit dem diese Datei gespeichert wurde
settings-backup-restore-failed = Die Einträge konnten nicht hinzugefügt werden: { $error }

## Settings — Browsers
settings-browser-idle-hint = Seit 3 Monaten nicht verwendet
settings-browser-last-used = Zuletzt verwendet: { $time }
settings-browser-never-used = Nie verwendet
settings-browser-not-used-since-update = Seit dem Update nicht verwendet
settings-browser-unverifiable = Kann auf diesem System nicht verifiziert werden: verbindet sich nur, solange nicht verifizierte Browser zugelassen sind
settings-browser-safari-note = Aktivieren Sie { -app-name } auch in Safari → Einstellungen → Erweiterungen

## Settings — General, Appearance, SSH, CLI, Security
settings-tray-icon-label = Tray-Symbol
settings-menu-bar-icon-label = Menüleistensymbol
settings-cli-path-hint = Kopieren Sie diesen Befehl in Ihr Terminal (sh, Bash oder Zsh). Er fügt Vaultkeeper für diese Shell zum PATH hinzu (in fish übergeben Sie denselben Ordner an fish_add_path). Damit es auch in neuen Terminals verfügbar ist, tragen Sie den Befehl in die Startdatei Ihrer Shell ein. Führen Sie ihn auch in der Shell des Agents aus, falls dieser eine eigene nutzt. Starten Sie dann vaultkeeper --help.
settings-cli-path-hint-configured = { $file } nimmt vaultkeeper bereits in den PATH auf, neue Terminals dieser Shell finden es also. Für eine andere Shell oder die Shell eines Agents, die diese Datei nicht liest, tragen Sie diesen Befehl in deren Startdatei ein. Starten Sie dann vaultkeeper --help.
settings-checking = Wird geprüft…
settings-auto-update-linux = Sucht täglich nach einer neuen Version und verlinkt die Release-Seite, sobald eine erschienen ist
settings-copy-ssh-config = SSH-Konfigurationszeilen
settings-copy-socket-path = Socket-Pfad
settings-copy-cli-command = CLI-Einrichtungsbefehl
settings-biometric-unlock-to-enroll = Entsperren Sie den Tresor, um { $biometric } einzurichten
settings-pin-mismatch = Die beiden PINs stimmen nicht überein
settings-pin-too-short = Verwenden Sie mindestens 4 Zeichen
settings-pin-too-long = Verwenden Sie höchstens 64 Zeichen
settings-pin-saved = PIN gespeichert
settings-pin-removed = PIN entfernt
settings-windows-ssh-hint = Windows OpenSSH (ssh.exe) nutzt diese Pipe von selbst; beenden und deaktivieren Sie zuerst den Dienst „OpenSSH Authentication Agent“. Git für Windows braucht core.sshCommand = C:/Windows/System32/OpenSSH/ssh.exe, und WSL braucht ein Relay wie npiperelay.
settings-updates-managed = Verwaltet durch { $manager } – führen Sie { $command } aus

## Settings — Shortcuts
settings-hotkey-slot-quick = Quick Panel
settings-hotkey-slot-generator = Passwortgenerator
settings-hotkey-slot-send = Neues Send
settings-hotkey-hyprland-not-bound = Noch nicht zugewiesen. Fügen Sie die Zeile unten zu Ihrer Hyprland-Konfiguration hinzu.
settings-hotkey-hyprland-lua-hint = Zu ~/.config/hypr/bindings.lua hinzufügen, dann hyprctl reload ausführen (Hyprland hat keinen Dialog für App-Tastenkürzel):
settings-hotkey-hyprland-global-hint = Zu Ihrer Hyprland-Konfiguration hinzufügen, dann hyprctl reload ausführen (Hyprland hat keinen Dialog für App-Tastenkürzel):
settings-hotkey-pending = Warten auf Ihre Bestätigung des Tastenkürzels im Dialog Ihres Desktops (er liegt vielleicht hinter anderen Fenstern).
settings-hotkey-unassigned = Von Ihrem Desktop noch nicht zugewiesen. Nutzen Sie „In Systemeinstellungen ändern…“.
settings-hotkey-assigned = Ihr Desktop verwendet: { $trigger }
settings-hotkey-manual-sway = Dieser Desktop kann keine globalen Tastenkürzel für Apps registrieren. Zu Ihrer Sway-Konfiguration hinzufügen:
settings-hotkey-manual-hyprland = Dieser Desktop kann keine globalen Tastenkürzel für Apps registrieren. Zu Ihrer Hyprland-Konfiguration hinzufügen:
settings-hotkey-manual-omarchy = Dieser Desktop kann keine globalen Tastenkürzel für Apps registrieren. Zu ~/.config/hypr/bindings.lua hinzufügen:
settings-hotkey-manual-other = Dieser Desktop kann keine globalen Tastenkürzel für Apps registrieren. Belegen Sie in den Tastatureinstellungen Ihres Desktops Tasten mit `vaultkeeper search` (und `vaultkeeper generator` oder `vaultkeeper send`).
settings-hotkey-copy-lines = Tastenkürzel-Zeilen
settings-hotkey-quick-required = Das Quick Panel braucht ein Tastenkürzel
settings-hotkey-already-used = Bereits das Tastenkürzel für: { $slot }

## SSH approval prompt & remembered keys
ssh-remember-ask = Jedes Mal fragen
ssh-remember-5m = Für 5 Minuten
ssh-remember-5m-short = 5 Min.
ssh-remember-15m = Für 15 Minuten
ssh-remember-15m-short = 15 Min.
ssh-remember-30m = Für 30 Minuten
ssh-remember-30m-short = 30 Min.
ssh-remember-1h = Für 1 Stunde
ssh-remember-1h-short = 1 Stunde
ssh-remember-until-lock = Bis zum Sperren
ssh-remember-until-lock-short = bis zum Sperren
ssh-process-pid = { $process } (PID { $pid })
ssh-until-today = bis { $time }
ssh-until-tomorrow = bis morgen { $time }
ssh-until-date = bis { $date } { $time }
ssh-until-forwarding = { $when } · Weiterleitung

## Security key (WebAuthn 2FA)
security-key-label = Sicherheitsschlüssel
security-key-prompt-windows = Folgen Sie der Windows-Aufforderung
security-key-prompt-other = Stecken Sie Ihren Sicherheitsschlüssel ein und berühren Sie ihn, oder halten Sie ihn an das NFC-Lesegerät
security-key-prompt-bluetooth = Schalten Sie Ihren Bluetooth-Schlüssel ein und drücken Sie seine Taste. Koppeln Sie ihn zuerst in den Bluetooth-Einstellungen des Systems.
security-key-enter-pin = Geben Sie die PIN des Sicherheitsschlüssels ein
security-key-checking-pin = PIN wird geprüft…
security-key-no-challenge = Der Server hat keine verwendbare Anfrage für den Sicherheitsschlüssel gesendet
security-key-touch = Berühren Sie Ihren Sicherheitsschlüssel
security-key-choose-key = Mehrere Schlüssel sind eingesteckt: Berühren Sie den gewünschten
security-key-enter-your-pin = Geben Sie die PIN Ihres Sicherheitsschlüssels ein
security-key-wrong-pin-left = Falsche PIN, noch { $left } Versuche
security-key-wrong-pin-retry = Falsche PIN, versuchen Sie es erneut
security-key-unavailable-mac = Sicherheitsschlüssel können auf diesem Mac nicht verwendet werden
security-key-unavailable-pc = Sicherheitsschlüssel können auf diesem PC nicht verwendet werden
security-key-unavailable-computer = Sicherheitsschlüssel können auf diesem Computer nicht verwendet werden

## Security / Protection catalog & controller
security-status-updated = Schutzstatus aktualisiert
security-copy-command = dieser Befehl
security-copy-install-command = Installationsbefehl
security-copy-label-details = Schutzdetails
security-enroll-no-binary = Dieser Build wurde nicht gefunden: { $error }
security-enroll-waiting = Warten auf das Administratorpasswort…
security-enroll-done = Dieser Build ist registriert
security-enroll-failed = Nicht registriert: { $error }
security-group-memory = ARBEITSSPEICHER
security-group-stored-secrets = GESPEICHERTE GEHEIMNISSE
security-group-isolation = ISOLATION
security-group-session = SITZUNG
security-group-desktop = DESKTOP-INTEGRATION · oben nicht mitgezählt
security-level-active = Aktiv
security-level-limited = Eingeschränkt
security-level-off = Aus
security-level-missing = Fehlt
security-action-enroll = Registrieren…
security-action-install = Installieren…
security-accessible-row = { $title }, { $level }. { $detail }
security-summary-all-one = 1 Schutzfunktion aktiv
security-summary-all = Alle { $total } Schutzfunktionen aktiv
security-summary-some = { $total ->
    [one] { $active } von { $total } Schutzfunktion aktiv
   *[other] { $active } von { $total } Schutzfunktionen aktiv
}
security-summary-limited = · { $count } eingeschränkt
security-summary-off = · { $count } aus
security-summary-missing = · { $count } fehlend
security-section-attention = HANDLUNGSBEDARF

## Protection catalog rows
prot-key-memory-title = Verschlüsselungsschlüssel im Arbeitsspeicher
prot-key-memory-protects = Hält Ihre Tresorschlüssel bei entsperrtem Tresor von anderen Programmen, Auslagerungsspeicher und Absturzabbildern fern.
prot-key-memory-none = Es war kein geschützter Speicher verfügbar.
prot-key-memory-memfd = Die Schlüssel liegen in Speicher, den selbst die eigenen Werkzeuge des Kernels nicht lesen können.
prot-key-memory-keyctl = Die Schlüssel liegen im Schlüsselbund des Kernels: sicher vor Auslagerung, aber nicht so isoliert wie geheimer Speicher.
prot-key-memory-mlock = Die Schlüssel sind im normalen Speicher fixiert: nur vor Auslagerung geschützt.

prot-memory-read-title = Speicherzugriff durch andere Programme
prot-memory-read-protects = Hindert andere Programme unter Ihrem Konto daran, den Speicher von Vaultkeeper zu lesen oder einen Debugger anzuhängen.
prot-memory-read-active = Vaultkeeper ist für Debugger und Speicherabbilder gesperrt.
prot-not-in-effect = Nicht wirksam:
prot-not-available = Nicht verfügbar:

prot-bpf-title = Schutz vor anderen Programmen
prot-bpf-protects = Hindert von Ihnen gestartete Programme, auch solche unter Ihrem Konto, daran, die Dateien von Vaultkeeper zu lesen, mit seinen Sockets zu sprechen oder seinen Speicher zu lesen.
prot-bpf-active = An. Nur dieser Vaultkeeper-Build kann seinen Ordner öffnen, seine Sockets nutzen oder sich an ihn anhängen.
prot-bpf-not-installed = Aus. Optional; erfordert eine einmalige Installation als Administrator.
prot-bpf-not-enrolled = Installiert, aber dieser Vaultkeeper-Build ist noch nicht registriert, etwa nach einem Update.
prot-bpf-not-registered = Installiert, aber Ihre Ordner sind noch nicht geschützt: Vaultkeeper registriert sie beim Start.

prot-secret-files-title = Anmeldedaten auf der Festplatte
prot-secret-files-protects = Hält die gespeicherten Anmelde-Token unlesbar, falls jemand Ihre Dateien oder Ihre Festplatte kopiert.
prot-secret-files-tpm = Verschlüsselt, und der Schlüssel ist an den Sicherheitschip (TPM) dieses Computers gebunden.
prot-secret-files-host = Verschlüsselt, wobei der Schlüssel an diese Systeminstallation gebunden ist, nicht an einen Sicherheitschip. Eine Kopie der ganzen Festplatte enthält den Schlüssel weiterhin.
prot-secret-files-unknown = Verschlüsselt und an diesen Computer gebunden, aber die Schlüsselart konnte nicht gelesen werden.
prot-secret-files-unreachable = Der Anmeldedatendienst des Systems (systemd-creds) wurde neu gestartet; Vaultkeeper erreicht ihn wieder, sobald Vaultkeeper neu startet.
prot-secret-files-unreachable-manual = Der Anmeldedatendienst des Systems (systemd-creds) wurde neu gestartet; Vaultkeeper erreicht ihn wieder, sobald Sie Vaultkeeper neu starten.
prot-secret-files-failing = Anmelde-Token können derzeit weder gelesen noch gespeichert werden.
prot-secret-files-no-creds = Verschlüsselt, aber nicht an diesen Computer gebunden: systemd-creds ist nicht nutzbar.

prot-sandbox-title = App-Sandbox
prot-sandbox-protects = Begrenzt, auf welche Dateien und Programme Vaultkeeper selbst zugreifen kann, damit ein Fehler darin nicht zu Ihren SSH-Schlüsseln oder Ihrem Browserprofil führt.
prot-sandbox-full = An. Vaultkeeper erreicht nur seine eigenen Dateien und das System.
prot-sandbox-partial = An, aber dieser Kernel setzt nur einen Teil der Regeln durch (Landlock-ABI { $abi }).
prot-sandbox-not-requested = Aus. Vorerst optional, weil sie auch das Öffnen von Dateien außerhalb der Ordner von Vaultkeeper blockiert.
prot-sandbox-no-landlock = Sie haben sie angefordert, aber dieser Kernel hat kein Landlock.
prot-sandbox-failed-prefix = Sie haben sie angefordert, aber sie konnte nicht angewendet werden:

prot-kernel-title = Wer sich verbindet
prot-kernel-protects = Prüft bei jeder Verbindung (Browser, Befehlszeile, SSH), welches Programm am anderen Ende ist, damit sich nichts als Teil von Vaultkeeper ausgeben kann.
prot-kernel-none = Dieser Kernel kann verbindende Programme nicht identifizieren.
prot-kernel-peer-pidfd = Programme werden mit einer älteren Kernelprüfung identifiziert (Kernel älter als 6.13).
prot-kernel-pidfd-get-info = Jedes verbindende Programm wird direkt vom Kernel identifiziert.

prot-runtime-dir-title = Privater Ordner für Verbindungen
prot-runtime-dir-protects = Hält die internen Verbindungen von Vaultkeeper in einem Ordner, den nur Ihr Konto öffnen kann und der beim Abmelden gelöscht wird.
prot-runtime-dir-active = Der private Laufzeitordner Ihrer Sitzung wird verwendet.
prot-runtime-dir-off = Kein privater Laufzeitordner.

prot-wayland-title = Isolation von Bildschirm und Tastatur
prot-wayland-protects = Andere Apps können weder Ihre Tastatureingaben aufzeichnen noch die Fenster von Vaultkeeper lesen, was das alte Anzeigesystem X11 zuließ.
prot-wayland-active = Läuft in einer Wayland-Sitzung.
prot-wayland-off = Keine Wayland-Sitzung.

prot-clipboard-title = Kopierte Passwörter
prot-clipboard-protects = Hält kopierte Passwörter aus dem Verlauf der Zwischenablage heraus und löscht sie nach der von Ihnen festgelegten Zeit.
prot-clipboard-off = Kopieren ist nicht verfügbar.
prot-clipboard-secret = Kopien sind als geheim markiert, sodass Zwischenablage-Manager sie überspringen.
prot-clipboard-portal = Kopien laufen über die Zwischenablage-Berechtigung des Desktops.
prot-clipboard-plain = Kopien nutzen die normale Zwischenablage: Eine Verlaufs-App kann sie aufzeichnen. Sie werden trotzdem rechtzeitig gelöscht.

prot-lock-sleep-title = Sperren zusammen mit dem Computer
prot-lock-sleep-protects = Sperrt den Tresor, wenn der Computer in den Ruhezustand geht, herunterfährt oder der Bildschirm gesperrt wird, damit er nie offen bleibt.
prot-lock-sleep-off = Vaultkeeper empfängt kein Sperr- oder Ruhezustandssignal. Der Timer „Sperren nach“ funktioniert weiterhin.
prot-lock-sleep-screensaver = Vaultkeeper erfährt nur von der Bildschirmsperre, nicht von Ruhezustand oder Herunterfahren.
prot-lock-sleep-logind = Vaultkeeper erfährt von Ruhezustand, Herunterfahren und Bildschirmsperre.

prot-tray-title = Tray-Symbol
prot-tray-protects = Schneller Zugriff über die Leiste.
prot-tray-active = Wird im Tray Ihrer Leiste angezeigt.
prot-tray-off = Dieser Desktop hat keinen Tray. Nutzen Sie das Tastenkürzel oder den App-Starter.

prot-portal-title = Desktop-Portal
prot-portal-protects = Öffnet Links und Dateidialoge und registriert Tastenkürzel über den Desktop.
prot-portal-active = Verbunden.
prot-portal-off = Läuft nicht: Links, Tastenkürzel und Dateidialoge funktionieren möglicherweise nicht.

prot-notifications-title = Benachrichtigungen
prot-notifications-protects = Sagt Ihnen, wenn Vaultkeeper eine Anfrage abgelehnt hat.
prot-notifications-active = Werden als Desktop-Benachrichtigungen angezeigt.
prot-notifications-off = Kein Benachrichtigungsdienst: Ablehnungen erscheinen nur im Fenster und im Protokoll.

prot-hotkey-title = Globale Tastenkürzel
prot-hotkey-protects = Öffnet Vaultkeeper aus jeder App.
prot-hotkey-compositor = Von Ihnen in der Compositor-Konfiguration festgelegt (siehe „Tastenkürzel“ oben).
prot-hotkey-portal = Beim Desktop registriert.

prot-unknown-active = In Verwendung.

## Protection catalog remedies
remedy-title-enable = So schalten Sie es ein
remedy-title-fix = So beheben Sie es
remedy-title-nothing = Nichts zu tun
remedy-title-tray = So erhalten Sie ein Tray-Symbol
remedy-title-sandbox = Sandbox einschalten
remedy-title-kernel = Kernel aktualisieren
remedy-title-tpm = An einen Sicherheitschip binden

remedy-bpf-enroll-1 = Klicken Sie auf „Registrieren…“ und geben Sie das Administratorpasswort ein.
remedy-bpf-enroll-2 = Oder führen Sie im Terminal aus: vaultkeeper security enroll
remedy-bpf-install-1 = Kopieren Sie den Befehl und führen Sie ihn in einem Terminal aus; er fragt nach Ihrem Passwort.
remedy-bpf-install-2 = Starten Sie Vaultkeeper neu.
remedy-bpf-install-note = Erfordert Linux 6.12 oder neuer mit bpf in der LSM-Liste des Kernels.
remedy-bpf-not-registered = Starten Sie Vaultkeeper neu. Bleibt es dabei, nennt das Protokoll den Grund für die fehlgeschlagene Registrierung.
remedy-run-in-terminal = Im Terminal ausführen: { $command }
remedy-restart = Starten Sie Vaultkeeper neu.
remedy-memory-read = Schließen Sie den oben genannten Debugger oder das Programm und starten Sie Vaultkeeper neu.
remedy-runtime-dir = Melden Sie sich über Ihren normalen Anmeldebildschirm an oder setzen Sie vor dem Start von Vaultkeeper XDG_RUNTIME_DIR=/run/user/$(id -u).
remedy-lock-sleep-screensaver = Auf diesem Desktop ist nichts zu tun; „Sperren nach“ deckt den Ruhezustand ab.
remedy-lock-sleep-1 = Lassen Sie unter Sway oder Hyprland das Leerlaufprogramm über das System sperren: loginctl lock-session
remedy-lock-sleep-2 = Siehe „Lock on Linux“ in der Anleitung (Englisch).
remedy-clipboard = Nutzen Sie einen Desktop, dessen Zwischenablage Geheimnisse erkennt (KDE, Sway, Hyprland), oder erlauben Sie unter GNOME beim nächsten Kopieren die Berechtigungsanfrage für die Zwischenablage.
remedy-portal-1 = Installieren Sie xdg-desktop-portal und das Backend für Ihren Desktop (-gnome, -kde, -hyprland oder -wlr).
remedy-portal-2 = Melden Sie sich ab und wieder an.
remedy-notifications-omarchy = Starten Sie die Omarchy-Shell neu, die den Benachrichtigungsdienst bereitstellt.
remedy-notifications-other = Starten Sie einen Benachrichtigungsdienst (mako oder dunst unter Sway und Hyprland).
remedy-sandbox-1 = Erstellen Sie die Datei ~/.config/environment.d/vaultkeeper.conf mit einer Zeile: VAULTKEEPER_LANDLOCK=1
remedy-sandbox-2 = Melden Sie sich ab und wieder an.
remedy-sandbox-3 = Öffnen Sie diese Liste erneut: Bei „App-Sandbox“ sollte „Aktiv“ stehen.
remedy-sandbox-note-1 = Um sie erst einmal auszuprobieren, beenden Sie Vaultkeeper und führen Sie aus: VAULTKEEPER_LANDLOCK=1 vaultkeeper
remedy-sandbox-note-2 = Hängen Sie bei eingeschalteter Sandbox Dateien aus ~/.cache oder den eigenen Ordnern von Vaultkeeper an.
remedy-sandbox-note-3 = Fügen Sie unter Sway außerdem „export VAULTKEEPER_LANDLOCK=1“ zu ~/.profile hinzu.
remedy-sandbox-partial = Aktualisieren Sie auf einen neueren Kernel, um die vollständige Sandbox zu erhalten. Sonst ist nichts zu tun: Die Regeln, die dieser Kernel kennt, werden durchgesetzt.
remedy-sandbox-no-landlock-1 = Prüfen Sie: cat /sys/kernel/security/lsm (die Liste sollte „landlock“ enthalten)
remedy-sandbox-no-landlock-2 = Fehlt es, fügen Sie lsm=landlock,<die aktuelle Liste> zur Kernel-Befehlszeile hinzu oder nutzen Sie den Standardkernel Ihrer Distribution.
remedy-sandbox-no-landlock-3 = Starten Sie den Computer neu.
remedy-sandbox-failed = Am System ist nichts zu ändern. Starten Sie Vaultkeeper neu; tritt es erneut auf, senden Sie das Protokoll.
remedy-sandbox-failed-why = Am System ist nichts zu ändern. Starten Sie Vaultkeeper neu; tritt es erneut auf, senden Sie das Protokoll. { $why }
remedy-creds-unreachable = Vaultkeeper startet einige Minuten, nachdem Sie den Tresor gesperrt und die Fenster geschlossen haben, von selbst neu; oder beenden und starten Sie es selbst.
remedy-creds-unreachable-manual = Beenden Sie Vaultkeeper und starten Sie es erneut.
remedy-tpm-1 = Prüfen Sie, ob ein Chip vorhanden ist: systemd-creds has-tpm2
remedy-tpm-2 = Wenn die Firmware einen hat, er aber aus ist, aktivieren Sie „TPM 2.0“ (auch fTPM oder PTT genannt) im UEFI-Setup. Fügen Sie in einer virtuellen Maschine ein virtuelles TPM hinzu.
remedy-tpm-3 = Starten Sie Vaultkeeper neu: Es sucht nur beim Start nach dem Chip. Bereits gespeicherte Daten behalten ihren alten Schlüssel bis zum nächsten Speichern; melden Sie sich ab und wieder an, um sie jetzt neu zu binden.
remedy-tpm-note = Gar kein Chip: nichts zu tun. Ihre Daten bleiben verschlüsselt; eine Festplattenverschlüsselung deckt ab, was ein Chip hinzufügen würde.
remedy-key-memory = Geheimer Speicher ist mit diesem Kernel nicht verfügbar. Entfernen Sie secretmem.enable=0 aus der Kernel-Befehlszeile oder nutzen Sie einen mit CONFIG_SECRETMEM gebauten Kernel und starten Sie dann neu.
remedy-key-memory-omarchy = Geheimer Speicher ist mit diesem Kernel nicht verfügbar. Entfernen Sie secretmem.enable=0 aus der Kernel-Befehlszeile oder nutzen Sie einen mit CONFIG_SECRETMEM gebauten Kernel und starten Sie dann neu. Unter Omarchy: Bearbeiten Sie KERNEL_CMDLINE in /etc/default/limine und führen Sie dann sudo omarchy-refresh-limine aus.
remedy-kernel-omarchy = Aktualisieren Sie auf Kernel 6.13 oder neuer: Starten Sie linux-omarchy, linux oder linux-lts mit sudo omarchy kernel set linux-omarchy
remedy-kernel-distro = Aktualisieren Sie auf Kernel 6.13 oder neuer: Starten Sie den Standardkernel der Distribution.
remedy-kernel-other = Aktualisieren Sie auf Kernel 6.13 oder neuer.

## Daemon & OS user-facing copy
daemon-hotkey-waiting = Warten auf Ihre Bestätigung der Tastenkürzel im Dialog des Desktops
daemon-hotkey-quick-panel = Quick Panel von Vaultkeeper öffnen
daemon-hotkey-generator = Vaultkeeper-Passwortgenerator öffnen
daemon-hotkey-new-send = Ein Vaultkeeper-Send erstellen
daemon-ssh-purpose-git = Signieren eines Git-Commits
daemon-ssh-purpose-file = Signieren einer Datei
daemon-ssh-purpose-generic = Signieren
daemon-ssh-purpose-forwarded = { $signing } über Agent-Weiterleitung
daemon-ssh-purpose-agent-forwarding = Agent-Weiterleitung
daemon-ssh-start-failed = Der SSH-Agent konnte nicht gestartet werden: { $error }
daemon-browser-start-failed = Die Browser-Integration konnte nicht gestartet werden: { $error }
daemon-safari-socket-taken = Ein anderes Programm stört möglicherweise die Verbindung zu Safari. Falls diese Meldung erneut erscheint, schalten Sie Safari in den Browser-Einstellungen aus.
daemon-browser-unverified = Browser ohne Verifizierung
daemon-browser-reason-fill-card = eine Karte ausfüllen ({ $browser })
daemon-browser-reason-passkey = einen Passkey verwenden ({ $browser })
daemon-browser-reason-fill-login = einen Login ausfüllen ({ $browser })
daemon-browser-save-locked = der Tresor ist gesperrt
daemon-browser-save-logged-out = Sie sind abgemeldet
daemon-browser-save-read-only = der Eintrag ist schreibgeschützt
daemon-browser-save-rejected = der Server hat die Änderung nicht angenommen

os-biometrics-invalidated-windows = Windows Hello wurde seit der Einrichtung zurückgesetzt · entsperren Sie mit Ihrem Master-Passwort und richten Sie es erneut ein
os-biometrics-invalidated-other = Die Fingerabdrücke haben sich seit der Einrichtung geändert · entsperren Sie mit Ihrem Master-Passwort und richten Sie es erneut ein
os-biometrics-not-set-up-windows = Windows Hello ist nicht eingerichtet. Öffnen Sie Einstellungen > Konten > Anmeldeoptionen, richten Sie eine PIN (Windows Hello) ein und versuchen Sie es erneut.
os-biometrics-not-set-up-other = Touch ID ist nicht eingerichtet. Fügen Sie in den Systemeinstellungen einen Fingerabdruck hinzu und versuchen Sie es erneut.
os-biometrics-unlock-reason = Ihren Tresor entsperren
os-settings-not-read = Einstellungen nicht gelesen: { $error }
os-settings-not-saved = Einstellungen nicht gespeichert: { $error }
os-startup-cannot-start = Vaultkeeper kann nicht gestartet werden
os-startup-refusal-windows = Das Datenverzeichnis von Vaultkeeper ist nicht sicher, deshalb startet Vaultkeeper nicht.

    { $refusal }

    Entfernen Sie den Eintrag aus den Berechtigungen oder stellen Sie den Ordner aus einem vertrauenswürdigen Backup wieder her und starten Sie Vaultkeeper dann erneut.

os-startup-refusal-linux = Das Datenverzeichnis von Vaultkeeper ist nicht sicher, deshalb startet Vaultkeeper nicht.

    { $refusal }
    Entfernen Sie den Link oder korrigieren Sie den Besitzer des Ordners, oder stellen Sie ihn aus einem vertrauenswürdigen Backup wieder her und starten Sie Vaultkeeper dann erneut.

os-tray-way-omarchy = starten Sie die Omarchy-Shell neu, die den Tray bereitstellt
os-tray-way-ubuntu = aktivieren Sie die Erweiterung „Ubuntu AppIndicators“ unter „Erweiterungen“
os-tray-way-fedora = installieren Sie gnome-shell-extension-appindicator und aktivieren Sie es unter „Erweiterungen“
os-tray-way-gnome = installieren und aktivieren Sie die AppIndicator-Erweiterung
os-tray-way-kde = fügen Sie der Plasma-Kontrollleiste das Systemabschnitt-Miniprogramm hinzu; der Tray ist eingebaut
os-tray-way-sway = fügen Sie Ihrer Leiste ein Tray-Modul hinzu (Waybar `tray` oder swaybar `tray_output`)
os-tray-way-hyprland = fügen Sie Ihrer Leiste ein Tray-Modul hinzu (Waybar `tray` oder den Tray Ihrer Shell)
os-tray-way-other = starten Sie einen StatusNotifierItem-Host (ein Tray-Modul der Leiste oder unter GNOME die AppIndicator-Erweiterung)

os-security-key-timeout = Kein registrierter Sicherheitsschlüssel hat rechtzeitig geantwortet
os-security-key-not-registered = Dieser Sicherheitsschlüssel ist für dieses Konto nicht registriert
os-security-key-failed = Der Sicherheitsschlüssel konnte nicht verwendet werden
os-security-key-no-pin = Dieser Sicherheitsschlüssel kann keine PIN prüfen, der Server verlangt aber eine
os-security-key-short-answer = Der Sicherheitsschlüssel hat eine unvollständige Antwort gesendet
os-security-key-connection-lost = Die Verbindung zum Sicherheitsschlüssel ging verloren
os-security-key-challenge-too-large = Die Anfrage für den Sicherheitsschlüssel ist zu groß
os-security-key-cred-id-too-large = Eine Anmeldedaten-ID ist zu groß
os-security-key-no-answer = Der Sicherheitsschlüssel hat keine Antwort geliefert
os-security-key-no-key-named = Der Sicherheitsschlüssel hat seinen Schlüssel nicht genannt
os-security-key-ble-off = Bluetooth ist aus: Schalten Sie es ein, um einen Bluetooth-Schlüssel zu verwenden
os-security-key-ble-no-paired = Kein gekoppelter Bluetooth-Sicherheitsschlüssel: Koppeln Sie ihn zuerst in den Bluetooth-Einstellungen des Systems
os-security-key-ble-no-fido = Der Bluetooth-Schlüssel bietet keinen nutzbaren FIDO-Dienst
os-security-key-ble-no-fido-service = Der Bluetooth-Schlüssel bietet keinen FIDO-Dienst
os-security-key-ble-bluetooth-unauth = Bluetooth kann auf diesem Computer nicht verwendet werden
os-security-key-ble-bluetooth-mac-unauth = Erlauben Sie Vaultkeeper die Nutzung von Bluetooth unter Systemeinstellungen, Datenschutz & Sicherheit, Bluetooth
os-security-key-ble-lost = Die Verbindung zum Bluetooth-Schlüssel ging verloren
os-security-key-ble-no-answer = Der Bluetooth-Schlüssel hat nicht geantwortet

## Record fields & bank account types
record-field-bank-name = Name der Bank
record-field-name-on-account = Kontoinhaber
record-field-account-type = Kontoart
record-field-account-number = Kontonummer
record-field-routing-number = Bankleitzahl
record-field-branch-number = Filialnummer
record-field-pin = PIN
record-field-swift-code = SWIFT-Code
record-field-iban = IBAN
record-field-bank-contact-phone = Telefon der Bank
record-field-date-of-birth = Geburtsdatum
record-field-issuing-country = Ausstellungsland
record-field-issuing-state = Ausstellendes Bundesland
record-field-issuing-authority = Ausstellende Behörde
record-field-issue-date = Ausstellungsdatum
record-field-expiration-date = Ablaufdatum
record-field-license-class = Führerscheinklasse
record-field-given-name = Vorname
record-field-surname = Nachname
record-field-sex = Geschlecht
record-field-birth-place = Geburtsort
record-field-nationality = Staatsangehörigkeit
record-field-passport-type = Art des Reisepasses
record-field-national-id = Nationale ID-Nummer
record-account-type-checking = Girokonto
record-account-type-savings = Sparkonto
record-account-type-cd = Festgeld
record-account-type-loc = Kreditlinie
record-account-type-investment = Anlage / Depot
record-account-type-money-market = Geldmarktkonto
record-account-type-other = Sonstige

## Backup, login with device and emergency access problems
error-backup-already-running = Ein Backup oder eine Wiederherstellung läuft bereits
error-backup-no-password = Legen Sie zuerst in den Einstellungen ein Backup-Passwort fest
error-backup-empty-password = Das Backup-Passwort darf nicht leer sein
error-backup-unreadable-password = Das gespeicherte Backup-Passwort ist nicht mehr lesbar (der Kontoschlüssel hat sich geändert); legen Sie es in den Einstellungen neu fest
error-backup-folder-unavailable = Der Backup-Ordner { $detail } ist nicht verfügbar
error-backup-read-back-differs = Das geschriebene Backup stimmte beim Zurücklesen nicht überein
error-backup-not-password-protected = Dies ist kein passwortgeschützter Export
error-backup-not-afile = Wählen Sie eine Datei
error-backup-not-an-export = Diese Datei ist kein Backup von Bitwarden oder { -app-name }, keine KeePass-Datenbank und kein CSV-Export
error-backup-too-large = Diese Datei ist zu groß
error-backup-own-zip = Diese ZIP-Datei ist kein Bitwarden-Export. Wählen Sie bei einem { -app-name }-Backup die .json-Datei: Die ZIP-Datei der Anhänge wird daneben gefunden
error-backup-unreadable-file = { -app-name } kann diese Datei nicht lesen. Wählen Sie bei eingeschalteter App-Sandbox (Linux) eine Datei im Backup-Ordner
error-backup-other-key = Dieser verschlüsselte Export kann mit diesem Konto nicht geöffnet werden: Er stammt von einem anderen Konto oder einer Organisation oder aus der Zeit vor der Änderung des Verschlüsselungsschlüssels dieses Kontos. Exportieren Sie ihn erneut mit Passwortschutz
error-backup-zip-compression = Die ZIP-Datei nutzt eine Komprimierung, die { -app-name } nicht lesen kann; verwenden Sie die ZIP-Datei so, wie Bitwarden oder { -app-name } sie geschrieben hat
error-backup-zip-unreadable = Die ZIP-Datei kann nicht gelesen werden: { $detail }
error-backup-csv-columns = { -app-name } kennt die Spalten dieser CSV-Datei nicht. Die erste Zeile muss sie benennen, mindestens password und dazu name, username oder url
error-backup-csv-quote = In Zeile { $row } dieser CSV-Datei wird ein Anführungszeichen nicht geschlossen
error-backup-keepass-version = Nur KeePass-2-Datenbanken (.kdbx, Version 3 oder 4) lassen sich importieren; speichern Sie sie zuerst in diesem Format
error-backup-keepass-unreadable = Diese KeePass-Datenbank ist beschädigt oder nutzt eine Funktion, die { -app-name } nicht kennt
error-backup-keepass-kdf = Das Entsperren dieser KeePass-Datenbank dauert zu lange oder braucht zu viel Speicher. Verringern Sie in KeePass die Einstellungen der Schlüsselableitung und speichern Sie sie erneut
error-restore-stop-locked = der Tresor wurde gesperrt
error-restore-stop-offline = der Server war nicht erreichbar
error-restore-stop-session-ended = der Server hat die Sitzung beendet
error-restore-stop-rate-limited = der Server nimmt vorerst keine weiteren Anfragen an
error-device-login-unknown-device = Der Server hat eine Anmeldeanfrage von diesem Gerät nicht angenommen. Er erlaubt sie nur von einem Gerät, das sich schon einmal bei diesem Konto angemeldet hat: Melden Sie sich einmal mit Ihrem Master-Passwort an und prüfen Sie die E-Mail-Adresse
error-device-login-denied = Die Anmeldeanfrage wurde abgelehnt oder ist abgelaufen. Starten Sie eine neue
error-device-login-expired = Die Anmeldeanfrage ist abgelaufen. Starten Sie eine neue
error-device-login-old-approver = Die Anfrage wurde von einer App genehmigt, die für diese Anmeldung zu alt ist. Genehmigen Sie sie in einer aktuellen Bitwarden-App oder im Web-Tresor
error-device-login-unconfirmed = Dieses Gerät wurde über ein anderes Gerät angemeldet; Änderungen warten, bis der Tresorschlüssel bestätigt ist. Sperren Sie den Tresor und entsperren Sie ihn mit Ihrem Master-Passwort
error-device-login-key-mismatch = Der bei der Anmeldung mit Gerät erhaltene Tresorschlüssel ist nicht der, den Ihr Master-Passwort öffnet. Möglicherweise hat der Server die Anfrage selbst beantwortet, oder die Schlüssel des Kontos wurden seitdem geändert. Melden Sie sich ab und dann mit Ihrem Master-Passwort an
error-device-login-wrong-key = Der genehmigte Schlüssel öffnet keinen Eintrag auf dem Server, daher wurde die Anmeldung abgelehnt. Melden Sie sich mit Ihrem Master-Passwort an
error-emergency-no-private-key = Dieses Konto hat kein Schlüsselpaar und kann den Notfallzugriff deshalb nicht nutzen
error-emergency-key-changed = Der Schlüssel des Kontakts ist nicht der, den Sie verglichen haben. Es wurde nichts gesendet; öffnen Sie den Kontakt erneut
error-emergency-not-approved = Die Wiederherstellung wurde noch nicht genehmigt
error-emergency-view-only = Dieser Kontakt darf den Tresor nur ansehen, nicht übernehmen
error-emergency-takeover-only = Dieser Kontakt darf das Konto nur übernehmen, nicht den Tresor ansehen
error-emergency-no-key-from-server = Der Server hat den Tresorschlüssel nicht gesendet
error-emergency-unreadable-public-key = Der Server hat einen nicht lesbaren öffentlichen Schlüssel gesendet
error-emergency-no-email-from-server = Der Server hat die E-Mail-Adresse des Kontos nicht gesendet

## Auto-type and system errors
autotype-layout-missing = dem aktiven Tastaturlayout fehlen einige Zeichen; wechseln Sie es oder kopieren Sie
autotype-layout-switch = wechseln Sie zum Tastaturlayout { $layout }, um diesen Login einzutippen, oder kopieren Sie ihn
autotype-layout-unknown = nicht jedes Tastaturlayout hat alle Zeichen; kopieren Sie stattdessen
autotype-layout-per-window = bei Layouts pro Fenster muss jedes Layout alle Zeichen haben; kopieren Sie stattdessen
autotype-locked-modifier = eine eingerastete Sondertaste wie die Feststelltaste würde den Text verändern; schalten Sie sie aus
autotype-layout-unchecked = das Tastaturlayout kann nicht geprüft werden; kopieren Sie stattdessen ({ $reason })
autotype-unavailable = Auto-Type ist nicht verfügbar: { $reason }
autotype-stopped = Auto-Type gestoppt: { $reason }
autotype-dialog-dismissed = Auto-Type gestoppt: Der Dialog für die Tastaturberechtigung wurde geschlossen
autotype-already-running = Auto-Type läuft bereits
autotype-untypable = Auto-Type gestoppt: Der Text enthält ein Zeichen, das nicht getippt werden kann
autotype-cannot-start = Auto-Type gestoppt: Das Tippen kann nicht beginnen
autotype-main-thread = Auto-Type muss im Hauptthread starten
autotype-no-key-events = Tastenereignisse können nicht erzeugt werden
autotype-app-quit = Auto-Type gestoppt: { $app } wurde beendet
autotype-stopped-no-key-events = Auto-Type gestoppt: Tastenereignisse können nicht erzeugt werden
os-private-key-unusable = Kein verwendbarer privater Schlüssel: { $error }
os-not-web-address = Keine Webadresse: { $text }
os-link-scheme = Nur http- und https-Links werden geöffnet: { $scheme }
os-link-not-opened = Der Link kann nicht geöffnet werden: { $error }
os-not-shortcut = Kein Tastenkürzel: { $error }
os-link-portal-refused = Diesen Link nimmt das Portal nicht an: { $error }
os-paired-browsers-not-saved = Die gekoppelten Browser können nicht aktualisiert werden
copy-abandoned = das Kopieren wurde abgebrochen
os-security-key-no-host = Die Serveradresse hat keinen Host
os-security-key-other-site = Der Server wollte, dass sich der Sicherheitsschlüssel bei einer anderen Website anmeldet, nicht bei { $host }
os-security-key-foreign-appid = Der Server hat eine AppID für den Sicherheitsschlüssel gesendet, die nicht zu { $host } gehört
hook-unavailable = Nicht verfügbar: { $what }
hook-cancelled = abgebrochen
autotype-not-activated = Auto-Type gestoppt: { $app } kam nicht in den Vordergrund
autotype-front-changed = Auto-Type gestoppt: Eine andere App kam in den Vordergrund
autotype-modifiers-held = Auto-Type gestoppt: Sondertasten waren gedrückt
os-link-no-portal = kein Portal: Öffnen Sie { $url } selbst

## Why auto-type could not type; shown inside autotype-stopped and autotype-unavailable
autotype-why-portal-runtime = die Portal-Laufzeitumgebung kann nicht gestartet werden ({ $error })
autotype-why-no-portal = kein RemoteDesktop-Portal ({ $error })
autotype-why-portal-silent = das RemoteDesktop-Portal hat nicht rechtzeitig geantwortet
autotype-why-portal-no-keyboard = das RemoteDesktop-Portal bietet keine Tastatur
autotype-why-not-granted = die Tastaturberechtigung wurde nicht erteilt ({ $error })
autotype-why-no-keyboard-access = die Sitzung wurde ohne Tastaturzugriff gestartet
autotype-why-keysym = ein Keysym liegt außerhalb des gültigen Bereichs
autotype-why-no-answer = { $what } hat nicht rechtzeitig geantwortet
autotype-why-call-failed = { $what } ist fehlgeschlagen ({ $error })
autotype-why-no-wayland = keine Wayland-Verbindung zum Tippen ({ $error })
autotype-why-registry = die Wayland-Registry ist fehlgeschlagen ({ $error })
autotype-why-no-seat = der Compositor bietet keinen Seat
autotype-why-keyboard-refused = der Compositor hat die virtuelle Tastatur abgelehnt ({ $error })
autotype-why-compositor-silent = der Compositor hat nicht rechtzeitig geantwortet
autotype-why-keymap-large = die Tastenbelegung ist zu groß
autotype-why-connection-broke = die Verbindung zum Compositor ist abgebrochen ({ $error })
autotype-why-keymap-share = die Tastenbelegung kann nicht übergeben werden ({ $what }: { $error })
autotype-why-no-virtual-keyboard = der Compositor hat keine virtuelle Tastatur (zwp_virtual_keyboard_v1 bieten wlroots-basierte Compositors wie Sway und Hyprland)
autotype-why-both = { $first }; { $second }
autotype-why-thread = der Tipp-Thread wurde unerwartet beendet
autotype-why-no-data-dir = kein Datenverzeichnis ({ $error })

## Record field names inside "… copied"
copy-label-record-bank-name = Name der Bank
copy-label-record-name-on-account = Kontoinhaber
copy-label-record-account-type = Kontoart
copy-label-record-account-number = Kontonummer
copy-label-record-routing-number = Bankleitzahl
copy-label-record-branch-number = Filialnummer
copy-label-record-pin = PIN
copy-label-record-swift-code = SWIFT-Code
copy-label-record-iban = IBAN
copy-label-record-bank-contact-phone = Telefon der Bank
copy-label-record-first-name = Vorname
copy-label-record-middle-name = Zweiter Vorname
copy-label-record-last-name = Nachname
copy-label-record-license-number = Führerscheinnummer
copy-label-record-date-of-birth = Geburtsdatum
copy-label-record-issuing-country = Ausstellungsland
copy-label-record-issuing-state = Ausstellendes Bundesland
copy-label-record-issuing-authority = Ausstellende Behörde
copy-label-record-issue-date = Ausstellungsdatum
copy-label-record-expiration-date = Ablaufdatum
copy-label-record-license-class = Führerscheinklasse
copy-label-record-given-name = Vorname
copy-label-record-surname = Nachname
copy-label-record-sex = Geschlecht
copy-label-record-birth-place = Geburtsort
copy-label-record-nationality = Staatsangehörigkeit
copy-label-record-passport-number = Reisepassnummer
copy-label-record-passport-type = Art des Reisepasses
copy-label-record-national-id = Nationale ID-Nummer

## Dates. The month is the form used next to a day; { $year } and { $day } are plain digits
date-month-1 = Jan.
date-month-2 = Feb.
date-month-3 = März
date-month-4 = Apr.
date-month-5 = Mai
date-month-6 = Juni
date-month-7 = Juli
date-month-8 = Aug.
date-month-9 = Sept.
date-month-10 = Okt.
date-month-11 = Nov.
date-month-12 = Dez.
date-day-month = { $day }. { $month }
date-day-month-year = { $day }. { $month } { $year }
date-with-time = { $date }, { $time }

## Notices from the daemon about browsers
daemon-browser-file-restored = Die Verbindungsdatei für { $browser } wurde verändert und ist wiederhergestellt
daemon-browser-save-failed = Der Login konnte nicht gespeichert werden: { $error }
daemon-browser-never-save-failed = Diese Auswahl konnte nicht gemerkt werden

## Refused PINs, generator options and TOTP keys
error-invalid-pin = Falsche PIN (noch { $left } Versuche)
error-gen-length = Die Passwortlänge muss zwischen 5 und 128 liegen
error-gen-minimums = Die Mindestanzahlen müssen zwischen 0 und 9 liegen
error-gen-no-set = Schalten Sie mindestens eine Zeichenart ein
error-gen-too-short = Die Mindestanzahlen ergeben zusammen mehr als die Passwortlänge
error-gen-words = Eine Passphrase braucht zwischen 3 und 20 Wörter
error-gen-totp-uri = Der Authenticator-Schlüssel muss ein einfacher Schlüssel oder eine otpauth://totp-Adresse sein
error-gen-totp-no-secret = Die otpauth-Adresse enthält kein Geheimnis
error-gen-totp-algorithm = Der Authenticator-Schlüssel verwendet einen nicht unterstützten Algorithmus
error-gen-totp-digits = Der Authenticator-Code muss zwischen 1 und 10 Ziffern haben
error-gen-totp-period = Das Authenticator-Intervall muss eine positive Anzahl von Sekunden sein
error-gen-totp-empty = Der Authenticator-Schlüssel ist leer
error-gen-totp-base32 = Der Authenticator-Schlüssel enthält unzulässige Zeichen

## Names used when the system gives none
name-previous-window = das vorherige Fenster
name-ssh-key = SSH-Schlüssel
name-unknown-process = ein unbekannter Prozess
name-some-app = Die App
autotype-windows-blocked = Windows hat die Tastatureingaben blockiert; die App läuft möglicherweise als Administrator
autotype-needs-wayland = Auto-Type braucht eine Wayland-Sitzung; in X11-Sitzungen kann es nicht tippen

## Security key PIN errors
os-security-key-pin-blocked = Die PIN des Sicherheitsschlüssels ist gesperrt: Setzen Sie den Schlüssel zurück, um ihn wieder zu verwenden
os-security-key-pin-replug = Zu viele falsche PINs: Ziehen Sie den Schlüssel ab und stecken Sie ihn wieder ein
os-security-key-fingerprint-blocked = Fingerabdruckprüfungen sind bei diesem Schlüssel gesperrt: Verwenden Sie seine PIN
os-security-key-pin-short = Diese PIN ist zu kurz
os-security-key-pin-long = Diese PIN ist zu lang
os-security-key-pin-refused = Der Sicherheitsschlüssel hat die PIN abgelehnt
os-open-link-failed = Der Link kann nicht geöffnet werden ({ $error })

## Why a protection is not in effect; the English text is what the probe reports
prot-why-creds-stopped = systemd-creds funktioniert seit dem Start von Vaultkeeper nicht mehr: { $a }
prot-why-creds-not-installed = systemd-creds ist nicht installiert
prot-why-creds-version-failed = systemd-creds --version ist fehlgeschlagen: { $a }
prot-why-creds-too-old = systemd { $a } ist zu alt für systemd-creds --user (erfordert { $b })
prot-why-creds-encrypt = systemd-creds kann nicht verschlüsseln: { $a }
prot-why-creds-decrypt = systemd-creds kann nicht entschlüsseln: { $a }
prot-why-creds-round-trip = der Hin- und Rückweg über systemd-creds ergab andere Daten
prot-why-creds-null-key = systemd-creds hat den Nullschlüssel verwendet, der nichts schützt
prot-why-creds-timeout = systemd-creds wurde nicht rechtzeitig fertig
prot-why-creds-signal = systemd-creds ist fehlgeschlagen (durch ein Signal beendet)
prot-why-creds-exit-status = systemd-creds ist fehlgeschlagen (Exit-Status { $a })
prot-why-bpf-no-lsm = in der LSM-Liste des Kernels fehlt bpf ({ $a })
prot-why-bpf-stopped = der Dienst vaultkeeper-bpf ist gestoppt
prot-why-bpf-abi = das installierte Hilfsprogramm spricht ABI { $a }, dieser Build { $b }; führen Sie dessen Update aus
prot-why-bpf-self-test = der Selbsttest ist fehlgeschlagen: { $a }
prot-why-bpf-not-tested = seit dem Start von Vaultkeeper kein Selbsttest; starten Sie es neu
prot-why-bpf-status-file = nicht lesbare Statusdatei: { $a }
prot-why-bpf-measure = dieser Build kann nicht gemessen werden: { $a }
prot-why-bpf-cat-timeout = cat wurde nicht innerhalb einer Sekunde fertig
prot-why-dumpable = der Prozess lässt Speicherabbilder zu
prot-why-traced = Prozess { $a } überwacht Vaultkeeper
prot-why-unknown-paths = das Home-Verzeichnis oder der Pfad der vaultkeeper-Binärdatei ist unbekannt
prot-why-not-applied = beim Start nicht angewendet
prot-why-apply-failed = Anwenden fehlgeschlagen: { $a }
prot-why-no-portal-clipboard = die App hat die Portal-Zwischenablage nicht bereitgestellt
prot-why-no-runtime-dir = XDG_RUNTIME_DIR ist nicht gesetzt
prot-why-no-wayland-display = WAYLAND_DISPLAY ist nicht gesetzt
prot-why-cannot-connect = keine Verbindung zu { $a }: { $b }
prot-why-wrong-owner = { $a } gehört der UID { $b }, nicht { $c }
prot-why-wrong-mode = { $a } hat den Modus { $b }, nicht 700
prot-why-not-tmpfs = { $a } liegt nicht auf tmpfs
prot-why-not-directory = { $a } ist kein Verzeichnis

## Names inside "Copied …"
copy-label-name = Name
copy-label-company = Firma
copy-label-address = Adresse
copy-label-ssn = Sozialversicherungsnummer
copy-label-cardholder = Name des Karteninhabers
copy-label-brand = Marke
copy-label-expires = Ablaufdatum
copy-label-fingerprint = Fingerabdruck

## SSH agent and keys
daemon-ssh-already-running = ein anderer SSH-Agent bedient bereits { $path }
daemon-ssh-not-a-socket = { $path } existiert und ist kein Socket
daemon-ssh-cannot-prepare = { $path } kann nicht vorbereitet werden: { $error }
daemon-ssh-pipe-service = Der OpenSSH Authentication Agent von Windows läuft bereits und belegt die SSH-Agent-Pipe. Um den Agent von { -app-name } zu nutzen, führen Sie in einer Administrator-PowerShell aus: { $commands } – und schalten Sie den SSH-Agent dann wieder ein.
daemon-ssh-pipe-other = Ein anderes Programm bedient bereits die SSH-Agent-Pipe von Windows ({ $pipe }). Schließen Sie es und schalten Sie den SSH-Agent dann wieder ein.
os-ssh-key-not-generated = Der SSH-Schlüssel konnte nicht generiert werden: { $error }
ssh-import-not-a-key = die Eingabe ist kein privater Schlüssel
ssh-import-format = nicht unterstütztes Schlüsselformat: { $format }
ssh-import-algorithm = nicht unterstützter Schlüsselalgorithmus: { $algorithm }
ssh-import-passphrase = der Schlüssel ist verschlüsselt, eine Passphrase ist erforderlich
ssh-import-wrong-passphrase = falsche Passphrase
ssh-import-encrypted-pem = verschlüsselte PEM- und PKCS#8-Schlüssel werden nicht unterstützt; entfernen Sie zuerst die Passphrase, zum Beispiel mit { $command }
ssh-import-malformed = fehlerhafter oder nicht unterstützter privater Schlüssel ({ $kind })

## Biometrics and autostart
os-biometrics-account-changed = das aktive Konto hat sich geändert
os-biometrics-bad-account = unerwartete Konto-ID { $id }
os-biometrics-no-data = dieses Konto hat noch keine lokalen Daten; melden Sie sich zuerst an
os-biometrics-not-removed = Die Einrichtung von { $biometric } konnte nicht entfernt werden: { $error }
os-autostart-failed = Der Start bei der Anmeldung konnte nicht geändert werden: { $error }

## Reasons and fixes from the probes and the system
why-bpf-cat-failed = cat ist anderweitig fehlgeschlagen: { $a }
why-cannot-write = { $a } kann nicht geschrieben werden: { $b }
why-bpf-cat-not-run = /bin/cat kann nicht ausgeführt werden: { $a }
why-traced-at-start = Prozess { $a } überwacht Vaultkeeper und könnte dessen Speicher lesen; schließen Sie dieses Programm oder den Debugger und starten Sie Vaultkeeper erneut
why-memory-unconfirmed = Vaultkeeper konnte nicht bestätigen, dass andere Programme seinen Speicher nicht lesen können: { $a }
fix-kernel-omarchy = starten Sie linux-omarchy, linux oder linux-lts (6.13 oder neuer): sudo omarchy kernel set linux-omarchy
fix-kernel-stock = starten Sie den Standardkernel der Distribution (6.13 oder neuer)
fix-kernel = starten Sie einen Kernel ab Version 6.13
fix-runtime-dir = melden Sie sich über einen Sitzungsmanager (logind) an oder führen Sie export XDG_RUNTIME_DIR=/run/user/$(id -u) aus
fix-wayland-ubuntu = melden Sie sich in der Sitzung „Ubuntu“ (Wayland) an
fix-wayland-omarchy = starten Sie Hyprland über UWSM (Standard bei Omarchy)
fix-wayland = melden Sie sich in einer Wayland-Sitzung an; X11 wird nicht unterstützt
fix-bpf-omarchy = In der LSM-Liste des Kernels ({ $a }) fehlt bpf. Ergänzen Sie es per Limine-Drop-in und starten Sie dann den Computer neu:
fix-bpf-ubuntu = In der LSM-Liste des Kernels ({ $a }) fehlt bpf. Fügen Sie lsm={ $b } zu GRUB_CMDLINE_LINUX_DEFAULT in /etc/default/grub hinzu, dann:
fix-bpf-fedora = In der LSM-Liste des Kernels ({ $a }) fehlt bpf. Ergänzen Sie es und starten Sie dann den Computer neu:
fix-bpf-other = In der LSM-Liste des Kernels ({ $a }) fehlt bpf. Ergänzen Sie bpf in der Liste lsm= der Kernel-Befehlszeile Ihres Bootloaders (vorhandene Einträge behalten: lsm={ $b },bpf), starten Sie den Computer neu und führen Sie die Installation erneut aus.
fix-bpf-install-again = Führen Sie dann die Installation erneut aus.
fix-bpf-reboot-install-again = Starten Sie den Computer neu und führen Sie die Installation erneut aus.
why-clipboard-portal-stopped = der Prozess für das Zwischenablage-Portal wurde beendet
why-clipboard-portal-silent = das Zwischenablage-Portal hat nicht geantwortet
why-clipboard-owner-silent = der Besitzer der Zwischenablage hat nicht geantwortet
why-clipboard-refused-recently = die Berechtigung für das Zwischenablage-Portal wurde kürzlich verweigert
why-clipboard-dialog-dismissed = der Berechtigungsdialog für die Zwischenablage wurde geschlossen
why-clipboard-no-portal = kein RemoteDesktop-Portal: { $a }
why-clipboard-portal-old = Version { $a } des RemoteDesktop-Portals unterstützt keine Zwischenablage
why-clipboard-not-granted = die Berechtigung wurde nicht erteilt: { $a }
why-clipboard-no-access = die Sitzung wurde ohne Zugriff auf die Zwischenablage gestartet
why-path-not-text = der Pfad der Programmdatei ist kein UTF-8: { $a }
why-no-config-home = weder XDG_CONFIG_HOME noch HOME ist gesetzt
why-no-executable = die laufende Programmdatei wurde nicht gefunden
why-enroll-not-installed = der BPF-Schutz ist nicht installiert; installieren Sie ihn mit: sudo "$(command -v vaultkeeper)" security install
why-enroll-path = der Pfad der Binärdatei ist kein Text
why-enroll-silent = keine Antwort auf die Registrierungsanfrage
why-enroll-not-authorized = nicht berechtigt für { $a }
why-folder-reparse-point = { $a } ist ein Analysepunkt (Reparse Point)
why-folder-owner = { $a } gehört der UID { $b }, nicht diesem Benutzer
why-folder-owner-windows = { $a } gehört { $b }, nicht dem Benutzer oder den Administratoren
why-folder-foreign-access = { $a } gewährt Zugriff für { $b }
why-folder-symlink = { $a } ist ein symbolischer Link
why-folder-unchecked = { $a } kann nicht geprüft werden: { $b }
why-no-answer-in-time = { $a } hat nicht rechtzeitig geantwortet
why-failed = { $a } ist fehlgeschlagen: { $b }
why-secret-store = Geheimnisspeicher: { $a }
why-keychain = Schlüsselbundfehler: { $a }
why-creds-not-started = systemd-creds kann nicht gestartet werden: { $a }
why-creds-io = E/A-Fehler bei systemd-creds: { $a }
why-creds-too-large = die Daten überschreiten das Limit von { $a } Byte für systemd-creds
why-creds-token-wrapped = das Token ist mit systemd-creds verschlüsselt, das nicht verfügbar ist
why-secret-no-key = für dieses Konto ist kein Schlüssel geladen
why-secret-undecryptable = das gespeicherte Geheimnis kann nicht entschlüsselt werden; melden Sie sich erneut an
why-random-failed = der Zufallszahlengenerator des Betriebssystems ist fehlgeschlagen: { $a }

## A refused start
refusal-heading = { -app-name } startet nicht: Ein erforderlicher Schutz fehlt.
refusal-item = { $name }: { $seen } — { $fix }
refusal-item-no-fix = { $name }: { $seen }
refusal-not-available = nicht verfügbar
refusal-ways = Starten Sie mit { $skip } einmalig trotzdem, oder akzeptieren Sie diese Probleme mit { $accept } für jeden Start.
refusal-bpf-not-enrolled = Dieser { -app-name }-Build ist nicht für den BPF-Schutz registriert, der unbekannte Programme vom Ordner von { -app-name } fernhält.
refusal-bpf-enroll-failed = Die Registrierung ist fehlgeschlagen: { $error }
refusal-bpf-enroll = Registrieren Sie ihn mit:  { $command }
refusal-bpf-enroll-sudo = oder ohne Passwortdialog:  { $command }
refusal-bpf-binary = <Pfad von vaultkeeper>
refusal-bpf-traced = Der BPF-Schutz lehnt dieses { -app-name } ab, obwohl es registriert ist: Es wurde unter einem Debugger, strace oder einem seccomp-Supervisor gestartet. Starten Sie es normal.
refusal-bpf-still-refused = der Ordner wird auch nach der Registrierung noch verweigert
chain-name-kernel = Kernel
chain-name-runtime-dir = Laufzeitverzeichnis
chain-name-wayland = Wayland-Sitzung
chain-name-key-memory = Schlüssel im Arbeitsspeicher

## Feature names in "… is not available"
feature-auto-type = Auto-type
feature-opening-links = Links öffnen
feature-security-key = Sicherheitsschlüssel
feature-security-key-access = Zugriff auf Sicherheitsschlüssel
feature-touch-id = Touch ID
feature-touch-id-enrolment = Einrichtung von Touch ID
feature-windows-hello = Windows Hello

browser-unverified = Nicht verifizierter Browser
copy-no-clipboard = die Zwischenablage ist nicht verfügbar
