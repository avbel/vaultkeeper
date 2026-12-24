## Shared brand terms
-app-name = Vaultkeeper
-server-name = Vaultwarden

## Tray icon and menu
tray-tooltip = { -app-name }
tray-open-vault = Ouvrir le coffre
tray-quick-search = Recherche rapide
tray-generator = Générateur de mots de passe
tray-new-send = Nouveau Send
tray-settings = Réglages
tray-accounts = Comptes
tray-unlock = Déverrouiller
tray-lock = Verrouiller
tray-sync-now = Synchroniser
tray-sync-now-last = Synchroniser (dernière : { $time })
tray-sync-now-failed = Synchroniser (échec : { $error })
tray-syncing = Synchronisation…
tray-quit = Quitter
tray-restart-by-hand = Quittez et relancez { -app-name } pour finir la mise à jour
tray-reconnect-by-hand = Quittez et relancez { -app-name } pour vous reconnecter
tray-restart-to-finish-update = Redémarrer pour finir la mise à jour
tray-restart-to-reconnect = Redémarrer { -app-name } pour se reconnecter
tray-forget-ssh = { $count ->
    [one] Oublier l'accord SSH ({ $count } clé)
   *[other] Oublier les accords SSH ({ $count } clés)
}
tray-update-check = Rechercher des mises à jour…
tray-update-checking = Recherche de mises à jour…
tray-update-up-to-date = { -app-name } est à jour
tray-update-downloading = Téléchargement de { -app-name } { $version }…
tray-update-ready = Installer { -app-name } { $version } et redémarrer
tray-update-manual = Télécharger { -app-name } { $version }…
tray-update-failed = Échec de la mise à jour – Réessayer
