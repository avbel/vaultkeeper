## Shared brand terms
-app-name = Vaultkeeper
-server-name = Vaultwarden

## Tray icon and menu
tray-tooltip = { -app-name }
tray-open-vault = Open vault
tray-quick-search = Quick search
tray-generator = Password Generator
tray-new-send = New Send
tray-settings = Settings
tray-accounts = Accounts
tray-unlock = Unlock
tray-lock = Lock
tray-sync-now = Sync now
tray-sync-now-last = Sync now (last synced { $time })
tray-sync-now-failed = Sync now (failed: { $error })
tray-syncing = Syncing…
tray-quit = Quit
tray-restart-by-hand = Quit and start { -app-name } again to finish the update
tray-reconnect-by-hand = Quit and start { -app-name } again to reconnect
tray-restart-to-finish-update = Restart to finish the update
tray-restart-to-reconnect = Restart { -app-name } to reconnect
tray-forget-ssh = { $count ->
    [one] Forget SSH approval (1 key)
   *[other] Forget SSH approvals ({ $count } keys)
}
tray-update-check = Check for Updates…
tray-update-checking = Checking for Updates…
tray-update-up-to-date = { -app-name } Is Up to Date
tray-update-downloading = Downloading { -app-name } { $version }…
tray-update-ready = Install { -app-name } { $version } and Restart
tray-update-manual = Download { -app-name } { $version }…
tray-update-failed = Update Failed – Try Again
