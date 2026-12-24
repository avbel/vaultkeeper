## Shared brand terms
-app-name = Vaultkeeper
-server-name = Vaultwarden

## Tray icon and menu
tray-tooltip = { -app-name }
tray-open-vault = Открыть хранилище
tray-quick-search = Быстрый поиск
tray-generator = Генератор паролей
tray-new-send = Новый Send
tray-settings = Настройки
tray-accounts = Аккаунты
tray-unlock = Разблокировать
tray-lock = Заблокировать
tray-sync-now = Синхронизировать
tray-sync-now-last = Синхронизировать (последняя: { $time })
tray-sync-now-failed = Синхронизировать (ошибка: { $error })
tray-syncing = Синхронизация…
tray-quit = Выйти
tray-restart-by-hand = Закройте и запустите { -app-name } снова, чтобы завершить обновление
tray-reconnect-by-hand = Закройте и запустите { -app-name } снова, чтобы подключиться
tray-restart-to-finish-update = Перезапустить для завершения обновления
tray-restart-to-reconnect = Перезапустить { -app-name } для подключения
tray-forget-ssh = { $count ->
    [one] Забыть разрешение SSH ({ $count } ключ)
    [few] Забыть разрешения SSH ({ $count } ключа)
   *[many] Забыть разрешения SSH ({ $count } ключей)
}
tray-update-check = Проверить обновления…
tray-update-checking = Проверка обновлений…
tray-update-up-to-date = { -app-name }: последняя версия
tray-update-downloading = Загрузка { -app-name } { $version }…
tray-update-ready = Установить { -app-name } { $version } и перезапустить
tray-update-manual = Скачать { -app-name } { $version }…
tray-update-failed = Ошибка обновления — повторить
