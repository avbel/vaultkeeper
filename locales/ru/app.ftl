## Desktop application strings (Russian)
## Strings are organized by feature area. Brand names use terms defined in tray.ftl (-app-name, -server-name).

## Common actions and labels
common-cancel = Отмена
common-confirm = Подтвердить
common-confirm-password = Подтвердите пароль
common-master-password = Мастер-пароль
common-deny = Отклонить
common-approve = Одобрить
common-quit = Выйти
common-copy = Копировать
common-esc = Esc
common-return = Enter
common-fingerprint = ОТПЕЧАТОК
common-fingerprint-phrase = Фраза отпечатка
common-fingerprint-phrase-header = ФРАЗА ОТПЕЧАТКА
common-request = Запрос

## Browser pair prompt
browser-pair-window-title = Подключение браузера
browser-pair-title = Подключить { $browser }?
browser-pair-body = Расширение { -app-name } ({ $browser }) хочет подключиться. Проверьте, что этот код совпадает с кодом в расширении:
browser-pair-deny-tooltip = Отказать в подключении
browser-pair-approve-tooltip = Разрешить этот браузер
browser-pair-approve = Подключить

## Browser picker prompt
browser-picker-fill-card = Заполнить карту
browser-picker-fill-login = Заполнить логин
browser-picker-insecure-http = Без шифрования (http)
browser-picker-cancel-tooltip = Не заполнять
browser-picker-fill-anyway-tooltip = Заполнить несмотря на риск
browser-picker-fill-anyway = Всё равно заполнить
browser-picker-confirm-password-tooltip = Подтвердить мастер-пароль
browser-picker-search-cards = Поиск карт
browser-picker-search-vault = Поиск в хранилище
browser-picker-no-matches = Ничего не найдено
browser-picker-no-cards = Нет сохранённых карт
browser-picker-no-login-for-host = Нет логинов для { $host }
browser-picker-add-card-hint = Добавьте карту в { -app-name }
browser-picker-type-to-search = Введите текст для поиска
browser-picker-other-site = другой сайт
browser-picker-return-biometric = Enter · затем { $biometric }
browser-picker-return-fill = Enter · заполнить

## Browser save / passkey prompt
browser-save-window-title = Сохранить логин
browser-save-title-passkey-save = Сохранить passkey?
browser-save-title-passkey-sign-in = Войти с помощью passkey?
browser-save-title-address = Добавить этот адрес?
browser-save-title-update = Обновить пароль?
browser-save-title-save-password = Сохранить пароль?
browser-save-title-new-login = Сохранить новый логин?
browser-save-title-login = Сохранить логин?
browser-save-password-step-hint = Введите мастер-пароль, чтобы продолжить.
browser-save-account-on-site = Аккаунт на сайте
browser-save-username-from-page = Имя пользователя со страницы
browser-save-no-username = На странице нет имени пользователя
browser-save-updating = Обновление
browser-save-generated = Пароль создан в { -app-name }
browser-save-add-host-to = Добавить { $host } в
browser-save-so-it-matches = чтобы запись подошла в следующий раз.
browser-save-label-save-in = Сохранить в
browser-save-label-passkey = Passkey
browser-save-label-login-to-update = Логин для обновления
browser-save-click-to-answer = Нажмите, чтобы ответить
browser-save-cancel-tooltip = Оставить браузеру
browser-save-never-tooltip = Никогда не предлагать для этого сайта
browser-save-never = Не для этого сайта
browser-save-not-now-tooltip = Пропустить в этот раз
browser-save-not-now = Не сейчас
browser-save-sign-in-tooltip = Войти с passkey
browser-save-add-tooltip = Добавить в хранилище
browser-save-update-tooltip = Обновить сохранённый логин
browser-save-save-tooltip = Сохранить в хранилище
browser-save-sign-in = Войти
browser-save-add = Добавить
browser-save-update = Обновить
browser-save-save = Сохранить

## SSH sign prompt
ssh-window-title = Запрос подписи SSH
ssh-request-body = { $process } хочет использовать { $key }
ssh-request-body-purpose = { $process } хочет использовать { $key } ({ $purpose })
ssh-remember-label = Больше не спрашивать для этого ключа
ssh-ask-every-time = Всегда спрашивать
ssh-deny-tooltip = Отказать в подписи
ssh-approve-tooltip = Разрешить подпись
ssh-approve-with-biometric = Одобрить через { $biometric }
ssh-denies-in = Автоотказ через { $seconds } с

## Login request prompt
login-request-window-title = Запрос на вход
login-request-title = Это вы пытаетесь войти?
login-request-body = { $device } запрашивает вход в { $email }.
login-request-body-ip = { $device } запрашивает вход в { $email } с { $ip }.
login-request-body-created = { $device } запрашивает вход в { $email } ({ $created }).
login-request-body-ip-created = { $device } запрашивает вход в { $email } с { $ip } ({ $created }).
login-request-confirm-hint = Подтверждайте, только если устройство показывает ту же фразу. Подтверждение даст ему доступ к вашему хранилищу.
login-request-waiting = { $count ->
    [one] Ещё { $count } запрос после этого
    [few] Ещё { $count } запроса после этого
   *[many] Ещё { $count } запросов после этого
}
login-request-deny-tooltip = Отклонить вход
login-request-deny-label = Отклонить вход
login-request-approve-tooltip = Одобрить вход
login-request-approve = Подтвердить вход

## Startup refusal window
refusal-window-title = { -app-name } не запустился
refusal-start-anyway-tooltip = Запустить несмотря на риск
refusal-start-anyway = Всё равно запустить (не рекомендуется)
refusal-quit-tooltip = Выйти из { -app-name }

## Shared UI controls & accessibility
common-show = Показать
common-hide = Скрыть
common-show-field = Показать: { $label }
common-reveal-field = Показать: { $label }
common-hide-field = Скрыть: { $label }
common-close = Закрыть
common-yes = Да
common-no = Нет
common-delete = Удалить
common-delete-question = Удалить?
common-remove = Убрать
common-reject = Отклонить
common-restore = Восстановить
common-back = Назад
common-none = Нет
common-email = Эл. почта
common-pin = PIN
common-password = Пароль
common-code = Код
common-settings = Настройки
common-lock = Заблокировать
common-unlock = Разблокировать
common-log-out = Выйти
common-log-in = Войти
common-accounts = Аккаунты
common-empty-state = Пусто
common-copy-totp = Копировать TOTP
common-copy-totp-code = Копировать код TOTP
common-copy-value = Копировать: { $value }
shortcut-press-prompt = Нажмите сочетание…
shortcut-hint-clearable = Щёлкните и нажмите сочетание. Delete удаляет его
shortcut-hint = Щёлкните и нажмите сочетание

## Security issues badge
security-badge-label = Проблемы безопасности пропущены
security-badge-accessible = Запущено с пропущенными проблемами безопасности

## Account switcher
accounts-add = Добавить аккаунт
accounts-logout-question = Выйти из { $email }? Локальные данные этого аккаунта будут удалены.
accounts-logout-tooltip = Выйти из этого аккаунта
accounts-logout-confirm = Подтвердить выход
accounts-logout-cancel-tooltip = Остаться в аккаунте
accounts-logout-cancel = Отменить выход
accounts-email-at-host = { $email } @ { $host }

## Lock & login windows
auth-lock-window-title = { -app-name } — заблокировано
auth-vault-locked = Хранилище заблокировано
auth-unlock-with-biometric = Разблокировать через { $biometric }
auth-waiting-for-biometric = Ожидание { $biometric }…
auth-or-enter-pin = или введите PIN
auth-or-enter-master-password = или введите мастер-пароль
auth-use-master-password-instead = Ввести мастер-пароль
auth-get-hint = Получить подсказку к паролю
auth-info-label = Сообщение
auth-unlock-with-pin = Разблокировать по PIN
auth-unlock-error = Ошибка разблокировки
auth-unlock-with-master-tooltip = Разблокировать мастер-паролем
auth-unlocking = Разблокировка…
auth-settings-shortcut = Настройки  { $mod },
auth-login-window-title = { -app-name } — вход
auth-step-two-step = Двухэтапный вход
auth-step-login-with-device = Вход через устройство
auth-step-verify-device = Подтвердите устройство
auth-server-url = URL сервера
auth-server-placeholder = https://vault.example.com
auth-saved-servers = Сохранённые серверы
auth-server-error = Ошибка сервера
auth-server-warning = Предупреждение сервера
auth-server-status = Состояние сервера
auth-email-placeholder = you@example.com
auth-two-step-provider = Способ второго этапа
auth-two-step-hint = Подсказка второго этапа
auth-open-duo = Открыть Duo в браузере
auth-duo-placeholder = Адрес последней страницы Duo
auth-duo-label = Адрес страницы Duo
auth-verification-code = Код подтверждения
auth-security-key-status = Состояние ключа безопасности
auth-security-key-pin = PIN ключа безопасности
auth-use-bluetooth-key = Ключ Bluetooth
auth-send-email-code = Отправить код на почту
auth-remember-device = Запомнить это устройство
auth-new-device-hint = Мы отправили код на почту, чтобы подтвердить это новое устройство.
auth-device-verification-code = Код подтверждения устройства
auth-device-login-hint = Одобрите запрос на устройстве, где вы уже вошли: в веб-хранилище, мобильном или другом настольном приложении. Одобряйте, только если там показана эта фраза:
auth-waiting-approval = Ожидание одобрения…
auth-login-error = Ошибка входа
auth-continue = Продолжить
auth-working = Подождите…
auth-waiting-for-key = Ожидание ключа…
auth-use-security-key = Ключ безопасности
auth-back-tooltip = Назад
auth-cancel-signin-tooltip = Отменить вход

## Quick search panel
quick-window-title = Быстрый поиск { -app-name }
quick-search-label = Быстрый поиск
quick-use-master-password = Ввести мастер-пароль
quick-use-pin = Ввести PIN
quick-enter-pin-to-search = Введите PIN для поиска
quick-enter-master-to-search = Введите мастер-пароль для поиска
quick-hint-user = имя
quick-hint-username = имя
quick-hint-password = пароль
quick-hint-totp = TOTP
quick-hint-type = ввод
quick-hint-auto-type = автоввод
quick-hint-open = открыть
quick-hint-edit = изменить

## Auto-type row button
row-auto-type-label = Автоввод
row-auto-type-desc = Вводит имя пользователя, Tab и пароль
row-auto-type-tooltip = Автоввод логина

## Password generator
generator-title = Генератор паролей
generator-close-label = Закрыть генератор
generator-type-label = Тип генератора
generator-type-password = Пароль
generator-type-passphrase = Парольная фраза
generator-value-label = Созданное значение
generator-copy-value-label = Копировать созданное значение
generator-regenerate = Создать заново
generator-use-tooltip = Вставить этот пароль
generator-use-button = Использовать пароль
generator-length = Длина
generator-min-numbers = Минимум цифр
generator-min-special = Минимум спецсимволов
generator-num-words = Число слов
generator-separator = Разделитель
generator-capitalize = С заглавной
generator-include-number = Добавить цифру
generator-avoid-ambiguous = Без похожих символов
generator-unsaved-header = Несохранённые пароли с сайтов
generator-copy-password-tooltip = Копировать пароль
generator-copy-password-for = Копировать пароль для { $host }
generator-save-as-login-tooltip = Сохранить как новый логин
generator-save-as-login = Сохранить логин
generator-save-as-login-for = Сохранить как логин для { $host }
generator-remove-history-tooltip = Удалить из истории
generator-remove-password-for = Удалить пароль для { $host }

## Folder namer
folder-namer-offline = Нет сети: для изменений нужен сервер
folder-namer-exists = Папка есть: записи попадут в { $existing }
folder-namer-placeholder = Папка или Родитель/Вложенная
folder-namer-label = Имя новой папки
folder-namer-status = Состояние имени папки
folder-namer-cancel-label = Отменить создание папки
folder-namer-move-tooltip = Переместить в папку
folder-namer-create-tooltip = Создать папку и переместить
folder-namer-move = Переместить
folder-namer-create-and-move = Создать и переместить
folder-namer-move-to = Переместить в { $existing }

## Item list bar
list-bar-move-tooltip = Переместить в папку
list-bar-move = В папку
list-bar-move-selected-label = Переместить выбранные записи в папку
list-bar-new-folder = Новая папка…
list-bar-item-count = { $count ->
    [one] { $count } запись
    [few] { $count } записи
   *[many] { $count } записей
}
list-bar-trash-count = { $count ->
    [one] { $count } запись в корзине
    [few] { $count } записи в корзине
   *[many] { $count } записей в корзине
}
list-bar-select-tooltip = Выбрать несколько записей
list-bar-select = Выбрать
list-bar-select-label = Выбрать записи
list-bar-empty-trash-tooltip = Удалить всё из корзины навсегда
list-bar-empty-trash = Очистить корзину
list-bar-confirm-empty-trash = { $count ->
    [one] Удалить { $count } запись навсегда? Это нельзя отменить
    [few] Удалить { $count } записи навсегда? Это нельзя отменить
   *[many] Удалить { $count } записей навсегда? Это нельзя отменить
}
list-bar-confirm-empty-trash-label = Подтвердить очистку корзины
list-bar-cancel-empty-trash-label = Отменить очистку корзины
list-bar-select-all = Выбрать все
list-bar-deselect-all = Снять выбор
list-bar-selected = Выбрано: { $count }
list-bar-selected-hidden = Выбрано: { $count } (скрыто: { $hidden })
list-bar-selection-label = Выбор
list-bar-leave-select-mode = Выйти из режима выбора
list-bar-archive-tooltip = Архивировать выбранное
list-bar-archive = В архив
list-bar-archive-label = Архивировать выбранные записи
list-bar-unarchive-tooltip = Вернуть выбранное из архива
list-bar-unarchive = Из архива
list-bar-unarchive-label = Вернуть выбранные записи из архива
list-bar-trash-tooltip = Выбранное в корзину
list-bar-trash-label = Переместить выбранные записи в корзину
list-bar-restore-tooltip = Восстановить выбранное
list-bar-restore-label = Восстановить выбранные записи
list-bar-delete-perm-tooltip = Удалить выбранное навсегда
list-bar-delete-perm = Удалить навсегда
list-bar-delete-perm-label = Удалить выбранные записи навсегда
list-bar-confirm-move-trash = Переместить { $items } в корзину?
list-bar-confirm-delete-perm = Удалить { $items } навсегда? Это нельзя отменить
list-bar-confirm-move-trash-label = Подтвердить перемещение в корзину
list-bar-cancel-move-trash-label = Отменить перемещение в корзину
list-bar-confirm-delete-perm-label = Подтвердить удаление навсегда
list-bar-cancel-delete-perm-label = Отменить удаление навсегда
list-bar-purpose-move = Создать папку и переместить { $items }
list-bar-one-item-hidden = 1 запись (не показано: { $hidden })
list-bar-many-items-hidden = Записей: { $count } (не показано: { $hidden })

## System protection (Settings — Security)
security-protection-intro = Что использует { -app-name } на этом компьютере, чтобы защитить хранилище от других программ.
security-protection-summary-label = Системная защита: { $summary }
security-recheck-tooltip = Проверить снова
security-checking = Проверка…
security-checking-label = Проверка
security-recheck = Проверить
security-copy-report-tooltip = Копировать отчёт
security-copy-details = Копировать детали
security-open-help-tooltip = Открыть справку
security-learn-more = Подробнее
security-accepted-issues-header = ПРИНЯТЫЕ ПРОБЛЕМЫ
security-accepted-next-start = Вступит в силу при следующем запуске
security-forget-tooltip = Убрать эту проблему
security-forget = Забыть
security-forget-issue = Забыть: { $name }
security-row-action-label = { $action } { $title }

## Inline confirm accessible labels (used across panes)
confirm-delete-label = Подтвердить удаление
cancel-delete-label = Отменить удаление
confirm-delete-folder-label = Подтвердить удаление папки
cancel-delete-folder-label = Отменить удаление папки
confirm-delete-attachment-label = Подтвердить удаление { $name }
cancel-delete-attachment-label = Отменить удаление { $name }
confirm-restore-history-label = Подтвердить восстановление пароля, действовавшего до { $date }
cancel-restore-history-label = Отменить восстановление пароля, действовавшего до { $date }
confirm-delete-send-label = Подтвердить удаление Send
cancel-delete-send-label = Отменить удаление Send
confirm-remove-password-label = Подтвердить удаление пароля
cancel-remove-password-label = Отменить удаление пароля
confirm-removal-label = Подтвердить удаление
cancel-removal-label = Отменить удаление
confirm-rejection-label = Подтвердить отклонение
cancel-rejection-label = Отменить отклонение

## Settings window & Generator window
settings-window-title = { -app-name } — настройки
settings-generator-window-title = { -app-name } — генератор паролей
settings-sections-label = Разделы настроек
settings-tab-general = Общие
settings-tab-appearance = Вид
settings-tab-security = Защита
settings-tab-browsers = Браузеры
settings-tab-shortcuts = Клавиши
settings-tab-backup = Резервные копии
settings-tab-ssh-cli = SSH и CLI
settings-error-label = Ошибка настроек
settings-auto-update-default-desc = Ежедневно проверяет GitHub и устанавливает, когда хранилище заблокировано
settings-quick-unlock-pin = PIN
settings-quick-unlock-biometric-or-pin = { $biometric } или PIN

## Settings — General
settings-general-account = АККАУНТ
settings-general-server = Сервер
settings-general-server-software = ПО сервера
settings-general-encryption = Шифрование
settings-general-upgrade = Обновить
settings-general-upgrading = Обновление…
settings-general-upgrade-label = Перейти на новое шифрование
settings-general-upgrade-tooltip = Перевести аккаунт на новое шифрование Bitwarden (V2)
settings-general-upgrade-explain = Аккаунт перейдёт на новое шифрование Bitwarden (V2), как в официальных приложениях. Записи, папки, Send и вложения не изменятся, а разблокировка по PIN, Touch ID и Windows Hello продолжит работать. После этого выйдите из аккаунта и войдите снова во всех других приложениях и расширениях браузера, где он используется: до этого они будут показывать ошибки шифрования и не смогут синхронизироваться. Введите мастер-пароль, чтобы продолжить.
settings-general-upgrade-error-label = Ошибка перехода
settings-general-upgraded = Аккаунт теперь использует новое шифрование
settings-general-upgraded-relogin = Аккаунт теперь использует новое шифрование. Выйдите из него и войдите снова во всех других приложениях и расширениях браузера, где он используется: до этого они будут показывать ошибки шифрования и не смогут синхронизироваться.
account-encryption-v1 = V1
account-encryption-v2 = V2
account-encryption-v2-security = V2 (версия защиты { $version })
settings-general-startup = ЗАПУСК
settings-general-start-at-login = Запускать при входе
settings-general-auto-update = Автообновление
settings-general-updates = Обновления
settings-general-ask-unlock = Разблокировка при запуске
settings-general-about = О ПРОГРАММЕ
settings-general-app-version = Версия { -app-name }
settings-general-website = Сайт

## Settings — Appearance
settings-appearance-language = Язык
settings-appearance-language-system = Системный (по умолчанию)
settings-appearance-language-machine = Этот язык переведён машиной. Сообщайте об ошибках на GitHub.
settings-appearance-language-report = Сообщить об ошибке
settings-appearance-theme = Тема
settings-appearance-theme-system = Системная
settings-appearance-theme-light = Светлая
settings-appearance-theme-dark = Тёмная
settings-appearance-tray-icon-default = Значок в строке меню
settings-appearance-tray-auto = Авто
settings-appearance-tray-white = Белый
settings-appearance-tray-black = Чёрный
settings-appearance-tray-blue = Синий
settings-appearance-text-size = Размер текста
settings-appearance-size-default = Обычный
settings-appearance-size-large = Крупный
settings-appearance-size-larger = Крупнее
settings-appearance-site-icons = Значки сайтов
settings-appearance-site-icons-desc = Загружаются через ваш сервер: он узнаёт ваши сайты и может передать их своему сервису значков
settings-appearance-shortcuts = Показывать сочетания клавиш
settings-appearance-shortcuts-desc = Подсказки у кнопок и в полях; сочетания работают в любом случае

## Settings — Security
settings-security-locking = БЛОКИРОВКА
settings-security-lock-after = Блокировать через
settings-security-logout-on-timeout = Выходить вместо блокировки
settings-security-logout-on-timeout-desc = Когда время истечёт, даже если хранилище уже было заблокировано, аккаунт удаляется с этого компьютера. Чтобы войти снова, понадобятся сервер, мастер-пароль и код двухэтапного входа, если он включён.
settings-security-lock-on-sleep = Блокировать при сне или блокировке экрана
settings-security-clear-clipboard = Очищать буфер обмена
settings-security-hide-capture = Скрывать { -app-name } на снимках и при показе экрана
settings-security-hide-capture-desc = Windows показывает окна чёрными на снимках и не передаёт их в Recall
settings-security-unlock = РАЗБЛОКИРОВКА
settings-security-require-master = Мастер-пароль при запуске приложения
settings-security-require-master-desc = Выкл.: после перезапуска достаточно { $method }
settings-security-biometric-enrolled = { $biometric }: настроено
settings-security-biometric-unavailable = { $biometric }: недоступно
settings-security-enrol-tooltip = Настроить { $biometric }
settings-security-enrol = Включить
settings-security-enrol-label = Включить { $biometric }
settings-security-remove-biometric-tooltip = Выключить { $biometric }
settings-security-remove-biometric-label = Убрать { $biometric }
settings-security-biometric-right-away = Сразу разблокировать через { $biometric }
settings-security-biometric-right-away-desc = Пропускает экран блокировки; он откроется при отмене { $biometric }
settings-security-biometric-enrol-hint = Включите { $biometric }, чтобы использовать это
settings-security-pin-on = Разблокировка по PIN включена
settings-security-pin-change-tooltip = Изменить PIN
settings-security-pin-set-tooltip = Разблокировка по PIN
settings-security-pin-change = Изменить PIN
settings-security-pin-set = Задать PIN
settings-security-pin-remove-tooltip = Выключить разблокировку по PIN
settings-security-pin-remove-label = Убрать PIN
settings-security-new-pin-placeholder = Новый PIN (от 4 символов)
settings-security-new-pin-label = Новый PIN
settings-security-repeat-pin-placeholder = Повторите PIN
settings-security-repeat-pin-label = Повтор PIN
settings-security-pin-error-label = Ошибка PIN
settings-security-save-pin = Сохранить PIN
settings-security-pin-note = PIN разблокирует только этот компьютер. После пяти неверных PIN он отключается, пока вы не зададите новый. Если включено «Мастер-пароль при запуске приложения», первая разблокировка после запуска всё равно требует мастер-пароль.
password-change-tooltip = Сменить пароль, с которым вы входите
password-change-explain = На других устройствах и в расширениях браузера произойдёт выход, и там понадобится новый пароль. Разблокировка по PIN, Touch ID и Windows Hello на этом компьютере продолжит работать. Подсказка заменит ту, что на сервере; пустая удалит её. Забытый мастер-пароль восстановить не может никто.
password-change-current = Текущий мастер-пароль
password-change-hint = Подсказка к паролю (необязательно)
password-change-error-label = Ошибка мастер-пароля
password-change-changing = Меняем…
password-change-done = Мастер-пароль изменён
password-change-log-in = Мастер-пароль изменён. Завершите вход с ним, чтобы продолжить
password-change-same = Новый мастер-пароль совпадает с текущим
password-change-hint-is-password = Подсказка не должна быть самим паролем
password-change-hint-too-long = В подсказке может быть не более 50 символов
settings-security-breach-checks = ПРОВЕРКА УТЕЧЕК
settings-security-check-exposed = Проверять пароли по известным утечкам
settings-security-check-exposed-desc = Отчёт «Утёкшие» отправляет первые 5 символов хеша SHA-1 каждого пароля на api.pwnedpasswords.com; сам пароль — никогда
settings-security-check-sites = Проверять мои сайты по известным утечкам
settings-security-check-sites-desc = Отчёт «Взломанные» скачивает открытый список взломанных сайтов с haveibeenpwned.com и сверяет его на этом компьютере; из хранилища ничего не отправляется
settings-security-system-protection = СИСТЕМНАЯ ЗАЩИТА

## Settings — Shortcuts
settings-shortcuts-note-label = Примечание: { $label }
settings-shortcuts-quick-panel = Quick Panel
settings-shortcuts-generator = Генератор паролей
settings-shortcuts-new-send = Новый Send
settings-shortcuts-open-system-tooltip = Открыть системные сочетания
settings-shortcuts-change-system = Изменить в настройках системы…
settings-shortcuts-binding-lines-label = Строки сочетаний
settings-shortcuts-copy-bindings-tooltip = Копировать сочетания
settings-shortcuts-copy-bindings-label = Копировать строки сочетаний

## Settings — Browsers
settings-browsers-integration = Интеграция с браузерами
settings-browsers-detected-header = НАЙДЕННЫЕ БРАУЗЕРЫ
settings-browsers-extension-notice = Каждому браузеру нужно и расширение { -app-name }: из Chrome Web Store (Chrome, Edge и другие браузеры на Chromium), из Firefox Add-ons (Firefox и браузеры на его основе: LibreWolf, Waterfox, Zen, Floorp, IceCat) или со страницы выпусков GitHub (github.com/avbel/vaultkeeper/releases).
settings-browsers-extension-notice-label = О расширении
settings-browsers-none-found = Поддерживаемые браузеры не найдены
settings-browsers-use-with = Использовать с { $name }
settings-browsers-allow-unverified = Разрешить непроверенные браузеры
settings-browsers-allow-unverified-desc = Для браузеров на Chromium, чьё приложение { -app-name } не может проверить: портативных или собранных вручную. Не включайте, если такой браузер вам не нужен.
settings-browsers-unverified-warning = Слабая защита: любая программа под вашей учётной записью может выдать себя за браузер и запросить подключение. Одобряйте только браузер, который вы сами только что настроили. Непроверенные браузеры всегда показывают выбор и никогда не заполняют сами.
settings-browsers-warning-label = Внимание
settings-browsers-filling-header = ЗАПОЛНЕНИЕ
settings-browsers-require-biometric = Требовать { $biometric } для заполнения
settings-browsers-save-prompts = Предлагать сохранять логины
settings-browsers-copy-totp = Копировать код TOTP после заполнения
settings-browsers-fill-single = Заполнять сразу, если подходит один логин
settings-browsers-fill-single-desc = Пропускает выбор, если к сайту, где вы уже выбирали логин в этом браузере, подходит один сохранённый. { $biometric } по-прежнему действует.
settings-browsers-autofill = Заполнять запомненные логины при открытии страницы
settings-browsers-autofill-desc = Заполняет ранее выбранный логин при загрузке страницы, только когда хранилище разблокировано и { $biometric } выключен. Скрипты страницы могут его прочитать.
settings-browsers-passkeys = Сохранять и использовать passkey
settings-browsers-passkeys-desc = Сайты создают passkey в хранилище и входят с ними после { $biometric } или, если его нет, мастер-пароля. Выкл.: отвечают passkey браузера.
settings-browsers-match-by = Сопоставление сайтов
settings-browsers-match-domain = Домен
settings-browsers-match-exact = Точный хост
settings-browsers-paired-header = ПОДКЛЮЧЁННЫЕ БРАУЗЕРЫ
settings-browsers-none-paired = Браузеры ещё не подключены
settings-browsers-last-use-label = { $name }: последнее использование
settings-browsers-fingerprint-label = { $name }: отпечаток
settings-browsers-unpair-tooltip = Отключить этот браузер
settings-browsers-remove-label = Убрать { $name }

## Settings — Backup
settings-backup-password-error-label = Ошибка пароля копии
settings-backup-password-placeholder = Пароль копии
settings-backup-repeat-placeholder = Повторите пароль копии
settings-backup-repeat-label = Повтор пароля копии
settings-backup-remove-password-tooltip = Убрать пароль копии
settings-backup-remove-password = Убрать пароль
settings-backup-discard-tooltip = Отменить изменения
settings-backup-save-password-tooltip = Сохранить пароль копии
settings-backup-save-password = Сохранить пароль
settings-backup-export-master-label = Мастер-пароль для экспорта
settings-backup-export-password-placeholder = Пароль файла экспорта
settings-backup-export-password-label = Пароль файла экспорта
settings-backup-export-repeat-placeholder = Повторите пароль экспорта
settings-backup-export-repeat-label = Повтор пароля файла экспорта
settings-backup-export-error-label = Ошибка экспорта
settings-backup-export-cancel-tooltip = Отменить экспорт
settings-backup-export-pick-tooltip = Выбрать папку и экспортировать
settings-backup-export-pick = Выбрать папку…
settings-backup-restore-protected = { $file } защищён паролем
settings-backup-restore-password-label = Пароль файла
settings-backup-restore-error-label = Ошибка восстановления
settings-backup-restore-cancel-tooltip = Отменить восстановление
settings-backup-restore-cancel-label = Отменить восстановление
settings-backup-restore-selected-tooltip = Открыть файл и добавить его записи
settings-backup-auto = Автоматические резервные копии
settings-backup-auto-desc = Пока хранилище разблокировано: файл Bitwarden JSON с паролем и zip с вложениями в выбранной вами папке
settings-backup-folder = Папка
settings-backup-none-chosen = Не выбрана
settings-backup-folder-label = Папка копий
settings-backup-choose-tooltip = Выбрать папку копий
settings-backup-choose = Выбрать…
settings-backup-choose-label = Выбрать папку для копий
settings-backup-frequency = Как часто
settings-backup-daily = Каждый день
settings-backup-weekly = Каждую неделю
settings-backup-keep = Хранить копий
settings-backup-password-set = Пароль копии задан
settings-backup-change-tooltip = Изменить пароль копии
settings-backup-encrypt-tooltip = Шифровать копии
settings-backup-change = Изменить
settings-backup-change-label = Изменить пароль копии
settings-backup-set-password = Задать пароль
settings-backup-set-label = Задать пароль копии
settings-backup-password-note = Bitwarden и { -server-name } запрашивают этот пароль при импорте копии. Восстановить его никто не сможет: если вы его забудете, копии не открыть.
settings-backup-status-label = Состояние копий
settings-backup-run-now-tooltip = Создать копию сейчас
settings-backup-run-now = Создать копию
settings-backup-export-once = Разовый экспорт
settings-backup-export-tooltip = Экспорт хранилища в файл
settings-backup-export-button = Экспорт…
settings-backup-restore-row = Восстановить или импортировать
settings-backup-restore-button = Выбрать файл…
settings-backup-restore-choose-label = Выбрать файл для восстановления или импорта
settings-backup-restore-note = Добавляет то, чего нет в этом хранилище: из экспорта Bitwarden (.json или .zip), копии { -app-name } (.json и zip с вложениями рядом), базы KeePass (.kdbx) с паролем или экспорта CSV из браузера или другого менеджера паролей. Записи, которые уже есть, не меняются. Затем удалите файл CSV: пароли в нём не зашифрованы.

## Settings — SSH & CLI
settings-ssh-header = АГЕНТ SSH
settings-ssh-agent = Агент SSH
settings-ssh-error-label = Ошибка агента SSH
settings-ssh-pipe = Канал
settings-ssh-socket = Сокет
settings-ssh-copy-socket = Копировать путь сокета
settings-ssh-config-hint = Чтобы использовать, добавьте в ~/.ssh/config:
settings-ssh-config-lines-label = Строки конфигурации SSH
settings-ssh-copy-config-tooltip = Копировать конфигурацию SSH
settings-ssh-copy-config-label = Копировать строки конфигурации SSH
settings-ssh-approval = SSH требует одобрения
settings-ssh-approval-always = Всегда
settings-ssh-approval-remember = Можно запомнить
settings-ssh-approval-remember-desc = В каждом запросе есть «Больше не спрашивать для этого ключа» на несколько минут или до блокировки. Запомненные разрешения сбрасываются при блокировке хранилища и действуют не более 1 часа, если оно само не блокируется. Ключ, одобренный для локальных запросов, всё равно спрашивает для пересылаемых.
settings-ssh-approval-always-desc = Каждый запрос подписи требует одобрения.
settings-ssh-approval-label = Одобрение SSH
settings-ssh-remembered-header = ЗАПОМНЕННЫЕ КЛЮЧИ
settings-ssh-forget-all-tooltip = Снова спрашивать для всех ключей
settings-ssh-forget-all = Забыть все
settings-ssh-forget-all-label = Забыть все запомненные разрешения SSH
settings-ssh-none-remembered = Нет запомненных ключей. Выберите срок в запросе SSH, чтобы не одобрять повторно.
settings-ssh-remembered-label = { $name }: запомнен
settings-ssh-forget-key-tooltip = Снова спрашивать для этого ключа
settings-ssh-forget-key-label = Забыть разрешение для { $name }
settings-ssh-require-biometric = SSH требует { $biometric }
settings-ssh-exceptions-biometric = Ключи SSH с отметкой «Без одобрения» в форме изменения подписывают без запроса и без { $biometric }.
settings-ssh-exceptions-plain = Ключи SSH с отметкой «Без одобрения» в форме изменения подписывают без запроса.
settings-ssh-exceptions-label = Исключения из одобрения SSH
settings-cli-header = ДОСТУП CLI
settings-cli-enable = Включить доступ CLI
settings-cli-enable-desc = Если включено, команды CLI могут читать логины с отметкой «Разрешить доступ CLI». При необходимости { -app-name } попросит разблокировать хранилище.
settings-cli-sends = Разрешить CLI создавать Send
settings-cli-sends-desc = vaultkeeper send --send-immediately создаёт Send и копирует ссылку без окна. Тогда любая программа под вашей учётной записью сможет публиковать текст через ваш аккаунт.
settings-cli-note = Кроме создания Send, доступ CLI — только чтение. Программы могут сохранить прочитанные данные. Управляйте доступом в { -app-name }.
settings-cli-setup-label = Команда настройки CLI
settings-cli-copy-setup-tooltip = Копировать команду настройки
settings-cli-copy-setup-label = Копировать команду настройки CLI

## Common status & editing
common-edit = Изменить
common-save = Сохранить
common-saving = Сохранение…
common-uploading = Отправка…
common-status = Состояние
common-offline-changes-hint = Нет сети · изменения отключены, пока сервер недоступен
common-edit-error-label = Ошибка изменения
common-discard-changes = Отменить изменения
common-reveal = Показать
common-warning = Внимание
common-hidden = скрыто

## Manager window
manager-new-item = Новая запись
manager-kind-login = Логин
manager-kind-note = Защищённая заметка
manager-kind-card = Карта
manager-kind-identity = Личность
manager-kind-ssh = Ключ SSH
manager-kind-bank = Банковский счёт
manager-kind-license = Водительские права
manager-kind-passport = Паспорт
manager-kind-send = Send
manager-clipboard-label = Буфер обмена
manager-clipboard-clears-in = { $label } · очистка через { $seconds } с
manager-no-items = Нет записей
manager-lock-vault = Заблокировать хранилище
manager-empty-title = Записей пока нет
manager-empty-body = Добавьте первый логин
manager-empty-action = + Новая
manager-no-results-title = Нет результатов для «{ $query }»
manager-no-results-body = Проверьте написание или ищите во всех записях
manager-clear-filters = Сбросить фильтры
manager-show-all-items = Показать все записи
manager-no-sends-title = Send пока нет
manager-no-sends-body = Делитесь текстом по зашифрованной ссылке, которая удалится сама
manager-new-send-action = + Новый Send
manager-select-item-title = Выберите запись
manager-selecting-count = { $count ->
    [one] Выбрана { $count } запись
    [few] Выбрано { $count } записи
   *[many] Выбрано { $count } записей
}
manager-selecting-hint = Щёлкайте для отметки · { $mod }A все · Esc отмена
manager-select-item-hint = ↑↓ выбор · Enter копирует пароль · { $mod }E изменить
manager-select-send-title = Выберите Send
manager-select-send-hint = ↑↓ выбор · Enter копирует ссылку · { $mod }E изменить
manager-batch-progress-label = Идёт групповое действие

## Sidebar
sidebar-new-subfolder = Новая вложенная папка
sidebar-rename = Переименовать
sidebar-new-folder = Новая папка
sidebar-folder-name-label = Имя папки
sidebar-folder-actions = Действия с папкой
sidebar-folder-actions-for = Действия с папкой { $path }
sidebar-delete-folder-subfolders = Удалить папку? Записи попадут в «Без папки», вложенные папки — на уровень выше
sidebar-delete-folder = Удалить папку? Записи попадут в «Без папки»
sidebar-show-sidebar = Показать боковую панель
sidebar-hide-sidebar = Скрыть боковую панель
sidebar-creating-folder = Создание папки…

## Item detail & edit form
detail-totp-code-label = Код TOTP
detail-open-in-browser = Открыть в браузере
detail-open-field = Открыть: { $label }
detail-copy-field = Копировать: { $label }
detail-reprompt-hint = Эта запись запрашивает мастер-пароль перед показом или копированием секретов.
detail-reprompt-master-label = Мастер-пароль для подтверждения
detail-cancel-reprompt = Отменить подтверждение
detail-reprompt-error-label = Ошибка подтверждения
detail-organization = Организация
detail-no-collections = Нет коллекций, куда можно добавить записи
detail-save-collections = Сохранить коллекции
detail-move-to-org = В организацию
detail-cancel-collections = Отменить изменение коллекций
detail-password-history-header = ИСТОРИЯ ПАРОЛЕЙ
detail-close-history-tooltip = Закрыть историю
detail-close-history-label = Закрыть историю паролей
detail-history-password-label = Пароль, действовавший до { $date }
detail-history-hide-password = Скрыть пароль, действовавший до { $date }
detail-history-reveal-password = Показать пароль, действовавший до { $date }
detail-history-copy-tooltip = Копировать старый пароль
detail-history-copy-label = Копировать пароль, действовавший до { $date }
detail-history-make-current-tooltip = Сделать текущим паролем
detail-history-restore-label = Восстановить пароль, действовавший до { $date }
detail-history-make-current-question = Сделать текущим паролем?
detail-attachments-header = ВЛОЖЕНИЯ
detail-attach-file-tooltip = Прикрепить файл
detail-attach-file-label = Прикрепить файл
detail-attachments-offline = Нет сети · для вложений нужен сервер
detail-no-attachments = Нет вложений
detail-save-file-tooltip = Сохранить файл
detail-save-attachment-label = Сохранить { $name }
detail-delete-file-tooltip = Удалить файл
detail-delete-attachment-label = Удалить { $name }
detail-delete-attachment-question = Удалить { $name }?
detail-item-name-label = Имя записи
detail-unfavorite = Из избранного
detail-favorite = В избранное
detail-remove-favorite-label = Убрать из избранного
detail-add-favorite-label = Добавить в избранное
detail-breach-warning-label = Предупреждение об утечке
detail-collections = Коллекции
detail-change-collections = Изменить коллекции
detail-change-ellipsis = Изменить…
detail-move-to-org-ellipsis = В организацию…
detail-purpose-move-item = Создать папку и переместить запись
detail-edit-item = Изменить запись
detail-clone-item = Клонировать запись
detail-clone = Клонировать
detail-share-tooltip = Поделиться ссылкой на Send
detail-share = Поделиться
detail-share-label = Поделиться одноразовой ссылкой на Send
detail-history-hide-tooltip = Скрыть историю паролей
detail-history-show-tooltip = Показать историю паролей
detail-history-button = История ({ $count })
detail-restore-from-trash = Восстановить из корзины
detail-archive-item = Архивировать запись
detail-unarchive-item = Вернуть запись из архива
detail-delete-forever-tooltip = Удалить навсегда
detail-move-to-trash-tooltip = Переместить в корзину
detail-delete-forever-question = Удалить навсегда?
detail-unsaved-changes = Несохранённые изменения
detail-leave-save-tooltip = Сохранить и перейти
detail-leave-save-label = Сохранить изменения и перейти
detail-leave-discard-tooltip = Отменить изменения и перейти
detail-leave-discard = Не сохранять
detail-leave-discard-label = Отменить изменения и перейти
detail-leave-cancel-tooltip = Продолжить редактирование
detail-custom-field-name = Имя своего поля
detail-remove-field-tooltip = Удалить поле
detail-checked = Отмечено
detail-generate-tooltip = Создать новое значение
detail-generate-field = Создать: { $label }
detail-add-uri-tooltip = Добавить сайт
detail-add-uri = + URI
detail-match-rule-label = Правило сопоставления для { $label }
detail-match-default = По умолчанию
detail-match-domain = Основной домен
detail-match-host = Хост
detail-match-starts-with = Начинается с
detail-match-exact = Точно
detail-match-regex = Регулярное выражение
detail-match-never = Никогда
detail-match-regex-hint = { -app-name } не использует шаблоны, их применяют другие приложения Bitwarden
detail-match-domain-hint = В «Настройки → Браузеры» выбран точный хост, поэтому он действует и для этого адреса
detail-add-text-tooltip = Добавить текстовое поле
detail-add-text = + Текст
detail-add-hidden-tooltip = Добавить скрытое поле
detail-add-hidden = + Скрытое
detail-add-checkbox-tooltip = Добавить флажок
detail-add-checkbox = + Флажок
detail-add-linked-tooltip = Добавить связанное поле
detail-add-linked = + Связанное
detail-linked-target = Связано с полем
detail-passkey = Passkey
detail-passkey-created = Создан { $date }
detail-passkey-saved = Сохранён в этой записи
detail-passkey-remove-tooltip = Удалить passkey
detail-passkey-removed = Будет удалён при сохранении
detail-passkey-keep = Оставить
detail-passkey-keep-tooltip = Оставить passkey
detail-ask-master-password = Запрашивать мастер-пароль
detail-allow-cli-access = Разрешить доступ CLI
detail-skip-ssh-approval = Без одобрения
detail-skip-ssh-forwarding = И при пересылке агента
detail-ssh-skip-biometric-warning = «SSH требует { $biometric }» включено, но для этого ключа { $biometric } не запрашивается.
detail-ssh-warning-label = Предупреждение об одобрении SSH
detail-save-changes-tooltip = Сохранить изменения

## Send detail & edit form
send-name-label = Имя Send
send-status-label = Состояние Send
send-copy-link-tooltip = Копировать ссылку на Send
send-copy-link = Копировать ссылку
send-text = Текст
send-text-label = Текст Send
send-hide-text-label = Скрыть текст
send-reveal-text-label = Показать текст
send-copy-text = Копировать текст
send-file = Файл
send-deletes = Удаление
send-expires = Истекает
send-views = Просмотры
send-required = Требуется
send-hidden-from-recipients = Скрыта от получателей
send-private-note = Личная заметка
send-edit-tooltip = Изменить Send
send-remove-password-tooltip = Убрать пароль Send
send-remove-password = Убрать пароль
send-delete-tooltip = Удалить Send
send-delete-question = Удалить? Ссылка перестанет работать
send-remove-password-question = Убрать пароль? Любой со ссылкой сможет открыть Send
send-type-label = Тип Send
send-name = Имя
send-name-placeholder = Чем вы делитесь
send-text-to-share = Текст
send-hide-until-revealed = Скрыть текст, пока получатель его не откроет
send-file-to-share = Файл
send-pick-file-tooltip = Выбрать файл
send-choose-file = Выбрать файл…
send-change-file = Сменить файл…
send-selected-file-label = Выбранный файл
send-max-file-size = Максимальный размер — 100 МБ.
send-deletion = Удаление
send-deletion-date-label = Дата удаления
send-deletion-hint = В это время Send и ссылка удалятся навсегда.
send-new-password = Новый пароль
send-password-label = Пароль Send
send-password-keep-placeholder = Пусто — оставить текущий
send-password-optional-placeholder = Необязательно
send-generate-password = Создать пароль
send-password-hint = Он нужен получателям, чтобы открыть ссылку. Передайте его отдельно от ссылки.
send-max-views = Макс. просмотров
send-no-limit = Без лимита
send-hide-email = Скрыть мою почту от получателей
send-private-note-hint = Заметку видите только вы.
send-save-tooltip = Сохранить Send

## Emergency access
emergency-error-label = Ошибка экстренного доступа
emergency-title = Экстренный доступ
emergency-empty-body = Выберите контакт или пригласите того, кому доверяете восстановление аккаунта
emergency-row-accessible = { $name }, { $badge }
emergency-enter-invite-tooltip = Ввести приглашение
emergency-accept-invitation-ellipsis = Принять приглашение…
emergency-invite-tooltip = Пригласить доверенный контакт
emergency-invite-button = + Контакт
emergency-refresh = Обновить
emergency-refresh-label = Обновить экстренный доступ
emergency-contact-name-label = Имя контакта
emergency-access-request-label = Запрос доступа
emergency-access = Доступ
emergency-wait-time = Ожидание
emergency-confirm-fingerprint-hint = Перед подтверждением проверьте, что это совпадает с тем, что { $email } видит в своём приложении { -app-name } или Bitwarden
emergency-confirm-contact-tooltip = Подтвердить контакт
emergency-change-access = Изменить доступ
emergency-access-type-label = Тип доступа
emergency-access-view = Просмотр
emergency-access-takeover = Передача
emergency-save-access-tooltip = Сохранить настройки доступа
emergency-save-changes = Сохранить
emergency-grant-now-tooltip = Дать доступ сейчас
emergency-reject-tooltip = Отклонить запрос
emergency-resend-tooltip = Отправить приглашение снова
emergency-resend = Отправить снова
emergency-confirm-this-contact-tooltip = Подтвердить этот контакт
emergency-confirm-ellipsis = Подтвердить…
emergency-request-access-tooltip = Запросить доступ к хранилищу
emergency-request-access = Запросить доступ
emergency-view-vault-tooltip = Открыть общее хранилище
emergency-view-vault = Хранилище
emergency-takeover-tooltip = Сбросить пароль владельца
emergency-takeover-button = Забрать аккаунт…
emergency-remove-contact-tooltip = Удалить контакт
emergency-leave-question = Отказаться? Вы потеряете экстренный доступ к этому аккаунту
emergency-remove-question = Удалить? { $name } потеряет экстренный доступ
emergency-reject-question = Отклонить? { $name } снова будет ждать
emergency-invite-title = Приглашение контакта
emergency-contact-email-label = Почта контакта
emergency-contact-email-placeholder = name@example.com
emergency-access-view-hint = Просмотр: сможет читать записи, когда доступ откроется, но не менять их.
emergency-access-takeover-hint = Передача: сможет задать новый мастер-пароль и забрать ваш аккаунт.
emergency-wait-time-hint = Сколько у вас времени, чтобы отклонить запрос, пока доступ не откроется сам.
emergency-send-invite-tooltip = Отправить приглашение
emergency-send-invite = Отправить
emergency-accept-title = Принять приглашение
emergency-accept-intro = Вас пригласили как экстренный контакт. Откройте письмо и вставьте сюда ссылку с его кнопки.
emergency-accept-link-prompt = Вставьте ссылку из письма
emergency-accept-link-label = Ссылка-приглашение
emergency-accept-link-placeholder = https://…/#/accept-emergency?id=…&token=…
emergency-accept = Принять
emergency-takeover-title = Забрать { $email }
emergency-takeover-warning = Это нельзя отменить. Мастер-пароль { $email } изменится. Владелец не сможет войти, пока не использует новый.
emergency-new-master = Новый мастер-пароль
emergency-repeat-new-master = Повторите новый мастер-пароль
emergency-set-master-tooltip = Задать новый мастер-пароль
emergency-change-master = Сменить мастер-пароль
emergency-cancel-takeover-tooltip = Отменить передачу
emergency-back-to-contact = К контакту
emergency-vault-owner-label = Владелец хранилища
emergency-unreadable-items-label = Нечитаемые записи
emergency-no-readable-items = Нет читаемых записей

## Browser integration status (Settings — Browsers)
browser-status-off = Выкл.
browser-status-on = Вкл.
browser-status-signed-build = Не запускается: нужна подписанная сборка
browser-status-unhardened = Не запускается: сбой защиты процесса

## Assign collections panel
assign-ownership-warning = Владельцем станет { $org }. Вернуть запись в личное хранилище нельзя.

## Sidebar entries & reports
sidebar-all-items = Все записи
sidebar-favorites = Избранное
sidebar-types-header = Типы
sidebar-folders-header = Папки
sidebar-no-folder = Без папки
sidebar-reports-header = Отчёты
sidebar-send = Send
sidebar-emergency-access = Экстренный доступ
sidebar-archive = Архив
sidebar-trash = Корзина
sidebar-kind-logins = Логины
sidebar-kind-cards = Карты
sidebar-kind-identities = Личности
sidebar-kind-notes = Защищённые заметки
sidebar-kind-ssh-keys = Ключи SSH
sidebar-kind-bank-accounts = Банковские счета
sidebar-kind-drivers-licenses = Водительские права
sidebar-kind-passports = Паспорта
report-exposed = Утёкшие
report-breached = Взломанные
report-reused = Повторы
report-weak = Слабые

## Item kinds & viewmodel copy labels
kind-login = Логин
kind-note = Защищённая заметка
kind-card = Карта
kind-identity = Личность
kind-ssh-key = Ключ SSH
kind-bank-account = Банковский счёт
kind-drivers-license = Водительские права
kind-passport = Паспорт
kind-unsupported = Неподдерживаемая запись
copy-button-label = Копировать: { $label }
copy-label-username = имя пользователя
copy-label-password = пароль
copy-label-totp = TOTP
copy-label-uri = URI
copy-label-notes = заметки
copy-label-card-number = номер карты
copy-label-security-code = код безопасности
copy-label-email = эл. почта
copy-label-phone = телефон
copy-label-public-key = открытый ключ
copy-label-private-key = закрытый ключ
copy-label-field = поле

## Sync & footer status line
sync-not-yet = Ещё не синхронизировано
sync-just-now = Только что синхронизировано
sync-minutes-ago = Синхронизировано { $minutes } мин назад
sync-hours-ago = Синхронизировано { $hours } ч назад
sync-days-ago = Синхронизировано { $days } дн. назад
sync-failed = Ошибка синхронизации: { $error }
status-offline-cached = Нет сети — локальная копия
status-line = { $sync } · { $items } · { $ssh }
status-ssh-keys = { $count ->
    [one] Агент SSH: { $count } ключ
    [few] Агент SSH: { $count } ключа
   *[many] Агент SSH: { $count } ключей
}
status-ssh-off = Агент SSH выключен

## Account badges
account-badge-logged-out = вход не выполнен
account-badge-locked = заблокирован

## Server probe & errors
probe-reachable = Доступен
probe-reachable-software = Доступен · { $software }
server-software-unknown = Неизвестно
error-locked = Хранилище заблокировано
error-logged-out = Вход не выполнен
error-invalid-password = Неверный мастер-пароль
error-not-found = Запись не найдена
error-no-such-field = Нечего копировать
error-read-only = Эта запись только для чтения
error-decryption-failed = Ошибка расшифровки
error-storage = Ошибка хранения: { $error }
error-cache-damaged = Локальный кэш повреждён; синхронизируйте снова
error-logout-single = Выход выполнен, но один шаг не удался: { $error }
error-logout-multiple = Выход выполнен, но не удалось шагов: { $count }
error-sandbox-file-refused = Песочница { -app-name } (VAULTKEEPER_LANDLOCK) не читает файлы вне своих папок: переместите файл в ~/.cache или перезапустите без песочницы
error-cant-reach-server = Сервер недоступен
error-not-compatible-server = Сервер не совместим с Bitwarden
error-untrusted-host = Заблокирован запрос к недоверенному хосту { $host }
error-invalid-server-url = Неверный URL сервера
error-server-url-refused = URL сервера отклонён: { $reason }
error-session-expired = Сеанс истёк; войдите снова
error-tls-failed = Ошибка защищённого соединения: { $detail }
error-not-valid-url = Неверный URL
error-wrong-credentials = Неверная почта или мастер-пароль
error-offline = Нет сети: хранилище только для чтения, пока сервер недоступен
error-conflict = Запись изменили в другом месте, пока она была открыта; ваши изменения не сохранены
error-kdf-downgrade = Сервер запрашивает более слабое шифрование мастер-пароля, чем раньше у этого аккаунта, поэтому пароль не отправлен. Если вы сами его понизили, выйдите из этого аккаунта в vaultkeeper и войдите снова
error-password-change-unconfirmed = Сервер не подтвердил смену, поэтому верным сейчас может быть любой из двух паролей. Выйдите и войдите с новым; если сервер его не примет, используйте старый
error-other-server = Этот аккаунт уже есть на этом устройстве с адресом сервера { $server }. Если ваш сервер переехал, сначала выйдите из того аккаунта, затем войдите здесь. Если нет, не доверяйте этому серверу
error-unverified-address = У логина «{ $login }» есть веб-адрес, который не удаётся проверить. Откройте логин для правки (если он в корзине, сначала восстановите), введите адрес в пустое поле, сохраните и попробуйте снова
error-pin-unavailable = Разблокировка по PIN выключена для этого аккаунта. Разблокируйте мастер-паролем и задайте PIN в Настройках
error-account-v2-unsupported = { -app-name } пока не может открыть этот аккаунт: в нём новое шифрование Bitwarden. Обновите { -app-name } или пока используйте официальные приложения Bitwarden
error-key-algorithm-unsupported = Ключ шифрования аккаунта использует алгоритм, который { -app-name } не поддерживает ({ $alg })
error-account-keys-tampered = Сервер прислал ключи аккаунта с неверной подписью, поэтому хранилище не разблокировано. Обратитесь к администратору сервера
error-account-keys-changed = Ключи шифрования аккаунта изменились на другом устройстве. Разблокируйте снова мастер-паролем
error-item-date-invalid = В записи есть дата в виде, который новый формат не может сохранить, поэтому запись не сохранена. Измените её в официальном приложении Bitwarden
error-security-version-newer = Уровень защиты аккаунта (версия { $version }) новее, чем поддерживает { -app-name }, поэтому хранилище только для чтения
error-item-newer-format = Запись сохранена в более новом формате. Измените её в официальном приложении Bitwarden
error-emergency-takeover-v2 = Забрать аккаунт с новым шифрованием пока нельзя. Используйте официальное приложение Bitwarden
error-upgrade-blocked = Аккаунт не переведён на новое шифрование: { $reason }
error-upgrade-syncing = Переход на новое шифрование завершается, поэтому изменения пока нельзя сохранить. Это станет возможно после синхронизации, которая пройдёт сама, как только сервер будет доступен
error-upgrade-unfinished = Переход на новое шифрование не завершён, поэтому изменения пока нельзя сохранить. Откройте Настройки › Общие и нажмите «Обновить», чтобы завершить его
upgrade-blocked-old-attachments = у записи есть вложение в старом формате; откройте запись в официальном приложении Bitwarden и сохраните вложение снова
upgrade-blocked-private-key = закрытый ключ аккаунта не открывается
upgrade-blocked-items-unreadable = некоторые записи не расшифровываются
upgrade-blocked-no-master-password = у аккаунта нет мастер-пароля
upgrade-blocked-account-recovery = аккаунт подключён к восстановлению аккаунтов организации
upgrade-blocked-emergency-access = аккаунт даёт кому-то экстренный доступ
upgrade-blocked-item-not-convertible = в записи есть данные, которые новый формат не может сохранить, например дата в необычном виде
item-newer-format = Запись сохранена более новой версией Bitwarden

## Scheduled backups status & tray warnings
backup-tray-not-set-up = Резервные копии не настроены — откройте Настройки
backup-tray-failed = Копия не создана: { $error }
backup-tray-no-backup-yet = Копий ещё нет — разблокируйте для создания
backup-tray-days-ago = Последняя копия { $days } дн. назад
backup-tray-skipped = В последнюю копию не вошло нечитаемых записей, веб-адресов и файлов: { $count }
backup-password-mismatch = Пароли не совпадают
backup-password-too-short = Не менее 8 символов
backup-status-failed = Ошибка последней копии: { $error }
backup-status-set-password = Задайте пароль копии, чтобы начать
backup-status-none-yet = Копий ещё нет
backup-status-today = Последняя копия сегодня, { $time }
backup-status-at = Последняя копия { $time }
sidebar-collections-header = Коллекции
sidebar-kind-other = Другое

## Settings timeout labels
settings-minutes = { $count ->
    [one] { $count } минуту
    [few] { $count } минуты
   *[many] { $count } минут
}
settings-after-seconds = Через { $seconds } с
settings-never = Никогда

## Send views & forms
send-preset-1h = 1 час
send-preset-1d = 1 день
send-preset-2d = 2 дня
send-preset-3d = 3 дня
send-preset-7d = 7 дней
send-preset-14d = 14 дней
send-preset-30d = 30 дней
send-span-under-minute = минуту
send-span-minutes = { $count } мин
send-span-hours = { $count } ч
send-span-days = { $count ->
    [one] { $count } день
    [few] { $count } дня
   *[many] { $count } дней
}
send-unavailable-disabled = Отключён
send-unavailable-pending-deletion = Ожидает удаления
send-unavailable-expired = Истёк
send-unavailable-view-limit = Лимит просмотров исчерпан
send-views-of = { $count } из { $max }
send-views-count = { $count ->
    [one] { $count } просмотр
    [few] { $count } просмотра
   *[many] { $count } просмотров
}
send-subtitle-deletes-in = Удалится через { $span }
send-subtitle-views = Просмотры: { $count }/{ $max }
send-subtitle-password = пароль
send-kind-text = Текстовый Send
send-kind-file = Файловый Send
send-kind-other = Send
send-status-link-works = Ссылка работает
send-deletion-in = { $date } (через { $span })
send-deletion-keep = Оставить · { $date }
send-err-name-required = Дайте Send имя
send-err-text-required = Введите текст
send-err-max-views = Максимум просмотров — целое число от 1

## Emergency access views
emergency-not-invitation = Это не ссылка-приглашение экстренного доступа
emergency-empty-invitation = Вставьте ссылку-приглашение из письма
emergency-days = { $count ->
    [one] { $count } день
    [few] { $count } дня
   *[many] { $count } дней
}
emergency-status-invited = Приглашён
emergency-status-accepted = Принято
emergency-status-confirmed = Подтверждено
emergency-status-recovery-initiated = Запрошено восстановление
emergency-status-recovery-approved = Восстановление одобрено
emergency-remove-label-remove = Удалить
emergency-remove-label-leave = Отказаться
emergency-notice-asked = { $name } запрашивает доступ
emergency-info-waiting-accept = Ожидаем, пока { $name } примет приглашение из письма
emergency-info-waiting-confirm = Ожидаем подтверждения от { $name }
emergency-info-waiting-recovery = Ожидание: доступ откроется через { $wait }, если не одобрят раньше
emergency-info-approved = Одобрено: { $name }
emergency-group-trusted = Доверенные контакты
emergency-empty-trusted = Никто пока не может восстановить ваш аккаунт
emergency-group-granted = Вам доверяют
emergency-empty-granted = Вам пока никто не доверил доступ
emergency-err-invite-empty = Введите почту контакта
emergency-err-invite-invalid = Это не похоже на адрес почты
emergency-err-password-empty = Введите новый мастер-пароль
emergency-err-password-mismatch = Пароли не совпадают
emergency-err-password-short = В мастер-пароле должно быть не менее 12 символов

## Refusal notification
refusal-summary = Vaultkeeper не запустился

## Item fields & edit errors
field-name = Имя
field-title = Обращение
field-first-name = Имя
field-middle-name = Отчество
field-full-name = Полное имя
field-last-name = Фамилия
field-company = Компания
field-email = Эл. почта
field-phone = Телефон
field-address = Адрес
field-address-1 = Адрес 1
field-address-2 = Адрес 2
field-address-3 = Адрес 3
field-city = Город
field-state = Регион
field-postal-code = Индекс
field-country = Страна
field-username = Пользователь
field-password = Пароль
field-totp = TOTP
field-totp-key = Ключ аутентификатора (TOTP)
field-uri = URI
field-uri-numbered = URI { $number }
field-url = URL
field-ssn = СНИЛС / SSN
field-passport = Паспорт
field-passport-number = Номер паспорта
field-license = Права
field-license-number = Номер прав
field-cardholder = Владелец
field-cardholder-name = Имя владельца
field-brand = Тип карты
field-number = Номер
field-expires = Срок действия
field-exp-month = Месяц окончания
field-exp-year = Год окончания
field-security-code = Код безоп.
field-public-key = Открытый ключ
field-private-key = Закрытый ключ
field-fingerprint = Отпечаток
field-notes = Заметки
field-custom-field = Своё поле
field-ssh-approval = Одобрение SSH
detail-ssh-approval-forwarded = Без запроса, и при пересылке агента
detail-ssh-approval-only = Без запроса (кроме пересылки агента)
detail-checkbox-checked = Отмечено
detail-checkbox-unchecked = Не отмечено
detail-linked = Связано: { $field }
detail-linked-unknown = Связано с неизвестным полем
edit-err-name-required = Укажите имя
edit-err-custom-name-required = Укажите имя своего поля
edit-err-reserved-custom-name = Это имя поля занято параметрами ниже
edit-err-unsupported = Неподдерживаемые записи нельзя изменить

## Password breach notice
report-breach-with-date = Утечка { $title }, { $date } · пароль задан: { $set }. Смените этот пароль.
report-breach-unknown-date = Утечка { $title }, { $date } · хранилище не знает, когда задан пароль. Смените его, если не делали этого после утечки.

## Server URL validation
server-url-http-warning = http без шифрования: только для доверенной локальной сети или проверки.
server-url-err-empty = Введите URL сервера
server-url-err-invalid = Неверный URL
server-url-err-insecure-public = Используйте https:// — http разрешён только для localhost и частных сетей
server-url-err-unsupported-scheme = Поддерживаются только URL https://

## Shortcut recorder notices
hotkey-unavailable-macos = Это сочетание занято другим приложением или macOS. Выберите другое.
hotkey-unavailable-windows = Это сочетание занято другим приложением или Windows. Выберите другое.
hotkey-unavailable-other = Это сочетание занято другим приложением или системой. Выберите другое.
hotkey-altgr-warning = На некоторых раскладках Ctrl+Alt работает как AltGr и может мешать вводу символов вроде @. Лучше добавить Shift.
hotkey-err-needs-modifier = Добавьте { $modifiers } к сочетанию
hotkey-err-unsupported-key = Эта клавиша не подходит для глобального сочетания

## Auth & Login controllers
auth-provider-authenticator = Аутентификатор
auth-provider-email = Эл. почта
auth-provider-recovery-code = Код восстановления
auth-provider-yubikey = YubiKey OTP
auth-provider-duo = Duo
auth-provider-duo-org = Duo (организация)
auth-hint-yubikey = Щёлкните поле, вставьте YubiKey и коснитесь его: он введёт код.
auth-hint-duo = Одобрите вход в Duo, затем скопируйте адрес последней страницы браузера и вставьте сюда. Если браузер предложит открыть Bitwarden, откажитесь.
auth-wrong-pin = { $count ->
    [one] Неверный PIN · ещё { $count } попытка до отключения PIN
    [few] Неверный PIN · ещё { $count } попытки до отключения PIN
   *[many] Неверный PIN · ещё { $count } попыток до отключения PIN
}
auth-wrong-password-attempt = Неверный мастер-пароль (попытка { $attempts }) · проверьте Caps Lock и повторите
auth-biometric-failed = Ошибка { $biometric }: { $error } · введите мастер-пароль
auth-enter-credentials = Введите почту и мастер-пароль
auth-hint-enter-email = Сначала введите почту
auth-hint-sent = Если у этого аккаунта есть подсказка к паролю, сервер отправит её на { $email }
auth-hint-shown = Подсказка к паролю { $email }: { $hint }
auth-enter-code = Введите код
auth-paste-duo-url = Вставьте полный адрес страницы, на которую Duo отправил браузер
auth-unsupported-2fa = Аккаунту нужен способ двухэтапного входа, который Vaultkeeper пока не поддерживает
auth-enter-email = Введите почту
auth-duo-no-prompt = Сервер не прислал пригодный запрос Duo
auth-duo-no-browser = Не удалось открыть браузер

## Auto-type toasts
autotype-accessibility-needed = Разрешите Vaultkeeper в разделе Системные настройки → Конфиденциальность и безопасность → Универсальный доступ и повторите
autotype-no-target = Некуда вводить: откройте Quick Panel из нужного приложения
autotype-keys-held = Отпустите клавиши сочетания и повторите
autotype-no-password = В этом логине нет пароля для ввода
autotype-locked-while-typing = Автоввод остановлен: хранилище заблокировано
autotype-control-characters = Поле «{ $field }» этого логина содержит управляющие символы (например, перенос строки) и не было введено, чтобы не отправить лишние нажатия клавиш
autotype-field-username = имя пользователя
autotype-field-password = пароль

## Browser prompts
browser-another-site = другой сайт
browser-confirm-other-site = { $item }: сохранено для { $savedHost }, а не { $pageHost }. Всё равно заполнить?
browser-wrong-password = Неверный мастер-пароль · повторите
browser-password-check-failed = Не удалось проверить пароль · повторите
browser-new-login-choice = Новый логин

## Clipboard & copy feedback
copy-waiting-permission = Ожидание доступа к буферу обмена: в окне системы включите «Разрешить удалённое взаимодействие» и нажмите «Дать доступ»
copy-waiting-clipboard = Ожидание буфера обмена…
copy-nothing = Нечего копировать
copy-copied = Скопировано: { $label }
copy-failed = Ошибка копирования: { $error }
copy-label-generated-password = созданный пароль

## Generated passwords list
generated-saved-login = Сохранено как логин. Добавьте имя пользователя в хранилище.
generated-password-copied = Пароль скопирован
generated-copy-failed = Не удалось скопировать: { $error }
generated-save-failed = Не удалось сохранить: { $error }
generated-remove-failed = Не удалось удалить: { $error }
generated-age-just-now = Только что
generated-age-minutes = { $count } мин назад
generated-age-hours = { $count } ч назад

## Login requests
login-request-confirmed = Вход подтверждён
login-request-denied = Вход отклонён

## Reprompt
reprompt-confirm-in-manager-mac = Откройте в главном окне (⌘O), чтобы подтвердить мастер-пароль
reprompt-confirm-in-manager-other = Откройте в главном окне (Ctrl+O), чтобы подтвердить мастер-пароль

## App-wide toasts
toast-offline = Нет сети — показана локальная копия
toast-synced = Хранилище синхронизировано
toast-settings-reset = Настройки не удалось прочитать, они сброшены; старый файл сохранён как settings.json.broken

## Manager list, empty states & actions
manager-empty-checking = Проверка паролей…
manager-empty-exposed-unchecked = Не проверено по известным утечкам
manager-empty-breached-unavailable = Список взломанных сайтов недоступен
manager-empty-nothing-found = Ничего не найдено
manager-empty-trash = Корзина пуста
manager-empty-archive = Архив пуст
manager-empty-ssh = Нет ключей SSH
manager-collections-saved = Коллекции сохранены
manager-moved-to-org = Перемещено в организацию

## Manager batch actions
batch-moving-to = { $count ->
    [one] Перемещение { $count } записи в { $folder }…
    [few] Перемещение { $count } записей в { $folder }…
   *[many] Перемещение { $count } записей в { $folder }…
}
batch-removing-from-folders = { $count ->
    [one] Извлечение { $count } записи из папки…
    [few] Извлечение { $count } записей из папок…
   *[many] Извлечение { $count } записей из папок…
}
batch-trashing = { $count ->
    [one] Перемещение { $count } записи в корзину…
    [few] Перемещение { $count } записей в корзину…
   *[many] Перемещение { $count } записей в корзину…
}
batch-restoring = { $count ->
    [one] Восстановление { $count } записи…
    [few] Восстановление { $count } записей…
   *[many] Восстановление { $count } записей…
}
batch-archiving = { $count ->
    [one] Архивирование { $count } записи…
    [few] Архивирование { $count } записей…
   *[many] Архивирование { $count } записей…
}
batch-unarchiving = { $count ->
    [one] Возврат { $count } записи из архива…
    [few] Возврат { $count } записей из архива…
   *[many] Возврат { $count } записей из архива…
}
batch-deleting = { $count ->
    [one] Удаление { $count } записи навсегда…
    [few] Удаление { $count } записей навсегда…
   *[many] Удаление { $count } записей навсегда…
}
batch-done-moved = { $count ->
    [one] Перемещена { $count } запись
    [few] Перемещено { $count } записи
   *[many] Перемещено { $count } записей
}
batch-done-partial-moved = { $count ->
    [one] Перемещена { $count } запись; уже изменено или готово: { $left }
    [few] Перемещено { $count } записи; уже изменено или готово: { $left }
   *[many] Перемещено { $count } записей; уже изменено или готово: { $left }
}
batch-done-trashed = { $count ->
    [one] В корзине: { $count } запись
    [few] В корзине: { $count } записи
   *[many] В корзине: { $count } записей
}
batch-done-partial-trashed = { $count ->
    [one] В корзине: { $count } запись; уже изменено или готово: { $left }
    [few] В корзине: { $count } записи; уже изменено или готово: { $left }
   *[many] В корзине: { $count } записей; уже изменено или готово: { $left }
}
batch-done-restored = { $count ->
    [one] Восстановлена { $count } запись
    [few] Восстановлено { $count } записи
   *[many] Восстановлено { $count } записей
}
batch-done-partial-restored = { $count ->
    [one] Восстановлена { $count } запись; уже изменено или готово: { $left }
    [few] Восстановлено { $count } записи; уже изменено или готово: { $left }
   *[many] Восстановлено { $count } записей; уже изменено или готово: { $left }
}
batch-done-archived = { $count ->
    [one] В архиве: { $count } запись
    [few] В архиве: { $count } записи
   *[many] В архиве: { $count } записей
}
batch-done-partial-archived = { $count ->
    [one] В архиве: { $count } запись; уже изменено или готово: { $left }
    [few] В архиве: { $count } записи; уже изменено или готово: { $left }
   *[many] В архиве: { $count } записей; уже изменено или готово: { $left }
}
batch-done-unarchived = { $count ->
    [one] Из архива: { $count } запись
    [few] Из архива: { $count } записи
   *[many] Из архива: { $count } записей
}
batch-done-partial-unarchived = { $count ->
    [one] Из архива: { $count } запись; уже изменено или готово: { $left }
    [few] Из архива: { $count } записи; уже изменено или готово: { $left }
   *[many] Из архива: { $count } записей; уже изменено или готово: { $left }
}
batch-done-deleted = { $count ->
    [one] Удалена навсегда: { $count } запись
    [few] Удалено навсегда: { $count } записи
   *[many] Удалено навсегда: { $count } записей
}
batch-done-partial-deleted = { $count ->
    [one] Удалена навсегда: { $count } запись; уже изменено или готово: { $left }
    [few] Удалено навсегда: { $count } записи; уже изменено или готово: { $left }
   *[many] Удалено навсегда: { $count } записей; уже изменено или готово: { $left }
}

## Manager detail & edit
detail-offline-changes = Нет сети: для изменений нужен сервер
detail-attachments-need-server = Для вложений нужен сервер
detail-saving-file = Сохранение { $name }…
detail-deleting-file = Удаление { $name }…
detail-uploading-file = Отправка { $name }…
edit-offline-save = Нет сети: для сохранения нужен сервер
edit-conflict-hint = { $message } · «Отмена» загрузит последнюю версию
edit-clone-name = { $name } - копия
edit-clone-notice-passkey = Passkey не копируется
edit-clone-notice-both = Вложения и passkey не копируются
edit-clone-notice-attachments = Вложения не копируются
edit-title-new-login = Новый логин
edit-title-edit-login = Изменить логин
edit-title-new-note = Новая защищённая заметка
edit-title-edit-note = Изменить защищённую заметку
edit-title-new-card = Новая карта
edit-title-edit-card = Изменить карту
edit-title-new-identity = Новая личность
edit-title-edit-identity = Изменить личность
edit-title-new-ssh-key = Новый ключ SSH
edit-title-edit-ssh-key = Изменить ключ SSH
edit-title-new-bank-account = Новый банковский счёт
edit-title-edit-bank-account = Изменить банковский счёт
edit-title-new-drivers-license = Новые водительские права
edit-title-edit-drivers-license = Изменить водительские права
edit-title-new-passport = Новый паспорт
edit-title-edit-passport = Изменить паспорт
edit-title-new-unsupported = Новая неподдерживаемая запись
edit-title-edit-unsupported = Изменить неподдерживаемую запись

## Manager emergency access toasts
emergency-offline-write = Экстренный доступ нельзя изменить без сети
emergency-role-trusted = Может восстановить ваш аккаунт
emergency-role-granted = Вы можете восстановить этот аккаунт
emergency-invite-resent = Приглашение отправлено снова
emergency-access-approved = Доступ одобрен
emergency-request-rejected = Запрос отклонён
emergency-access-requested = Доступ запрошен
emergency-left = Вы отказались от доступа
emergency-contact-removed = Контакт удалён
emergency-contact-confirmed = Контакт подтверждён
emergency-changes-saved = Изменения сохранены
emergency-invite-sent = Приглашение отправлено
emergency-invite-accepted = Приглашение принято. Ожидаем подтверждения контакта
emergency-master-changed = Мастер-пароль изменён
emergency-vault-unreadable = { $count ->
    [one] Не удалось расшифровать { $count } запись
    [few] Не удалось расшифровать { $count } записи
   *[many] Не удалось расшифровать { $count } записей
}
emergency-vault-owner-title = Хранилище: { $owner }

## Manager history
history-copy-label-old-password = старый пароль
history-password-restored = Пароль восстановлен · прежний теперь в истории

## Manager new folder
folder-creating-and-moving = { $count ->
    [one] Создание { $name } и перемещение { $count } записи…
    [few] Создание { $name } и перемещение { $count } записей…
   *[many] Создание { $name } и перемещение { $count } записей…
}
folder-moved-to-new = Перемещено в новую папку { $folder }
folder-moved = { $count ->
    [one] В { $folder } перемещена { $count } запись
    [few] В { $folder } перемещено { $count } записи
   *[many] В { $folder } перемещено { $count } записей
}
folder-moved-new = { $count ->
    [one] В новую папку { $folder } перемещена { $count } запись
    [few] В новую папку { $folder } перемещено { $count } записи
   *[many] В новую папку { $folder } перемещено { $count } записей
}
folder-moved-partial = { $count ->
    [one] В { $folder } перемещена { $count } запись; уже изменено или готово: { $left }
    [few] В { $folder } перемещено { $count } записи; уже изменено или готово: { $left }
   *[many] В { $folder } перемещено { $count } записей; уже изменено или готово: { $left }
}
folder-moved-new-partial = { $count ->
    [one] В новую папку { $folder } перемещена { $count } запись; уже изменено или готово: { $left }
    [few] В новую папку { $folder } перемещено { $count } записи; уже изменено или готово: { $left }
   *[many] В новую папку { $folder } перемещено { $count } записей; уже изменено или готово: { $left }
}
folder-created-move-failed = Папка { $folder } создана, но переместить не удалось: { $error }
folder-create-failed = Не удалось создать папку: { $error }

## Manager report warnings
report-exposed-unchecked = Не удалось проверить пароли по известным утечкам
report-sites-unchecked = Не удалось загрузить список взломанных сайтов
report-sites-stale = Не удалось обновить список взломанных сайтов; используется список от { $date }

## Manager Sends
send-save-or-cancel-first = Сначала сохраните или отмените Send
send-copy-label-link = Ссылка на Send
send-copy-label-text = Текст Send
send-offline-write = Send нельзя изменить без сети
send-only-text-editable = Здесь можно изменить только текстовые Send
send-save-or-cancel-edit-first = Сначала сохраните или отмените изменения
send-form-already-open = Форма Send уже открыта. Сохраните или отмените её, затем снова выполните vaultkeeper send
send-edit-title = Изменить Send
send-new-title = Новый Send
send-views-hint = Уже открыто: { $views }
send-choose-regular-file = Выберите обычный файл
send-file-too-large = Файловые Send — не больше 100 МБ
send-file-unreadable = Не удалось прочитать выбранный файл
send-choose-file-error = Выберите файл
send-created-copied = Send создан · ссылка скопирована

## Manager share & trash & sidebar
share-copy-label-link = Ссылка
share-copied-toast = Скопировано в буфер обмена: { $shown }
trash-empty-none = Ничего не удалено: оставшиеся в корзине записи только для чтения
trash-empty-done = { $count ->
    [one] Удалена навсегда { $count } запись
    [few] Удалено навсегда { $count } записи
   *[many] Удалено навсегда { $count } записей
}
sidebar-offline-folders = Папки нельзя изменить без сети

## Settings — Backup
settings-backup-unchanged = С последней копии ничего не изменилось
settings-backup-saved-both = Сохранено: { $file } и { $attachments }
settings-backup-saved-one = Сохранено: { $file }
settings-backup-left-out = { $saved }. Не удалось прочитать или проверить и пропущено: записей и веб-адресов — { $items }, вложений — { $attachments }
settings-backup-restored = Добавлено: записей — { $items }, папок — { $folders }, вложений — { $attachments }
# Two sentences of one restore result.
settings-backup-sentences = { $first }. { $second }
settings-backup-already-present = Уже в хранилище: { $count }
settings-backup-in-trash = В корзине: { $count } (восстановите их оттуда)
settings-backup-restore-left-out = Пропущено нечитаемых или несопоставленных: записей — { $items }, вложений — { $attachments }
settings-backup-attachments-missing = Рядом с копией нет zip вложений с исходным именем
settings-backup-restore-stopped = Остановлено: { $reason }; выберите файл снова, чтобы продолжить. { $summary }
settings-backup-enter-master = Введите мастер-пароль
settings-backup-failed = Копия не создана: { $error }
settings-backup-enter-password = Введите пароль файла
settings-backup-wrong-password = Неверный пароль для этого файла
settings-backup-password-required = Введите пароль, с которым сохранён этот файл
settings-backup-restore-failed = Не удалось добавить записи: { $error }

## Settings — Browsers
settings-browser-idle-hint = Не используется 3 месяца
settings-browser-last-used = Использован: { $time }
settings-browser-never-used = Не использовался
settings-browser-not-used-since-update = Не использовался после обновления
settings-browser-unverifiable = Нельзя проверить в этой системе: подключается, только если разрешены непроверенные браузеры
settings-browser-safari-note = Также включите { -app-name } в Safari → Настройки → Расширения

## Settings — General, Appearance, SSH, CLI, Security
settings-tray-icon-label = Значок в трее
settings-menu-bar-icon-label = Значок в строке меню
settings-cli-path-hint = Скопируйте и вставьте эту команду в терминал (sh, Bash или Zsh). Она добавит Vaultkeeper в PATH этой оболочки (в fish передайте ту же папку в fish_add_path). Чтобы он был доступен и в новых терминалах, добавьте команду в файл запуска оболочки. Если агент использует отдельную оболочку, выполните команду и в ней. Затем выполните vaultkeeper --help.
settings-cli-path-hint-configured = { $file } уже добавляет vaultkeeper в PATH, поэтому новые терминалы этой оболочки его найдут. Для другой оболочки или оболочки агента, которая не читает этот файл, добавьте команду в её файл запуска. Затем выполните vaultkeeper --help.
settings-checking = Проверка…
settings-auto-update-linux = Ежедневно ищет новую версию и даёт ссылку на страницу выпуска
settings-copy-ssh-config = строки конфигурации SSH
settings-copy-socket-path = путь сокета
settings-copy-cli-command = команда настройки CLI
settings-biometric-unlock-to-enroll = Разблокируйте хранилище, чтобы включить { $biometric }
settings-pin-mismatch = PIN не совпадают
settings-pin-too-short = Не менее 4 символов
settings-pin-too-long = Не более 64 символов
settings-pin-saved = PIN сохранён
settings-pin-removed = PIN удалён
settings-windows-ssh-hint = Windows OpenSSH (ssh.exe) использует этот канал сам; сначала остановите и отключите службу «OpenSSH Authentication Agent». Для Git for Windows нужно core.sshCommand = C:/Windows/System32/OpenSSH/ssh.exe, а для WSL — ретранслятор, например npiperelay.
settings-updates-managed = Управляет { $manager } — выполните { $command }

## Settings — Shortcuts
settings-hotkey-slot-quick = Quick Panel
settings-hotkey-slot-generator = Генератор паролей
settings-hotkey-slot-send = Новый Send
settings-hotkey-hyprland-not-bound = Ещё не назначено. Добавьте строку ниже в конфигурацию Hyprland.
settings-hotkey-hyprland-lua-hint = Добавьте в ~/.config/hypr/bindings.lua и выполните hyprctl reload (в Hyprland нет окна горячих клавиш для приложений):
settings-hotkey-hyprland-global-hint = Добавьте в конфигурацию Hyprland и выполните hyprctl reload (в Hyprland нет окна горячих клавиш для приложений):
settings-hotkey-pending = Подтвердите сочетание в системном окне (оно может быть за другими окнами).
settings-hotkey-unassigned = Система ещё не назначила сочетание. Нажмите «Изменить в настройках системы…».
settings-hotkey-assigned = Система использует: { $trigger }
settings-hotkey-manual-sway = В этой среде приложения не могут регистрировать глобальные сочетания. Добавьте в конфигурацию Sway:
settings-hotkey-manual-hyprland = В этой среде приложения не могут регистрировать глобальные сочетания. Добавьте в конфигурацию Hyprland:
settings-hotkey-manual-omarchy = В этой среде приложения не могут регистрировать глобальные сочетания. Добавьте в ~/.config/hypr/bindings.lua:
settings-hotkey-manual-other = В этой среде приложения не могут регистрировать глобальные сочетания. Назначьте клавиши для `vaultkeeper search` (и `vaultkeeper generator` или `vaultkeeper send`) в системных настройках клавиатуры.
settings-hotkey-copy-lines = строки сочетаний
settings-hotkey-quick-required = Для Quick Panel нужно сочетание
settings-hotkey-already-used = Уже занято: { $slot }

## SSH approval prompt & remembered keys
ssh-remember-ask = Всегда спрашивать
ssh-remember-5m = На 5 минут
ssh-remember-5m-short = 5 мин
ssh-remember-15m = На 15 минут
ssh-remember-15m-short = 15 мин
ssh-remember-30m = На 30 минут
ssh-remember-30m-short = 30 мин
ssh-remember-1h = На 1 час
ssh-remember-1h-short = 1 час
ssh-remember-until-lock = До блокировки
ssh-remember-until-lock-short = до блокировки
ssh-process-pid = { $process } (pid { $pid })
ssh-until-today = до { $time }
ssh-until-tomorrow = до завтра { $time }
ssh-until-date = до { $date } { $time }
ssh-until-forwarding = { $when } · пересылка

## Security key (WebAuthn 2FA)
security-key-label = Ключ безопасности
security-key-prompt-windows = Следуйте указаниям Windows
security-key-prompt-other = Вставьте ключ безопасности и коснитесь его или поднесите к считывателю NFC
security-key-prompt-bluetooth = Включите ключ Bluetooth и нажмите его кнопку. Сначала подключите его в системных настройках Bluetooth.
security-key-enter-pin = Введите PIN ключа безопасности
security-key-checking-pin = Проверка PIN…
security-key-no-challenge = Сервер не прислал пригодный запрос для ключа
security-key-touch = Коснитесь ключа безопасности
security-key-choose-key = Вставлено несколько ключей: коснитесь нужного
security-key-enter-your-pin = Введите PIN вашего ключа безопасности
security-key-wrong-pin-left = Неверный PIN, осталось попыток: { $left }
security-key-wrong-pin-retry = Неверный PIN, повторите
security-key-unavailable-mac = Ключи безопасности не работают на этом Mac
security-key-unavailable-pc = Ключи безопасности не работают на этом ПК
security-key-unavailable-computer = Ключи безопасности не работают на этом компьютере

## Security / Protection catalog & controller
security-status-updated = Состояние защиты обновлено
security-copy-command = эта команда
security-copy-install-command = команда установки
security-copy-label-details = детали защиты
security-enroll-no-binary = Не удалось найти эту сборку: { $error }
security-enroll-waiting = Ожидание пароля администратора…
security-enroll-done = Эта сборка зарегистрирована
security-enroll-failed = Не зарегистрировано: { $error }
security-group-memory = ПАМЯТЬ
security-group-stored-secrets = СОХРАНЁННЫЕ СЕКРЕТЫ
security-group-isolation = ИЗОЛЯЦИЯ
security-group-session = СЕАНС
security-group-desktop = ИНТЕГРАЦИЯ С РАБОЧИМ СТОЛОМ · не учтено выше
security-level-active = Активно
security-level-limited = Частично
security-level-off = Выкл.
security-level-missing = Нет
security-action-enroll = Зарегистрировать…
security-action-install = Установить…
security-accessible-row = { $title }, { $level }. { $detail }
security-summary-all-one = 1 защита активна
security-summary-all = Все защиты активны ({ $total })
security-summary-some = { $total ->
    [one] Активно { $active } из { $total } защиты
    [few] Активно { $active } из { $total } защит
   *[many] Активно { $active } из { $total } защит
}
security-summary-limited = · частично: { $count }
security-summary-off = · выкл.: { $count }
security-summary-missing = · нет: { $count }
security-section-attention = ТРЕБУЕТ ВНИМАНИЯ

## Protection catalog rows
prot-key-memory-title = Ключи шифрования в памяти
prot-key-memory-protects = Не даёт ключам хранилища попасть к другим программам, в подкачку и дампы сбоев, пока хранилище разблокировано.
prot-key-memory-none = Не удалось получить защищённую память.
prot-key-memory-memfd = Ключи лежат в памяти, которую не прочитать даже средствами ядра.
prot-key-memory-keyctl = Ключи хранятся в связке ключей ядра: они не попадут в подкачку, но изолированы хуже, чем в секретной памяти.
prot-key-memory-mlock = Ключи закреплены в обычной памяти: защищены только от подкачки.

prot-memory-read-title = Чтение памяти другими программами
prot-memory-read-protects = Не даёт другим программам под вашей учётной записью читать память Vaultkeeper или подключать отладчик.
prot-memory-read-active = Vaultkeeper закрыт для отладчиков и дампов памяти.
prot-not-in-effect = Не действует:
prot-not-available = Недоступно:

prot-bpf-title = Защита от других программ
prot-bpf-protects = Не даёт запущенным вами программам, даже под вашей учётной записью, читать файлы Vaultkeeper, обращаться к его сокетам или читать его память.
prot-bpf-active = Вкл. Только эта сборка Vaultkeeper может открыть свою папку, использовать сокеты или подключиться к процессу.
prot-bpf-not-installed = Выкл. Необязательна; нужна разовая установка от имени администратора.
prot-bpf-not-enrolled = Установлена, но эта сборка Vaultkeeper ещё не зарегистрирована, например после обновления.
prot-bpf-not-registered = Установлена, но папки ещё не защищены: Vaultkeeper регистрирует их при запуске.

prot-secret-files-title = Данные входа на диске
prot-secret-files-protects = Не даёт прочитать сохранённые токены входа, если кто-то скопирует ваши файлы или диск.
prot-secret-files-tpm = Зашифрованы, а ключ привязан к чипу безопасности (TPM) этого компьютера.
prot-secret-files-host = Зашифрованы, но ключ привязан к этой установке системы, а не к чипу безопасности. Копия всего диска содержит и ключ.
prot-secret-files-unknown = Зашифрованы и привязаны к этому компьютеру, но тип ключа прочитать не удалось.
prot-secret-files-unreachable = Системная служба учётных данных (systemd-creds) перезапустилась; Vaultkeeper получит к ней доступ после своего перезапуска.
prot-secret-files-unreachable-manual = Системная служба учётных данных (systemd-creds) перезапустилась; Vaultkeeper получит к ней доступ, когда вы его перезапустите.
prot-secret-files-failing = Сейчас токены входа нельзя ни прочитать, ни сохранить.
prot-secret-files-no-creds = Зашифрованы, но не привязаны к этому компьютеру: systemd-creds не работает.

prot-sandbox-title = Песочница приложения
prot-sandbox-protects = Ограничивает файлы и программы, доступные самому Vaultkeeper, чтобы через его ошибку нельзя было добраться до ключей SSH или профиля браузера.
prot-sandbox-full = Вкл. Vaultkeeper видит только свои файлы и систему.
prot-sandbox-partial = Вкл., но это ядро применяет лишь часть правил (Landlock ABI { $abi }).
prot-sandbox-not-requested = Выкл. Пока необязательна, так как не даёт открывать и файлы вне папок Vaultkeeper.
prot-sandbox-no-landlock = Вы её включили, но в этом ядре нет Landlock.
prot-sandbox-failed-prefix = Вы её включили, но применить не удалось:

prot-kernel-title = Кто подключается
prot-kernel-protects = Проверяет, какая программа на другом конце каждого соединения (браузер, командная строка, SSH), чтобы никто не выдал себя за часть Vaultkeeper.
prot-kernel-none = Это ядро не может определить подключающиеся программы.
prot-kernel-peer-pidfd = Программы определяются более старой проверкой ядра (ядро старше 6.13).
prot-kernel-pidfd-get-info = Каждую подключающуюся программу определяет само ядро.

prot-runtime-dir-title = Личная папка для соединений
prot-runtime-dir-protects = Держит внутренние соединения Vaultkeeper в папке, доступной только вам и стираемой при выходе из системы.
prot-runtime-dir-active = Используется личная папка вашего сеанса.
prot-runtime-dir-off = Нет личной папки сеанса.

prot-wayland-title = Изоляция экрана и клавиатуры
prot-wayland-protects = Другие приложения не могут записывать нажатия клавиш или читать окна Vaultkeeper, что позволяла старая система X11.
prot-wayland-active = Работает в сеансе Wayland.
prot-wayland-off = Это не сеанс Wayland.

prot-clipboard-title = Скопированные пароли
prot-clipboard-protects = Не даёт скопированным паролям попасть в историю буфера обмена и стирает их через заданное время.
prot-clipboard-off = Копирование недоступно.
prot-clipboard-secret = Скопированное помечается как секретное, и менеджеры буфера обмена его пропускают.
prot-clipboard-portal = Копирование идёт через системное разрешение на доступ к буферу обмена.
prot-clipboard-plain = Используется обычный буфер обмена: программа истории может записать скопированное. Оно всё равно стирается вовремя.

prot-lock-sleep-title = Блокировка вместе с компьютером
prot-lock-sleep-protects = Блокирует хранилище при сне, выключении или блокировке экрана, чтобы оно не оставалось открытым.
prot-lock-sleep-off = Vaultkeeper не получает сигналов блокировки и сна. Таймер «Блокировать через» работает.
prot-lock-sleep-screensaver = Vaultkeeper узнаёт о блокировке экрана, но не о сне или выключении.
prot-lock-sleep-logind = Vaultkeeper узнаёт о сне, выключении и блокировке экрана.

prot-tray-title = Значок в трее
prot-tray-protects = Быстрый доступ с панели.
prot-tray-active = Показан в трее панели.
prot-tray-off = В этой среде нет трея. Используйте сочетание клавиш или меню приложений.

prot-portal-title = Портал рабочего стола
prot-portal-protects = Открывает ссылки и окна выбора файлов и регистрирует сочетания через систему.
prot-portal-active = Подключён.
prot-portal-off = Не запущен: ссылки, сочетания и окна выбора файлов могут не работать.

prot-notifications-title = Уведомления
prot-notifications-protects = Сообщает, когда Vaultkeeper отклонил запрос.
prot-notifications-active = Показываются как уведомления рабочего стола.
prot-notifications-off = Нет службы уведомлений: отказы видны только в окне и журнале.

prot-hotkey-title = Глобальные сочетания
prot-hotkey-protects = Открывают Vaultkeeper из любого приложения.
prot-hotkey-compositor = Заданы вами в конфигурации композитора (см. «Клавиши» выше).
prot-hotkey-portal = Зарегистрированы в системе.

prot-unknown-active = Используется.

## Protection catalog remedies
remedy-title-enable = Как включить
remedy-title-fix = Как исправить
remedy-title-nothing = Ничего делать не нужно
remedy-title-tray = Как получить значок в трее
remedy-title-sandbox = Включить песочницу
remedy-title-kernel = Обновить ядро
remedy-title-tpm = Привязать к чипу безопасности

remedy-bpf-enroll-1 = Нажмите «Зарегистрировать…» и введите пароль администратора.
remedy-bpf-enroll-2 = Или выполните в терминале: vaultkeeper security enroll
remedy-bpf-install-1 = Скопируйте команду и выполните в терминале; она запросит пароль.
remedy-bpf-install-2 = Перезапустите Vaultkeeper.
remedy-bpf-install-note = Нужен Linux 6.12 или новее с bpf в списке LSM ядра.
remedy-bpf-not-registered = Перезапустите Vaultkeeper. Если не помогло, причина сбоя регистрации указана в журнале.
remedy-run-in-terminal = Выполните в терминале: { $command }
remedy-restart = Перезапустите Vaultkeeper.
remedy-memory-read = Закройте указанный выше отладчик или программу и перезапустите Vaultkeeper.
remedy-runtime-dir = Войдите через обычный экран входа или задайте XDG_RUNTIME_DIR=/run/user/$(id -u) перед запуском Vaultkeeper.
remedy-lock-sleep-screensaver = В этой среде делать ничего не нужно: на случай сна есть «Блокировать через».
remedy-lock-sleep-1 = В Sway или Hyprland настройте блокировку при простое через систему: loginctl lock-session
remedy-lock-sleep-2 = См. «Lock on Linux» в руководстве (на английском).
remedy-clipboard = Используйте среду, где буфер обмена распознаёт секреты (KDE, Sway, Hyprland), или в GNOME разрешите доступ к буферу обмена при следующем копировании.
remedy-portal-1 = Установите xdg-desktop-portal и модуль для вашего рабочего стола (-gnome, -kde, -hyprland или -wlr).
remedy-portal-2 = Выйдите из системы и войдите снова.
remedy-notifications-omarchy = Перезапустите оболочку Omarchy: в ней работает служба уведомлений.
remedy-notifications-other = Запустите службу уведомлений (mako или dunst в Sway и Hyprland).
remedy-sandbox-1 = Создайте файл ~/.config/environment.d/vaultkeeper.conf с одной строкой: VAULTKEEPER_LANDLOCK=1
remedy-sandbox-2 = Выйдите из системы и войдите снова.
remedy-sandbox-3 = Откройте этот список снова: у «Песочница приложения» должно быть «Активно».
remedy-sandbox-note-1 = Чтобы сначала попробовать, закройте Vaultkeeper и выполните: VAULTKEEPER_LANDLOCK=1 vaultkeeper
remedy-sandbox-note-2 = При включённой песочнице прикрепляйте файлы из ~/.cache или папок Vaultkeeper.
remedy-sandbox-note-3 = В Sway добавьте также «export VAULTKEEPER_LANDLOCK=1» в ~/.profile.
remedy-sandbox-partial = Для полной песочницы обновите ядро. Больше ничего не нужно: известные этому ядру правила применяются.
remedy-sandbox-no-landlock-1 = Проверьте: cat /sys/kernel/security/lsm (в списке должно быть «landlock»)
remedy-sandbox-no-landlock-2 = Если его нет, добавьте lsm=landlock,<текущий список> в командную строку ядра или используйте стандартное ядро дистрибутива.
remedy-sandbox-no-landlock-3 = Перезагрузите компьютер.
remedy-sandbox-failed = В системе менять нечего. Перезапустите Vaultkeeper; если повторится, отправьте журнал.
remedy-sandbox-failed-why = В системе менять нечего. Перезапустите Vaultkeeper; если повторится, отправьте журнал. { $why }
remedy-creds-unreachable = Vaultkeeper перезапустится сам через несколько минут после блокировки хранилища и закрытия окон; или закройте и запустите его снова.
remedy-creds-unreachable-manual = Закройте и снова запустите Vaultkeeper.
remedy-tpm-1 = Проверьте, есть ли чип: systemd-creds has-tpm2
remedy-tpm-2 = Если чип в прошивке есть, но выключен, включите «TPM 2.0» (он же fTPM или PTT) в настройках UEFI. В виртуальной машине добавьте виртуальный TPM.
remedy-tpm-3 = Перезапустите Vaultkeeper: он ищет чип только при запуске. Данные на диске сохраняют старый ключ до следующего сохранения; чтобы привязать их сейчас, выйдите из аккаунта и войдите снова.
remedy-tpm-note = Чипа нет совсем: делать ничего не нужно. Данные остаются зашифрованными; полное шифрование диска даёт то же, что дал бы чип.
remedy-key-memory = Секретная память недоступна в этом ядре. Уберите secretmem.enable=0 из командной строки ядра или используйте ядро с CONFIG_SECRETMEM, затем перезагрузитесь.
remedy-key-memory-omarchy = Секретная память недоступна в этом ядре. Уберите secretmem.enable=0 из командной строки ядра или используйте ядро с CONFIG_SECRETMEM, затем перезагрузитесь. В Omarchy: измените KERNEL_CMDLINE в /etc/default/limine и выполните sudo omarchy-refresh-limine.
remedy-kernel-omarchy = Обновите ядро до 6.13 или новее: загрузите linux-omarchy, linux или linux-lts командой sudo omarchy kernel set linux-omarchy
remedy-kernel-distro = Обновите ядро до 6.13 или новее: загрузите стандартное ядро дистрибутива.
remedy-kernel-other = Обновите ядро до 6.13 или новее.

## Daemon & OS user-facing copy
daemon-hotkey-waiting = ожидание подтверждения сочетаний в системном окне
daemon-hotkey-quick-panel = Открыть Quick Panel Vaultkeeper
daemon-hotkey-generator = Открыть генератор паролей Vaultkeeper
daemon-hotkey-new-send = Создать Send в Vaultkeeper
daemon-ssh-purpose-git = подпись коммита git
daemon-ssh-purpose-file = подпись файла
daemon-ssh-purpose-generic = подпись
daemon-ssh-purpose-forwarded = { $signing } через пересылку агента
daemon-ssh-purpose-agent-forwarding = пересылка агента
daemon-ssh-start-failed = Не удалось запустить агент SSH: { $error }
daemon-browser-start-failed = Не удалось запустить интеграцию с браузерами: { $error }
daemon-safari-socket-taken = Возможно, другая программа вмешивается в соединение с Safari. Если сообщение появится снова, отключите Safari в настройках браузеров.
daemon-browser-unverified = непроверенный браузер
daemon-browser-reason-fill-card = заполнить карту ({ $browser })
daemon-browser-reason-passkey = использовать passkey ({ $browser })
daemon-browser-reason-fill-login = заполнить логин ({ $browser })
daemon-browser-save-locked = хранилище заблокировано
daemon-browser-save-logged-out = вход не выполнен
daemon-browser-save-read-only = запись только для чтения
daemon-browser-save-rejected = сервер не принял изменение

os-biometrics-invalidated-windows = Windows Hello был сброшен после включения · разблокируйте мастер-паролем и включите снова
os-biometrics-invalidated-other = отпечатки изменились после включения · разблокируйте мастер-паролем и включите снова
os-biometrics-not-set-up-windows = Windows Hello не настроен. Откройте Параметры > Учётные записи > Варианты входа, настройте «ПИН-код (Windows Hello)» и повторите.
os-biometrics-not-set-up-other = Touch ID не настроен. Добавьте отпечаток в Системных настройках и повторите.
os-biometrics-unlock-reason = разблокировать хранилище
os-settings-not-read = Настройки не прочитаны: { $error }
os-settings-not-saved = Настройки не сохранены: { $error }
os-startup-cannot-start = Vaultkeeper не может запуститься
os-startup-refusal-windows = Папка данных Vaultkeeper небезопасна, поэтому Vaultkeeper не запустится.

    { $refusal }

    Удалите эту запись из разрешений или восстановите папку из надёжной копии, затем снова запустите Vaultkeeper.

os-startup-refusal-linux = Папка данных Vaultkeeper небезопасна, поэтому Vaultkeeper не запустится.

    { $refusal }
    Удалите ссылку или исправьте владельца папки либо восстановите её из надёжной копии, затем снова запустите Vaultkeeper.

os-tray-way-omarchy = перезапустите оболочку Omarchy: в ней работает трей
os-tray-way-ubuntu = включите расширение Ubuntu AppIndicators в «Расширениях»
os-tray-way-fedora = установите gnome-shell-extension-appindicator и включите его в «Расширениях»
os-tray-way-gnome = установите и включите расширение AppIndicator
os-tray-way-kde = добавьте виджет «Системный лоток» на панель Plasma; трей встроен
os-tray-way-sway = добавьте модуль трея на панель (`tray` в Waybar или `tray_output` в swaybar)
os-tray-way-hyprland = добавьте модуль трея на панель (`tray` в Waybar или трей вашей оболочки)
os-tray-way-other = запустите узел StatusNotifierItem (модуль трея панели или расширение AppIndicator в GNOME)

os-security-key-timeout = Ни один зарегистрированный ключ безопасности не ответил вовремя
os-security-key-not-registered = Этот ключ безопасности не зарегистрирован для этого аккаунта
os-security-key-failed = Не удалось использовать ключ безопасности
os-security-key-no-pin = Этот ключ не может проверить PIN, которого требует сервер
os-security-key-short-answer = Ключ безопасности прислал неполный ответ
os-security-key-connection-lost = Связь с ключом безопасности потеряна
os-security-key-challenge-too-large = Запрос для ключа безопасности слишком большой
os-security-key-cred-id-too-large = Слишком большой идентификатор учётных данных
os-security-key-no-answer = Ключ безопасности не дал ответа
os-security-key-no-key-named = Ключ безопасности не назвал свой ключ
os-security-key-ble-off = Bluetooth выключен: включите его, чтобы использовать ключ Bluetooth
os-security-key-ble-no-paired = Нет подключённого ключа Bluetooth: сначала подключите его в системных настройках Bluetooth
os-security-key-ble-no-fido = У ключа Bluetooth нет пригодной службы FIDO
os-security-key-ble-no-fido-service = У ключа Bluetooth нет службы FIDO
os-security-key-ble-bluetooth-unauth = Bluetooth не работает на этом компьютере
os-security-key-ble-bluetooth-mac-unauth = Разрешите Vaultkeeper использовать Bluetooth: Системные настройки, Конфиденциальность и безопасность, Bluetooth
os-security-key-ble-lost = Связь с ключом Bluetooth потеряна
os-security-key-ble-no-answer = Ключ Bluetooth не ответил

## Record fields & bank account types
record-field-bank-name = Банк
record-field-name-on-account = Владелец счёта
record-field-account-type = Тип счёта
record-field-account-number = Номер счёта
record-field-routing-number = Код банка
record-field-branch-number = Номер филиала
record-field-pin = PIN
record-field-swift-code = Код SWIFT
record-field-iban = IBAN
record-field-bank-contact-phone = Телефон банка
record-field-date-of-birth = Дата рождения
record-field-issuing-country = Страна выдачи
record-field-issuing-state = Регион выдачи
record-field-issuing-authority = Кем выдан
record-field-issue-date = Дата выдачи
record-field-expiration-date = Действует до
record-field-license-class = Категория прав
record-field-given-name = Имя
record-field-surname = Фамилия
record-field-sex = Пол
record-field-birth-place = Место рождения
record-field-nationality = Гражданство
record-field-passport-type = Тип паспорта
record-field-national-id = Личный номер
record-account-type-checking = Расчётный
record-account-type-savings = Сберегательный
record-account-type-cd = Депозит
record-account-type-loc = Кредитная линия
record-account-type-investment = Инвестиционный / брокерский
record-account-type-money-market = Денежный рынок
record-account-type-other = Другой

## Backup, login with device and emergency access problems
error-backup-already-running = Создание резервной копии или восстановление уже идёт
error-backup-no-password = Сначала задайте пароль копии в Настройках
error-backup-empty-password = Пароль резервной копии не может быть пустым
error-backup-unreadable-password = Сохранённый пароль копии больше не читается (ключ аккаунта изменился); задайте его снова в Настройках
error-backup-folder-unavailable = Папка копий { $detail } недоступна
error-backup-read-back-differs = Записанная копия не совпала при проверке
error-backup-not-password-protected = Это не экспорт с паролем
error-backup-not-afile = Выберите файл
error-backup-not-an-export = Этот файл — не копия Bitwarden или { -app-name }, не база KeePass и не экспорт CSV
error-backup-too-large = Этот файл слишком велик
error-backup-own-zip = Этот zip — не экспорт Bitwarden. Для копии { -app-name } выберите файл .json: zip вложений найдётся рядом
error-backup-unreadable-file = { -app-name } не может прочитать этот файл. При включённой песочнице (Linux) выберите файл в папке копий
error-backup-other-key = Этот аккаунт не может открыть этот зашифрованный экспорт: он создан другим аккаунтом или организацией либо до смены ключа этого аккаунта. Экспортируйте снова с защитой паролем
error-backup-zip-compression = { -app-name } не может прочитать сжатие этого zip; используйте zip в том виде, в каком его записал Bitwarden или { -app-name }
error-backup-zip-unreadable = Не удалось прочитать zip: { $detail }
error-backup-csv-columns = { -app-name } не знает столбцов этого файла CSV. Первая строка должна их называть: как минимум password и ещё name, username или url
error-backup-csv-quote = В строке { $row } этого файла CSV есть незакрытая кавычка
error-backup-keepass-version = Импортировать можно только базы KeePass 2 (.kdbx версии 3 или 4); сначала сохраните базу в этом формате
error-backup-keepass-unreadable = Эта база KeePass повреждена или использует функцию, которую { -app-name } не знает
error-backup-keepass-kdf = Разблокировка этой базы KeePass требует слишком много времени или памяти. Уменьшите параметры формирования ключа в KeePass и сохраните базу снова
error-restore-stop-locked = хранилище было заблокировано
error-restore-stop-offline = сервер был недоступен
error-restore-stop-session-ended = сервер завершил сеанс
error-restore-stop-rate-limited = сервер пока не принимает новые запросы
error-device-login-unknown-device = Сервер не принял запрос входа с этого устройства. Он принимает их только с устройства, где уже входили в этот аккаунт: войдите один раз с мастер-паролем и проверьте адрес почты
error-device-login-denied = Запрос входа отклонён или истёк. Создайте новый
error-device-login-expired = Запрос входа истёк. Создайте новый
error-device-login-old-approver = Запрос одобрило слишком старое для такого входа приложение. Одобрите его в свежей версии Bitwarden или веб-хранилище
error-device-login-unconfirmed = Вход на этом устройстве выполнен через другое устройство, поэтому изменения недоступны, пока ключ хранилища не подтверждён. Заблокируйте хранилище и разблокируйте его мастер-паролем
error-device-login-key-mismatch = Ключ хранилища, полученный при входе через устройство, не совпадает с тем, который открывает ваш мастер-пароль. Возможно, сервер сам ответил на запрос, или ключи аккаунта с тех пор изменились. Выйдите из аккаунта и войдите с мастер-паролем
error-device-login-wrong-key = Одобренный ключ не открывает ни одной записи на сервере, поэтому вход отклонён. Войдите с мастер-паролем
error-emergency-no-private-key = У аккаунта нет пары ключей шифрования, поэтому экстренный доступ недоступен
error-emergency-key-changed = Ключ контакта не тот, что вы сверяли. Ничего не отправлено; откройте контакт снова
error-emergency-not-approved = Восстановление ещё не одобрено
error-emergency-view-only = Этот контакт может только смотреть хранилище, но не забрать его
error-emergency-takeover-only = Этот контакт может только забрать аккаунт, но не смотреть хранилище
error-emergency-no-key-from-server = Сервер не прислал ключ хранилища
error-emergency-unreadable-public-key = Сервер прислал нечитаемый открытый ключ
error-emergency-no-email-from-server = Сервер не прислал почту аккаунта

## Auto-type and system errors
autotype-layout-missing = в текущей раскладке нет некоторых символов; смените её или скопируйте
autotype-layout-switch = переключите раскладку на { $layout }, чтобы ввести этот логин, или скопируйте его
autotype-layout-unknown = не во всех раскладках есть все символы; лучше скопируйте
autotype-layout-per-window = при раскладке для каждого окна все раскладки должны иметь все символы; скопируйте
autotype-locked-modifier = зафиксированный модификатор вроде Caps Lock изменит текст; выключите его
autotype-layout-unchecked = не удалось проверить раскладку; лучше скопируйте ({ $reason })
autotype-unavailable = Автоввод недоступен: { $reason }
autotype-stopped = Автоввод остановлен: { $reason }
autotype-dialog-dismissed = Автоввод остановлен: окно доступа к клавиатуре закрыто
autotype-already-running = Автоввод уже идёт
autotype-untypable = Автоввод остановлен: в тексте есть символ, который нельзя ввести
autotype-cannot-start = Автоввод остановлен: не удалось начать ввод
autotype-main-thread = Автоввод должен запускаться в главном потоке
autotype-no-key-events = Не удалось создать события клавиш
autotype-app-quit = Автоввод остановлен: { $app } — закрыто
autotype-stopped-no-key-events = Автоввод остановлен: не удалось создать события клавиш
os-private-key-unusable = Непригодный закрытый ключ: { $error }
os-not-web-address = Не веб-адрес: { $text }
os-link-scheme = Открываются только ссылки http и https: { $scheme }
os-link-not-opened = Не удалось открыть ссылку: { $error }
os-not-shortcut = Не сочетание клавиш: { $error }
os-link-portal-refused = Портал не принимает эту ссылку: { $error }
os-paired-browsers-not-saved = Не удалось обновить подключённые браузеры
copy-abandoned = копирование прервано
os-security-key-no-host = В адресе сервера нет хоста
os-security-key-other-site = Сервер запросил вход ключом на другой сайт, а не на { $host }
os-security-key-foreign-appid = Сервер прислал AppID ключа безопасности, который не относится к { $host }
hook-unavailable = Недоступно: { $what }
hook-cancelled = отменено
autotype-not-activated = Автоввод остановлен: { $app } — окно не вышло на передний план
autotype-front-changed = Автоввод остановлен: на передний план вышло другое приложение
autotype-modifiers-held = Автоввод остановлен: были зажаты клавиши-модификаторы
os-link-no-portal = нет портала: откройте { $url } сами

## Why auto-type could not type; shown inside autotype-stopped and autotype-unavailable
autotype-why-portal-runtime = не удалось запустить среду портала ({ $error })
autotype-why-no-portal = нет портала RemoteDesktop ({ $error })
autotype-why-portal-silent = портал RemoteDesktop не ответил вовремя
autotype-why-portal-no-keyboard = портал RemoteDesktop не даёт клавиатуру
autotype-why-not-granted = доступ к клавиатуре не выдан ({ $error })
autotype-why-no-keyboard-access = сеанс запущен без доступа к клавиатуре
autotype-why-keysym = keysym вне допустимого диапазона
autotype-why-no-answer = { $what }: нет ответа вовремя
autotype-why-call-failed = { $what }: сбой ({ $error })
autotype-why-no-wayland = нет соединения Wayland для ввода ({ $error })
autotype-why-registry = сбой реестра Wayland ({ $error })
autotype-why-no-seat = композитор не даёт seat
autotype-why-keyboard-refused = композитор отклонил виртуальную клавиатуру ({ $error })
autotype-why-compositor-silent = композитор не ответил вовремя
autotype-why-keymap-large = раскладка слишком большая
autotype-why-connection-broke = связь с композитором прервалась ({ $error })
autotype-why-keymap-share = не удалось передать раскладку ({ $what }: { $error })
autotype-why-no-virtual-keyboard = в композиторе нет виртуальной клавиатуры (zwp_virtual_keyboard_v1 есть в композиторах на wlroots, таких как Sway и Hyprland)
autotype-why-both = { $first }; { $second }
autotype-why-thread = поток ввода неожиданно завершился
autotype-why-no-data-dir = нет папки данных ({ $error })

## Record field names inside "… copied"
copy-label-record-bank-name = банк
copy-label-record-name-on-account = владелец счёта
copy-label-record-account-type = тип счёта
copy-label-record-account-number = номер счёта
copy-label-record-routing-number = код банка
copy-label-record-branch-number = номер филиала
copy-label-record-pin = PIN
copy-label-record-swift-code = код SWIFT
copy-label-record-iban = IBAN
copy-label-record-bank-contact-phone = телефон банка
copy-label-record-first-name = имя
copy-label-record-middle-name = отчество
copy-label-record-last-name = фамилия
copy-label-record-license-number = номер прав
copy-label-record-date-of-birth = дата рождения
copy-label-record-issuing-country = страна выдачи
copy-label-record-issuing-state = регион выдачи
copy-label-record-issuing-authority = кем выдан
copy-label-record-issue-date = дата выдачи
copy-label-record-expiration-date = срок действия
copy-label-record-license-class = категория прав
copy-label-record-given-name = имя
copy-label-record-surname = фамилия
copy-label-record-sex = пол
copy-label-record-birth-place = место рождения
copy-label-record-nationality = гражданство
copy-label-record-passport-number = номер паспорта
copy-label-record-passport-type = тип паспорта
copy-label-record-national-id = личный номер

## Dates. The month is the form used next to a day; { $year } and { $day } are plain digits
date-month-1 = янв.
date-month-2 = февр.
date-month-3 = мар.
date-month-4 = апр.
date-month-5 = мая
date-month-6 = июн.
date-month-7 = июл.
date-month-8 = авг.
date-month-9 = сент.
date-month-10 = окт.
date-month-11 = нояб.
date-month-12 = дек.
date-day-month = { $day } { $month }
date-day-month-year = { $day } { $month } { $year }
date-with-time = { $date }, { $time }

## Notices from the daemon about browsers
daemon-browser-file-restored = Файл подключения { $browser } был изменён и восстановлен
daemon-browser-save-failed = Не удалось сохранить логин: { $error }
daemon-browser-never-save-failed = Не удалось запомнить выбор

## Refused PINs, generator options and TOTP keys
error-invalid-pin = Неверный PIN (осталось попыток: { $left })
error-gen-length = Длина пароля — от 5 до 128
error-gen-minimums = Минимумы — от 0 до 9
error-gen-no-set = Включите хотя бы один вид символов
error-gen-too-short = Сумма минимумов больше длины пароля
error-gen-words = В парольной фразе должно быть от 3 до 20 слов
error-gen-totp-uri = Ключ аутентификатора — это обычный ключ или адрес otpauth://totp
error-gen-totp-no-secret = В адресе otpauth нет секрета
error-gen-totp-algorithm = Ключ аутентификатора использует неподдерживаемый алгоритм
error-gen-totp-digits = В коде аутентификатора должно быть от 1 до 10 цифр
error-gen-totp-period = Период аутентификатора — положительное число секунд
error-gen-totp-empty = Ключ аутентификатора пуст
error-gen-totp-base32 = В ключе аутентификатора недопустимые символы

## Names used when the system gives none
name-previous-window = предыдущее окно
name-ssh-key = ключ SSH
name-unknown-process = неизвестный процесс
name-some-app = Приложение
autotype-windows-blocked = Windows заблокировала нажатия; возможно, приложение запущено от имени администратора
autotype-needs-wayland = Автовводу нужен сеанс Wayland; в сеансах X11 он не работает

## Security key PIN errors
os-security-key-pin-blocked = PIN ключа безопасности заблокирован: сбросьте ключ, чтобы использовать его снова
os-security-key-pin-replug = Слишком много неверных PIN: выньте ключ и вставьте снова
os-security-key-fingerprint-blocked = Проверка отпечатка на этом ключе заблокирована: используйте PIN
os-security-key-pin-short = Слишком короткий PIN
os-security-key-pin-long = Слишком длинный PIN
os-security-key-pin-refused = Ключ безопасности отклонил PIN
os-open-link-failed = Не удалось открыть ссылку ({ $error })

## Why a protection is not in effect; the English text is what the probe reports
prot-why-creds-stopped = systemd-creds перестал работать после запуска Vaultkeeper: { $a }
prot-why-creds-not-installed = systemd-creds не установлен
prot-why-creds-version-failed = сбой systemd-creds --version: { $a }
prot-why-creds-too-old = systemd { $a } слишком стар для systemd-creds --user (нужен { $b })
prot-why-creds-encrypt = systemd-creds не может зашифровать: { $a }
prot-why-creds-decrypt = systemd-creds не может расшифровать: { $a }
prot-why-creds-round-trip = проверка systemd-creds вернула другие данные
prot-why-creds-null-key = systemd-creds использовал нулевой ключ, который ничего не защищает
prot-why-creds-timeout = systemd-creds не завершился вовремя
prot-why-creds-signal = сбой systemd-creds (завершён сигналом)
prot-why-creds-exit-status = сбой systemd-creds (код выхода { $a })
prot-why-bpf-no-lsm = в списке LSM ядра нет bpf ({ $a })
prot-why-bpf-stopped = служба vaultkeeper-bpf остановлена
prot-why-bpf-abi = у установленного помощника ABI { $a }, у этой сборки { $b }; запустите его обновление
prot-why-bpf-self-test = самопроверка не пройдена: { $a }
prot-why-bpf-not-tested = самопроверки не было с запуска Vaultkeeper; перезапустите его
prot-why-bpf-status-file = файл состояния не читается: { $a }
prot-why-bpf-measure = не удалось измерить эту сборку: { $a }
prot-why-bpf-cat-timeout = cat не завершился за секунду
prot-why-dumpable = процесс допускает дампы памяти
prot-why-traced = процесс { $a } отслеживает Vaultkeeper
prot-why-unknown-paths = неизвестна домашняя папка или путь к файлу vaultkeeper
prot-why-not-applied = не применено при запуске
prot-why-apply-failed = не удалось применить: { $a }
prot-why-no-portal-clipboard = приложение не предоставило буфер обмена портала
prot-why-no-runtime-dir = XDG_RUNTIME_DIR не задан
prot-why-no-wayland-display = WAYLAND_DISPLAY не задан
prot-why-cannot-connect = не удалось подключиться к { $a }: { $b }
prot-why-wrong-owner = владелец { $a } — uid { $b }, а не { $c }
prot-why-wrong-mode = у { $a } режим { $b }, а не 700
prot-why-not-tmpfs = { $a } не в tmpfs
prot-why-not-directory = { $a } — не папка

## Names inside "Copied …"
copy-label-name = имя
copy-label-company = компания
copy-label-address = адрес
copy-label-ssn = СНИЛС / SSN
copy-label-cardholder = имя владельца
copy-label-brand = тип карты
copy-label-expires = срок действия
copy-label-fingerprint = отпечаток

## SSH agent and keys
daemon-ssh-already-running = другой агент SSH уже использует { $path }
daemon-ssh-not-a-socket = { $path } существует и не является сокетом
daemon-ssh-cannot-prepare = не удалось подготовить { $path }: { $error }
daemon-ssh-pipe-service = OpenSSH Authentication Agent в Windows уже запущен и занимает канал агента SSH. Чтобы использовать агент { -app-name }, выполните в PowerShell от имени администратора: { $commands } — затем снова включите агент SSH.
daemon-ssh-pipe-other = Канал агента SSH в Windows уже занят другой программой ({ $pipe }). Закройте её и снова включите агент SSH.
os-ssh-key-not-generated = Не удалось создать ключ SSH: { $error }
ssh-import-not-a-key = это не закрытый ключ
ssh-import-format = неподдерживаемый формат ключа: { $format }
ssh-import-algorithm = неподдерживаемый алгоритм ключа: { $algorithm }
ssh-import-passphrase = ключ зашифрован, нужна парольная фраза
ssh-import-wrong-passphrase = неверная парольная фраза
ssh-import-encrypted-pem = зашифрованные ключи PEM и PKCS#8 не поддерживаются; сначала уберите парольную фразу, например командой { $command }
ssh-import-malformed = повреждённый или неподдерживаемый закрытый ключ ({ $kind })

## Biometrics and autostart
os-biometrics-account-changed = активный аккаунт изменился
os-biometrics-bad-account = неожиданный id аккаунта { $id }
os-biometrics-no-data = у этого аккаунта ещё нет локальных данных; сначала войдите
os-biometrics-not-removed = Не удалось убрать { $biometric }: { $error }
os-autostart-failed = Не удалось изменить запуск при входе: { $error }

## Reasons and fixes from the probes and the system
why-bpf-cat-failed = другой сбой cat: { $a }
why-cannot-write = не удалось записать { $a }: { $b }
why-bpf-cat-not-run = не удалось запустить /bin/cat: { $a }
why-traced-at-start = процесс { $a } отслеживает Vaultkeeper и может читать его память; закройте эту программу или отладчик и запустите Vaultkeeper снова
why-memory-unconfirmed = Vaultkeeper не смог убедиться, что другие программы не читают его память: { $a }
fix-kernel-omarchy = загрузите linux-omarchy, linux или linux-lts (6.13 или новее): sudo omarchy kernel set linux-omarchy
fix-kernel-stock = загрузите стандартное ядро дистрибутива (6.13 или новее)
fix-kernel = загрузите ядро 6.13 или новее
fix-runtime-dir = войдите через менеджер сеансов (logind) или выполните export XDG_RUNTIME_DIR=/run/user/$(id -u)
fix-wayland-ubuntu = войдите в сеанс «Ubuntu» (Wayland)
fix-wayland-omarchy = запустите Hyprland через UWSM (так по умолчанию в Omarchy)
fix-wayland = войдите в сеанс Wayland; X11 не поддерживается
fix-bpf-omarchy = В списке LSM ядра ({ $a }) нет bpf. Добавьте его через drop-in Limine и перезагрузите компьютер:
fix-bpf-ubuntu = В списке LSM ядра ({ $a }) нет bpf. Добавьте lsm={ $b } в GRUB_CMDLINE_LINUX_DEFAULT в файле /etc/default/grub, затем:
fix-bpf-fedora = В списке LSM ядра ({ $a }) нет bpf. Добавьте его и перезагрузите компьютер:
fix-bpf-other = В списке LSM ядра ({ $a }) нет bpf. Добавьте bpf в список lsm= командной строки ядра в загрузчике (имеющиеся записи оставьте: lsm={ $b },bpf), перезагрузите компьютер и запустите установку снова.
fix-bpf-install-again = Затем запустите установку снова.
fix-bpf-reboot-install-again = Перезагрузите компьютер и запустите установку снова.
why-clipboard-portal-stopped = процесс портала буфера обмена остановился
why-clipboard-portal-silent = портал буфера обмена не ответил
why-clipboard-owner-silent = владелец буфера обмена не ответил
why-clipboard-refused-recently = доступ через портал буфера обмена недавно отклонён
why-clipboard-dialog-dismissed = окно доступа к буферу обмена закрыто
why-clipboard-no-portal = нет портала RemoteDesktop: { $a }
why-clipboard-portal-old = портал RemoteDesktop версии { $a } не поддерживает буфер обмена
why-clipboard-not-granted = разрешение не выдано: { $a }
why-clipboard-no-access = сеанс запущен без доступа к буферу обмена
why-path-not-text = путь к программе не в UTF-8: { $a }
why-no-config-home = не заданы ни XDG_CONFIG_HOME, ни HOME
why-no-executable = не удалось найти запущенный файл программы
why-enroll-not-installed = защита BPF не установлена; установите её: sudo "$(command -v vaultkeeper)" security install
why-enroll-path = путь к файлу программы — не текст
why-enroll-silent = нет ответа на запрос регистрации
why-enroll-not-authorized = нет прав: { $a }
why-folder-reparse-point = { $a } — точка повторного анализа
why-folder-owner = владелец { $a } — uid { $b }, а не этот пользователь
why-folder-owner-windows = владелец { $a } — { $b }, а не пользователь или администраторы
why-folder-foreign-access = { $a } даёт доступ: { $b }
why-folder-symlink = { $a } — символическая ссылка
why-folder-unchecked = не удалось проверить { $a }: { $b }
why-no-answer-in-time = { $a }: нет ответа вовремя
why-failed = { $a }: сбой: { $b }
why-secret-store = хранилище секретов: { $a }
why-keychain = ошибка связки ключей: { $a }
why-creds-not-started = не удалось запустить systemd-creds: { $a }
why-creds-io = ошибка ввода-вывода systemd-creds: { $a }
why-creds-too-large = данные превышают предел systemd-creds в { $a } байт
why-creds-token-wrapped = токен зашифрован через systemd-creds, а он недоступен
why-secret-no-key = для этого аккаунта не загружен ключ
why-secret-undecryptable = сохранённый секрет не расшифровать; войдите снова
why-random-failed = сбой генератора случайных чисел ОС: { $a }

## A refused start
refusal-heading = { -app-name } не запустится: нет обязательной защиты.
refusal-item = { $name }: { $seen } — { $fix }
refusal-item-no-fix = { $name }: { $seen }
refusal-not-available = недоступно
refusal-ways = Запустите всё равно один раз с { $skip } или примите эти проблемы для всех запусков с { $accept }.
refusal-bpf-not-enrolled = Эта сборка { -app-name } не зарегистрирована в защите BPF, которая не пускает неизвестные программы в папку { -app-name }.
refusal-bpf-enroll-failed = Регистрация не удалась: { $error }
refusal-bpf-enroll = Зарегистрируйте её:  { $command }
refusal-bpf-enroll-sudo = или без окна пароля:  { $command }
refusal-bpf-binary = <путь к vaultkeeper>
refusal-bpf-traced = Защита BPF отклоняет этот { -app-name }, хотя он зарегистрирован: он запущен под отладчиком, strace или супервизором seccomp. Запустите его обычным способом.
refusal-bpf-still-refused = папка всё ещё недоступна после регистрации
chain-name-kernel = Ядро
chain-name-runtime-dir = Папка сеанса
chain-name-wayland = Сеанс Wayland
chain-name-key-memory = Ключи в памяти

## Feature names in "… is not available"
feature-auto-type = Автоввод
feature-opening-links = Открытие ссылок
feature-security-key = Ключ безопасности
feature-security-key-access = Доступ к ключу безопасности
feature-touch-id = Touch ID
feature-touch-id-enrolment = Включение Touch ID
feature-windows-hello = Windows Hello

browser-unverified = Непроверенный браузер
copy-no-clipboard = буфер обмена недоступен
