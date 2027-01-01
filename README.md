<h1 align="center">🚀 agy-manager</h1>
<p align="center">
  <b>Легковесный и мощный менеджер окружения Antigravity (обход региональных ограничений на Windows, Linux и macOS — x64 и arm64; профили аккаунтов на Windows и macOS; мониторинг квот в Windows)</b>
</p>

<p align="center">
  <b>Русский</b> | <a href="README.en.md">English</a>
</p>

<p align="center">
  <a href="https://microsoft.com/windows"><img src="https://img.shields.io/badge/OS-Windows-0078D6?style=flat-square&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0iI2ZmZiIgZD0iTTAgMGgxMXYxMUgwem0xMyAwaDExdjExSDEzek0wIDEzaDExdjExSDB6bTEzIDBoMTF2MTFIMTN6Ii8%2BPC9zdmc%2B" alt="OS - Windows"></a>
  <a href="https://www.linux.org"><img src="https://img.shields.io/badge/OS-Linux-FCC624?style=flat-square&logo=linux&logoColor=white" alt="OS - Linux"></a>
  <a href="https://www.apple.com/macos"><img src="https://img.shields.io/badge/OS-macOS-000000?style=flat-square&logo=apple&logoColor=white" alt="OS - macOS"></a>
  <a href="https://en.wikipedia.org/wiki/AArch64"><img src="https://img.shields.io/badge/Arch-x64_%7C_arm64-4B5563?style=flat-square" alt="Arch - x64 | arm64"></a>
  <a href="https://python.org"><img src="https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python - 3.8+"></a>
  <a href="https://github.com/QNIX-Dev/eligibility-antigravity-patcher"><img src="https://img.shields.io/badge/Core_Deps-None-brightgreen?style=flat-square" alt="Core Dependencies - None"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow?style=flat-square" alt="License - MIT"></a>
</p>

---

## 📌 Содержание

- [✨ Возможности](#features)
- [🚀 Быстрый старт](#quick-start)
- [🔓 Патчинг региональных ограничений](#bypass)
  - [⚡ Новый unified-вход (Antigravity 2.40+ / CLI 1.6+)](#unified-login)
- [👥 Менеджер профилей авторизации и мониторинг квот](#accounts)
- [🔍 Детали реализации (под капотом)](#details)
- [⚠️ Важные примечания](#warnings)
- [📄 Лицензия](#license)

---

## <a id="features"></a>✨ Возможности

`agy-manager` объединяет в себе ключевые инструменты для комфортной разработки в экосистеме Antigravity:

- 🔓 **Обход региональных ограничений:** Отключение локальных заглушек доступности ("not available in your location") во всех ключевых компонентах (CLI, App, IDE и расширение для IDE).
- 👥 **Менеджер профилей авторизации и мониторинг квот:** Безопасное сохранение и быстрое переключение профилей в офлайне (Windows), запуск независимых изолированных профилей desktop-приложения (macOS), а также онлайн-отслеживание квот (5-часовые и недельные окна для групп моделей Gemini, Claude и GPT).
- 🎨 **Интерактивный TUI:** Удобное консольное меню для управления патчами и профилями на базе библиотек `rich` и `questionary` с автоматическим отображением сводной таблицы квот прямо на главном экране.
- ⚡ **Ядро без зависимостей:** Все основные консольные команды (патчинг, управление профилями и проверка квот) работают исключительно на стандартной библиотеке Python без сторонних пакетов.
- 🛡️ **Безопасность и откат:** Патчер ищет ровно одну исходную или уже изменённую сигнатуру только в исполняемых секциях PE/ELF/Mach-O, проверяет резервную копию и результат каждой записи и автоматически откатывается при ошибке. Оригинальные файлы сохраняются как `*.agybak`; в macOS состояние подписи `.app` дополнительно сохраняется как соседний каталог `*.app.agysignbak`.
- ⚙️ **Умный автопоиск:** Автоматическое сканирование реестра Windows, системного PATH, переменных окружения и путей Scoop, стандартных путей установки в Linux (`/opt`, `~/.local/share` и др.), а также `.app`-бандлов в macOS (`/Applications`, `~/Applications`) для динамического обнаружения установленных приложений.
- 🧬 **Устойчивость к обновлениям и архитектурам:** Поиск уникальных сигнатур инструкций через регулярные выражения вместо привязки к статическим смещениям, плюс отдельные сигнатуры под каждую архитектуру (x86-64 и aarch64) — один и тот же патч работает и на Intel-, и на ARM-сборках.

---

## <a id="quick-start"></a>🚀 Быстрый старт

### 1. Склонируйте репозиторий и перейдите в каталог

```bash
git clone https://github.com/QNIX-Dev/eligibility-antigravity-patcher.git
cd eligibility-antigravity-patcher
```

### 2. Выберите режим работы

#### Вариант А: Интерактивный TUI (рекомендуется)

Запуск полноценного интерактивного интерфейса со сводкой статусов патчей и мониторингом квот для управления патчами и аккаунтами:

1. **Установите зависимости:**
   ```bash
   pip install -r requirements.txt
   ```
2. **Запустите agy-manager:**
   ```bash
   python manager.py
   ```

*(Интерфейс поддерживает навигацию стрелочками, выбор пробелом и подтверждение по Enter).*

---

#### Вариант Б: Консольный CLI (без зависимостей)

Работает полностью на стандартной библиотеке Python (установка сторонних пакетов не требуется). Позволяет автоматизировать действия и управлять окружением напрямую из терминала.

| Команда | Описание |
| :--- | :--- |
| `python manager.py status` | Проверить статус патча для всех приложений. |
| `python manager.py patch` | Пропатчить все найденные приложения. |
| `python manager.py restore` | Восстановить все приложения из оригинальных бэкапов. |
| `python manager.py patch <cli\|app\|ide\|extension>` | Пропатчить только выбранные приложения. |
| `python manager.py accounts <область> <действие> [параметры]` | Управление профилями (Windows и macOS) и мониторинг квот (подробнее см. ниже). |

> [!TIP]
> Если ваше приложение установлено в нестандартную директорию, вы можете вручную указать путь к нему:
> ```bash
> python manager.py --path-cli "D:\CustomTools\agy.exe" patch cli
> # Либо для бэкенда расширения:
> python manager.py --path-extension "D:\CustomTools\agy.exe" patch extension
> ```

> [!NOTE]
> В macOS патчинг, восстановление и откат бинарников выполняются через атомарную замену файлов, избегая записи на месте в подписанные executable. Требуются права на запись в содержащий каталог. Если `Operation not permitted` сохраняется даже с `sudo`, изменения внутри bundle может блокировать защита App Management. Откройте **Системные настройки → Конфиденциальность и безопасность → Управление приложениями (App Management)**, разрешите доступ терминалу (или редактору), перезапустите его и повторите попытку (`sudo` не выдаёт эти разрешения). Закройте Antigravity перед патчингом и запустите его заново после завершения.
>
> **Подпись в macOS выполняется автоматически:** патчер применяет изменения, создаёт ad-hoc подпись для изменённых Mach-O (`agy` и `language_server`), подписывает `.app`-бандл и проверяет результат через `codesign`. После успешной подписи с выбранных приложений рекурсивно снимается карантин (`com.apple.quarantine`), чтобы Gatekeeper не блокировал локально изменённый код. Каталоги `*.app.agysignbak` сохраняют исходные подписи для возможности полного `restore`.

> [!WARNING]
> **Electron и Library Validation в macOS.** До записи патча проверяются флаги подписи и entitlements приложения. Если Library Validation включена, а исключение отсутствует, патчер останавливается: ad-hoc подпись основного executable теряет Team ID и может быть несовместима с подписью Electron Framework. Ошибка чтения метаданных или entitlements также останавливает патч. Для явного разрешения загрузки библиотек с другой подписью или без неё в выбранном приложении используйте:
> ```bash
> python manager.py --macos-disable-library-validation patch ide
> ```
> Флаг действует только для `patch`/`menu` на macOS и добавляет `com.apple.security.cs.disable-library-validation=true` только основному executable выбранного Electron `.app`, если исключение необходимо. Остальные entitlements, identifier, флаги подписи и Hardened Runtime сохраняются; frameworks и helpers не переподписываются. После подписи entitlements перечитываются и проверяются; ошибка вызывает откат. `restore` возвращает исходную подпись и entitlements из `*.app.agysignbak` после восстановления последнего пропатченного target. Для исправления уже пропатченной копии можно повторить CLI-команду с флагом.
>
> Исключение ослабляет проверку загружаемых библиотек только для этого executable, а не глобально. Успешный `codesign --verify` подтверждает подпись, но не гарантирует запуск приложения. Проверяйте патч, запуск и последующее восстановление на отдельной копии `.app`; полноценная проверка запуска требует macOS.

---

## <a id="bypass"></a>🔓 Патчинг региональных ограничений

Патчер нейтрализует локальные проверки доступности и переводит клиенты в соответствующие успешные ветки выполнения.

> [!NOTE]
> Изменения затрагивают только локальную логику клиентов. Этот инструмент **не** создаёт серверные права, не обходит серверную авторизацию и не открывает доступ к платным функциям: итоговая доступность моделей и функций по-прежнему определяется ответами сервера.

### <a id="unified-login"></a>⚡ Важно: новый unified-вход (Antigravity 2.40+ / CLI 1.6+)

> [!IMPORTANT]
> Начиная с **Antigravity 2.40+** и **CLI 1.6+**, встроенная кнопка входа использует новый поток единой сессии (`unifiedLoginFlow`). В нём клиент после получения OAuth-токена сразу запрашивает лицензию/тариф на сервере Google (`license_required`) и отклоняет аккаунты из неподдерживаемых регионов ещё **до** классической локальной проверки `PersonalAuthValidator.Validate`.

`agy-manager` закрывает это сразу на двух уровнях:

1. **Дополнительный бинарный патч (основной способ):** для `cli`, `app` и `extension` (x64 и arm64) патчер автоматически отключает unified-логин: в `app`/`extension`/`cli` — функцию `authclient.unifiedLoginEnabled`, а в `cli` дополнительно переводит все заинлайненные вызовы `cli/env/env.IsOnOrDefault("AGY_UNIFIED_LOGIN", true)` в `default=false`. После этого штатный вход внутри всех клиентов снова идёт по классическому OAuth-потоку, который проходит через пропатченный гейт доступности (при этом явный `AGY_UNIFIED_LOGIN=1` сохраняет работоспособность).
   - Если вы уже патчили приложение старой версией `agy-manager`, просто обновите репозиторий (`git pull`) и повторно выполните `python manager.py patch` — менеджер увидит недостающие гейты и аккуратно допатчит только их, сохранив исходный `.agybak`.
   - На старых сборках без соответствующих символов дополнительные гейты безопасно пропускаются.
2. **Внешний контур авторизации (запасной способ):** команда [`python manager.py accounts cli-app login`](#login) (и пункт **Sign in with Google** в TUI) выполняет классический OAuth-вход напрямую из `manager.py` и записывает токен в классический слот ОС. Это страховка на случай, если Google в будущих версиях полностью удалит классический поток из встроенного входа, а также готовое решение для SSH/headless-машин.

### Поддерживаемые приложения

| Идентификатор | Приложение | Метод патчинга | Маркер поиска |
| :---: | :--- | :--- | :--- |
| **`cli`** | **Antigravity CLI** (`agy` / `agy.exe`) | Бинарный патч `agy` / `agy.exe`: нейтрализует локальный гейт `hasValidAuth` (ветка `eligible`) и отключает `unifiedLoginEnabled` в новых сборках. | `agy` / `agy.exe` |
| **`app`** | **Antigravity App** (Electron / WSL Remote) | Бинарный патч Go-бэкенда `language_server` / `language_server.exe`: нейтрализует гейт `hasValidAuth` (успешная ветка) и отключает `unifiedLoginEnabled` в новых сборках. | `resources/bin/language_server` / `resources/bin/language_server.exe` / `~/.antigravity-server/bin/<version>/language_server` |
| **`ide`** | **Antigravity IDE** (VS Code) | Патч минифицированного `main.js`, нейтрализующий локальный auth-гейт и выбирающий укороченную ветку аутентификации. | `resources/app/out/main.js` |
| **`extension`** | **Antigravity Extension** (расширение) | Бинарный патч Go-бэкенда `agy` (`--hub`): нейтрализует гейт `hasValidAuth` (успешная ветка) и отключает `unifiedLoginEnabled` в новых сборках. | `.gemini/bin/agy` / `.gemini/bin/agy.exe` |

> [!NOTE]
> **Поддержка платформ:** Патчи `cli`, `app`, `ide` и `extension` поддерживают Windows, Linux и macOS. Патч `cli` содержит отдельные x64- и arm64-сигнатуры машинного кода и автоматически выбирает нужную по архитектуре исполняемого файла. Патч `app` устроен так же: x64-сигнатура предназначена для Windows x64, Linux x64 и Intel macOS, а отдельная arm64-сигнатура — Windows ARM64, Linux arm64 и macOS на Apple Silicon. Сигнатуры App проверены на сборках 2.40.0 для Windows, Linux и macOS обеих архитектур; выбирается архитектура самого бэкенда, а не операционной системы. Патч `ide` изменяет JavaScript и поэтому использует одну архитектурно-независимую сигнатуру на всех платформах. Патч `extension` повторно использует проверенные x64- и ARM64-гейты App, подтверждённые на бэкенде agy 1.5.30 (Windows x64 и macOS ARM64). Проверка запуска расширения и нативной подписи на macOS ещё требуется.
>
> В Linux автопоиск сканирует стандартные префиксы установки (`/opt`, `/usr/share`, `/usr/lib`, `~/.local/share`, `~/.local/bin`, каталог лаунчера `antigravity` и `antigravity-ide` из `PATH`), а для `app` также находит бэкенд WSL Remote в `~/.antigravity-server/bin/<version>/language_server` (выбирая самую новую версию, если нативный App не установлен). В macOS сканируются `.app`-бандлы в `/Applications` и `~/Applications` (бинарники лежат внутри `Contents/Resources/`); после патча подпись обновляется в порядке «изнутри наружу», а общий bundle подписывается только после всех выбранных targets. Для `extension` автопоиск сканирует каталог `~/.gemini/bin/` независимо от системного `PATH`. Для нестандартных путей укажите их вручную с помощью флагов командной строки (например, `--path-cli` или `--path-extension`). Перед патчем закройте приложения, чтобы избежать блокировок файлов. Управление аккаунтами и проверка квот (`accounts`) поддерживают сохранённые авторизации в Windows; macOS поддерживает изолированные desktop-профили. `accounts cli-app login` работает в Windows, Linux и macOS (macOS Keychain пока не проверялся на живой macOS).

> Автопоиск CLI отдаёт приоритет `agy` из `PATH`, даже если другая установка изменена позднее. Остальные пути используются как запасные; явно заданный `--path-cli` имеет приоритет над автопоиском.

> При установке CLI через Homebrew в macOS или из пакета Linux-дистрибутива (например, CachyOS) `agy` может быть shell-обёрткой. Менеджер читает распознанные статические обёртки без запуска и находит указанный в них бинарник (из того же каталога версии Caskroom в macOS или ELF-бинарник в Linux, например `/usr/lib/antigravity-cli/agy`). Если обёртку не удалось распознать или бинарник отсутствует, она остаётся заблокированной: укажите реальный бинарник через `--path-cli`. Саму обёртку менеджер не патчит.

> Статус `patched` означает только распознавание изменённой сигнатуры в локальном файле. Он не подтверждает запуск приложения, доступность аккаунта или получение квот; эти проверки при сканировании не выполняются.

---

## <a id="accounts"></a>👥 Менеджер профилей авторизации и мониторинг квот

Позволяет работать с несколькими аккаунтами без повторного входа через браузер: в Windows — через сохранение и быстрое переключение сессий плюс мониторинг квот; в macOS — через создание независимых изолированных профилей desktop-приложения. Вход через Google, выполненный самим патчером (`login`, Windows, Linux и macOS), нужен для аккаунтов, которым отказывает встроенный вход приложений 2.40+.

### macOS: независимые профили desktop-приложения

На **Apple Silicon (Antigravity 2.19.1)** можно одновременно запускать несколько окон приложения с разными Google-аккаунтами. Для каждого профиля создаётся отдельная локально подписанная копия приложения (`~650 МБ`) со своим состоянием окон, настройками, историей и приватным файлом авторизации в `~/.gemini/agy-profile-<hash>`.

```bash
python manager.py accounts app create work     # Создать новый профиль
python manager.py accounts app open work       # Запустить окно профиля (войдите в нужный аккаунт)
python manager.py accounts app list            # Список профилей
python manager.py accounts app repair work     # Обновить профиль до актуального формата изоляции
```

> [!TIP]
> - **Управление:** Создавать, запускать и обновлять профили можно как через команды выше, так и через меню **Manage accounts** в интерактивном TUI. Запускайте без `sudo`.
> - **Изоляция:** Профили хранятся в `~/Library/Application Support/agy-manager/profiles/`. Учётные данные и история полностью изолированы от основного приложения.
> - **Обновление старых профилей:** Если профиль был создан до изоляции имён файлов авторизации, закройте его окно и выполните `repair <имя>` — это обновит бинарники без потери проектов и диалогов.

### Области управления в Windows
Управление сессиями разделено на две независимые области:
1. **CLI + App + Extension** (используют общий токен доступа в Windows Credential Manager).
2. **IDE** (использует собственные ключи авторизации в SQLite базе данных `state.vscdb` внутри VS Code).

Это разделение позволяет независимо переключать профили для разных инструментов, запрашивать их квоты и избегает конфликтов блокировки файлов.

### Мониторинг квот в реальном времени (Windows)
Функция проверки квот обращается напрямую к внутреннему сервису квот Google (`daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary`) через стандартную библиотеку Python:
- **Отслеживаемые группы моделей:** 5-часовые и недельные окна для группы **Gemini Models** (`5h` / `weekly`) и сторонних моделей **Claude and GPT** (`5h` / `weekly`).
- **Цветовая индикация состояния:** Обычный остаток подсвечивается зелёным, низкий остаток (20% и меньше) — жёлтым, а исчерпанный лимит (`0% [RATE-LIMITED]`) — красным. Для отключённых квот отображается `unavailable`, а для неподдерживаемых окон — `no data`.
- **Поддержка несохранённых сессий:** Если активная сессия ещё не была сохранена под именем профиля, она отображается как **Current · unsaved** — сохранять профиль для просмотра квот не требуется. Если же активная сессия совпадает с сохранённым профилем, дублирования не происходит: отображается строка профиля с отметкой активности (`●`).
- **Безопасность и автономность:** Запрос квот выполняется строго для чтения, использует OAuth-сессию аккаунта и при необходимости обновляет токен доступа в оперативной памяти без перезаписи данных на диске и без смены активного аккаунта. Ошибка проверки одного профиля изолирована и не скрывает результаты остальных аккаунтов.

### Использование в интерактивном меню (TUI)
Интерактивный TUI запускается по `python manager.py` (или `python manager.py menu`), работает в полноэкранном режиме с поддержкой прокрутки (**PgUp/PgDn**) и адаптивной перерисовкой:
1. **Сводка квот при старте (Windows):** Автоматически опрашивает квоты для всех сохранённых профилей и активных сессий, выводя сводные таблицы прямо на главном дашборде.
2. **Обновление по требованию (Windows):** Пункт **Refresh quotas** в главном меню обновляет данные квот для обеих областей. В macOS и Linux этот пункт скрыт, а дашборд поясняет, что мониторинг квот доступен только в Windows.
3. **Управление через меню аккаунтов (Manage accounts):**
   - **Windows:** выбор области (**CLI + App + Extension** или **IDE**), просмотр таблицы квот и доступные действия (**Check usage / quota**, **Save current login as…**, **Switch to…**, **Rename…**, **Sign in with Google** для **CLI + App + Extension**, **Sign out locally**, **Remove…**).
   - **macOS:** вход через Google (**Sign in with Google (CLI + App + Extension)**), а также создание, запуск, просмотр списка и исправление (`repair`) изолированных desktop-профилей.

### Использование в командной строке (CLI)

- **macOS (профили desktop):** `python manager.py accounts app <create|open|list|repair> [имя]`
- **Windows (сессии и квоты):** `python manager.py accounts <cli-app|ide> <действие> [параметры]`
- **Windows, Linux и macOS (вход):** `python manager.py accounts cli-app login [--no-browser] [--port <port>] [--timeout <seconds>]`

> [!NOTE]
> Область `cli-app` объединяет CLI, App и Extension, использующие общую авторизацию.

| Действие (Windows) | Пример команды | Описание |
| :--- | :--- | :--- |
| `usage [имя]` | `python manager.py accounts cli-app usage` | Получить подробную сводку квот (остаток процентов, таймер и время сброса) для всех сохранённых профилей и активной сессии (или конкретного профиля). |
| `list` (или `ls`) | `python manager.py accounts cli-app list` | Список сохранённых профилей для выбранной области с отметкой активного (`●`). |
| `save <имя>` | `python manager.py accounts cli-app save work` | Сохранить текущую активную сессию под указанным именем. |
| `use <имя>` (или `switch`) | `python manager.py accounts cli-app use personal` | Переключиться на сохранённый профиль. |
| `logout` | `python manager.py accounts cli-app logout` | Выйти из текущей сессии локально (чтобы войти в другой аккаунт). |
| `rename <старое> <новое>` | `python manager.py accounts cli-app rename work personal` | Переименовать сохранённый профиль. |
| `rm <имя>` | `python manager.py accounts cli-app rm work` | Удалить сохранённый профиль. |
| `current` (или `who`) | `python manager.py accounts cli-app current` | Показать имя текущего активного профиля. |
| `login` | `python manager.py accounts cli-app login` | Выполнить вход через Google вне приложения и сохранить классические учётные данные (Windows, Linux и macOS). См. [Вход через Google](#login). |

### <a id="login"></a>Вход через Google из патчера

Начиная с Antigravity 2.40+ приложение по умолчанию входит через поток *единой сессии* (unified session), и запрос тарифа в этом потоке отклоняет аккаунты, которые блокирует и проверка региона (`license_required`, «Your current account is not eligible…»). Актуальный бинарный патч для `cli`, `app` и `extension` автоматически отключает `authclient.unifiedLoginEnabled` (возвращая встроенный вход к классическому потоку, где работает пропатченный `PersonalAuthValidator.Validate`). Команда `login` остаётся доступной для headless/SSH-окружений и как запасной внешний вход через классический OAuth (`language_server`, его публичный installed-app клиент, PKCE, обратный вызов на loopback):

| Платформа | Классические учётные данные, которые записывает `login` |
| :--- | :--- |
| Windows | Запись в Credential Manager `gemini:antigravity` (общая для CLI + App + Extension); слот и маркер единой сессии очищаются |
| macOS | Запись в macOS Keychain (`service="gemini"`, `account="antigravity"`, формат `zalando/go-keyring` через `/usr/bin/security -i`); слот `antigravity-unified` и маркер единой сессии очищаются. При `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` пишутся оба файловых слота: `~/.gemini/jetski-standalone-oauth-token` (App / Extension) и `~/.gemini/antigravity-cli/antigravity-oauth-token` (CLI) |
| Linux | Оба классических файловых слота (права 0600): `~/.gemini/jetski-standalone-oauth-token` (App / Extension / `language_server`) и `~/.gemini/antigravity-cli/antigravity-oauth-token` (CLI `agy` 1.6+); прежние файлы и маркеры единой сессии в обоих каталогах сохраняются как `*.agybak-<timestamp>` |

```bash
python manager.py accounts cli-app login                 # открывает браузер
python manager.py accounts cli-app login --no-browser    # печатает URL для браузера на другой машине
python manager.py accounts cli-app login --port 41769 --timeout 600
```

> [!NOTE]
> - Сначала закройте Antigravity (пока он запущен, токен кэшируется в памяти), после входа перезапустите его. Каждый target (`cli`, `app`, `extension`) нужно патчить отдельно.
> - **Машины без браузера (SSH-remote):** запустите с `--no-browser`, откройте напечатанный URL в любом браузере, войдите и вставьте в приглашение адрес, на который перешёл браузер (`http://127.0.0.1:<port>/auth/callback?...`), или только код. Машина должна иметь доступ к `accounts.google.com` и `oauth2.googleapis.com`.
> - Текущий вход заменяется: сохранённый профиль остаётся, несохранённый — нет. В Linux прежний файл токена и файлы единой сессии сохраняются как `*.agybak-<timestamp>`.
> - Токены никогда не печатаются, только замаскированный e-mail. Сохраняемый формат — тот, который принимает App 2.41.1 в обоих слотах; CLI и расширение используют общую учётную запись, но отдельно не тестировались. В Linux с рабочим столом читается keyring, а не файл; запись в macOS Keychain реализована по формату `zalando/go-keyring`, но проверка запуска на живой macOS ещё требуется.

---

## <a id="details"></a>🔍 Детали реализации (под капотом)

<details>
<summary>🛠️ <b>Патч CLI (`agy.exe` Go-бинарник)</b></summary>

CLI проверяет при запуске поле `hasValidAuth` (байт по смещению `+8`) из AuthResult, пришедшего с сервера. Результат определяет выбор ветки `eligible` или локального экрана «Eligibility Check».

1. **Сборки x64:** Патчер находит границы `backend.(*ServerBackend).handleAuthResult.func1` и адрес `backend.IneligibilityFromResult` через таблицу символов Go (`gopclntab`) и сканирует только тело этой функции: `test reg,reg` → `[nop*]` → `je` (eligible) → `cmp byte ptr [reg+8],0` → `[nop*]` → `jne` (eligible) → `[mov rax,reg]` → `[nop*]` → `call IneligibilityFromResult`. Проверяется, что `je` и `jne` ведут на один и тот же адрес ветки `eligible`, а `call` — точно на `IneligibilityFromResult`; стековые смещения после вызова не привязываются, а выравнивающие `NOP` компилятора (mitigation для Intel JCC erratum) пропускаются. Механизм проверен на CLI 1.5.30 для Windows, Linux (glibc и musl) и macOS, а также на CLI 1.5.32 для Linux x64. Похожая проверка внутри `IneligibilityFromResult` остаётся нетронутой.
2. При нулевом `hasValidAuth` выполнение без патча проваливается дальше и печатает ошибку. Патч заменяет `cmp byte ptr [reg+8],0` на `test reg,reg` (+`NOP`): так как `reg` здесь гарантированно не равен нулю, переход `jne` всегда уводит выполнение в ветку «eligible».
3. В результате локальный гейт всегда выбирает ветку `eligible` как при первом входе, так и при последующих запусках CLI; серверный ответ и глобальная конфигурация продукта не изменяются.
4. **Сборки arm64** (Windows, Linux и macOS) находят тот же гейт внутри `handleAuthResult.func1` через `gopclntab`: `cbz xB,eligible` → `ldrb wF,[xB,#8]` → `tbnz wF,#0,eligible` → `[mov x0,xB]` → `bl IneligibilityFromResult` (с проверкой совпадения цели `cbz`/`tbnz` и точного адреса `bl`). Патч заменяет загрузку флага на `mov wF,#1` под выделенный компилятором регистр, поэтому существующий `tbnz` всегда выбирает ветку «eligible». Проверено на CLI 1.5.30 для Windows, Linux (glibc и musl) и macOS ARM64, а также на CLI 1.5.32 для macOS ARM64; `MultiGate` автоматически выбирает x64- или arm64-сканер.
5. **Отключение unified-логина (`authclient.unifiedLoginEnabled` и `cli/env/env.IsOnOrDefault`):** В сборках, содержащих `authclient.unifiedLoginEnabled`, патчер находит эту функцию через `gopclntab`, проверяет загрузку литерала `AGY_UNIFIED_LOGIN` и цепочку вызовов `os.Getenv` → `strings.TrimSpace` → `strings.ToLower`, и переписывает пролог проверки стека на немедленный возврат `false` (`xor eax,eax ; ret ; nop` на x64, `mov w0,#0 ; ret` на arm64). В сборках CLI 1.6+ патчер дополнительно находит `cli/env/env.IsOnOrDefault` через `gopclntab`, верифицирует все вызовы с литералом `AGY_UNIFIED_LOGIN` длиной 17 байт (не затрагивая другие флаги вроде `AGY_ENABLE_SHARED_SERVER` или `AGY_CLI_HIDE_LOGO`) и меняет константу `defaultVal` с `true` на `false` (`mov ecx, 1` → `mov ecx, 0` на x64; `orr/movz x2/w2, #1` → `mov x2, xzr` на arm64, а в точках arm64, где компилятор переиспользовал `x2=1` для соседней записи флага вроде `strb w2, [sp, #imm]`, переписывает сам `bl env.IsOnOrDefault` на `mov w0, #0`), не сдвигая адреса вызовов и таблицы GC. Для Android `arm64` ELF дополнительно поддерживается декодирование упакованных релокаций `SHT_ANDROID_RELA` (`APS2`) для точного определения `firstmoduledata.text` после CRT-пролога. Проверено на живых CLI 1.6.1 x64, CLI 1.6.2 Linux arm64 и CLI 1.6.4 Android arm64 (по 47 точек). В старых сборках без этих символов дополнительные гейты безопасно пропускаются; при смешанном состоянии или нераспознанном вызове патч безопасно отменяется.
</details>

<details>
<summary>📦 <b>Патч App (`language_server.exe` Go-бэкенд)</b></summary>

Electron-приложение Antigravity App общается с локальным Go-бэкендом `language_server.exe` по протоколу connect-rpc. Вердикт `hasValidAuth` (байт по смещению `+8` в AuthResult) определяется в единственном корневом месте — функции `authclient.(*PersonalAuthValidator).Validate`.

1. **Сборки x64:** Патчер находит границы `authclient.(*PersonalAuthValidator).Validate` через `gopclntab` и ищет внутри функции уникальную проверку: `cmp byte ptr [reg+8],0` → `[nop*]` → `je` (пропускает успешную ветку) → `mov tmp,[rsp+disp]` → `mov [reg+0x60],tmp`. Поиск не зависит от выбора регистров, стекового смещения (`disp8`/`disp32`) и выравнивающих `NOP` компилятора перед `je` (например, `66 90` в agy 1.6.6/1.6.7). Проверено на App 2.40.0 (Windows, Linux и macOS x64) и agy 1.5.30 / 1.6.6 / 1.6.7.
2. Проверка вместе с переходом перезаписывается на `mov byte ptr [reg+8],1` + `NOP`: флаг принудительно выставляется в `true`, а условный переход устраняется, поэтому выполнение продолжается по успешной ветке.
3. Результат этого валидатора возвращает `GetAuthStatus` и используется функцией логина, поэтому обе точки получают один и тот же принудительно успешный вердикт как при первом входе, так и при последующих перезапусках.
4. **Сборки arm64** (Windows ARM64, Linux arm64, macOS на Apple Silicon) находят тот же гейт внутри `authclient.(*PersonalAuthValidator).Validate` через `gopclntab`: `ldrb wF,[xB,#8]` → `tbz wF,#0,skip` → `ldp/ldr [sp,#imm]` → `stp/str [xB,#0x60]`. Патч переписывает `ldrb;tbz` в `mov wF,#1 ; strb wF,[xB,#8]` под фактические регистры, выделенные компилятором, не привязываясь к стековому смещению. Проверено на App 2.40.0 (Windows, Linux и macOS ARM64) и agy 1.5.30 (Windows, Linux glibc/musl, macOS ARM64); `MultiGate` автоматически выбирает x64- или arm64-сканер.
5. **Отключение unified-логина (`authclient.unifiedLoginEnabled`):** В сборках 2.40+ с `authclient.unifiedLoginEnabled` патчер дополнительно находит эту функцию через `gopclntab`, верифицирует `AGY_UNIFIED_LOGIN` и цепочку `os.Getenv` → `strings.TrimSpace` → `strings.ToLower`, и переписывает вход на возврат `false` (`xor eax,eax ; ret ; nop` на x64, `mov w0,#0 ; ret` на arm64), направляя встроенный вход в классический поток `PersonalAuthValidator.Validate`. На старых сборках без этого символа второй гейт пропускается.
6. **Изоляция авторизации профилей (macOS ARM64):** Патчер находит конструктор пути fallback-токена в backend 2.19.1: `adrp/add x3` → `mov x4,#29` → `stp x3,x4` → `filepath.Join`. Адрес файла вычисляется через сегменты Mach-O, исходная строка проверяется и заменяется на 28-байтовое имя профиля, а длина переписывается на `mov x4,#28`. Неоднозначные или неподдерживаемые сигнатуры останавливают операцию без модификации файла.
</details>

<details>
<summary>🧩 <b>Патч Extension (`agy --hub` Go-бэкенд)</b></summary>

Расширение Google Antigravity запускает загруженный бинарник `agy` с флагом `--hub` и обслуживает интерфейс через локальный HTTP-сервер. Веб-интерфейс вызывает connect-rpc методы `Login` и `GetAuthStatus` language server, проверяет `authResult.hasValidAuth` и при отказе отображает экран недоступности аккаунта.

1. **Сборки x64:** Таргет повторно использует `gopclntab`-сканер App для `authclient.(*PersonalAuthValidator).Validate`: `cmp byte ptr [reg+8],0` → `[nop*]` → `je` → `mov tmp,[rsp+disp]` → `mov [reg+0x60],tmp` (независимо от регистров, смещения в стеке и выравнивающих `NOP` компилятора перед `je`). Проверено на бэкендах agy 1.5.30 (Windows, Linux glibc/musl и macOS x64) и agy 1.6.6 / 1.6.7 (Windows x64).
2. Проверка и условный переход перезаписываются на `mov byte ptr [reg+8],1` + `NOP`: флаг принудительно выставляется в `true`, а выполнение направляется по успешной ветке.
3. В результате методы `Login` и `GetAuthStatus` возвращают положительный вердикт напрямую в интерфейс хаба независимо от терминального гейта обычного CLI.
4. **Сборки ARM64:** Таргет повторно использует `gopclntab`-сканер App для AArch64: `ldrb wF,[xB,#8]` → `tbz wF,#0,skip` → `ldp/ldr [sp,#imm]` → `stp/str [xB,#0x60]`. Замена `ldrb;tbz` на `mov wF,#1 ; strb wF,[xB,#8]` устанавливает флаг и продолжает успешную ветку независимо от распределения регистров и стека. На временных копиях всех официальных сборок agy 1.5.30 (Windows, Linux glibc/musl, macOS ARM64) проверены уникальность совпадения, patch/status/restore, сохранность исходного бэкапа и совместное применение CLI/Extension; после восстановления SHA-256 совпадает с оригиналом. Эти проверки выполнены на Windows; запуск расширения и нативная подпись на macOS ещё не проверены.
5. **Отключение unified-логина (`authclient.unifiedLoginEnabled`):** В сборках с `authclient.unifiedLoginEnabled` дополнительно применяется тот же `gopclntab`-гейт (возврат `false` для x64/arm64), что и для CLI и App.
6. **Запуск `agy --hub` из бинарника CLI:** Таргет `cli` и таргет `extension` намеренно разделены — `cli` патчит терминальный режим, а `extension` патчит встроенный контур `agy --hub` (`PersonalAuthValidator.Validate`). Если вы запускаете `agy --hub` напрямую из бинарника CLI (например, `~/.local/bin/agy`), дополнительно пропатчите его через `python manager.py --path-extension <путь-к-agy> patch extension` — исходный `.agybak` при этом сохранится нетронутым.
</details>

<details>
<summary>💻 <b>Патч IDE (`main.js` VS Code)</b></summary>

1. Патчер находит файл `resources/app/out/main.js` и с помощью регулярного выражения ищет минифицированный шаблон авторизации: `resetIsTierGCPTos\(\),this\.[A-Za-z_\$0-9]+\.isGoogleInternal`.
2. Заменяет его на `resetIsTierGCPTos(),true`, поэтому только эта проверка всегда выбирает внутреннюю укороченную ветку аутентификации; глобальный `isGoogleInternal` остаётся выключенным.
3. Очищает кэши байт-кода VS Code (`CachedData` и `Code Cache/js`) для моментального применения изменений.
</details>

<details>
<summary>👥 <b>Менеджер аккаунтов и квот (хранение сессий и мониторинг)</b></summary>

Механизм переключения аккаунтов работает полностью локально и офлайн, не обращаясь к серверам авторизации (штатный выход из приложения инвалидирует токен на стороне сервера).

1. **Разделение хранилищ:** Токены CLI + App + Extension берутся из Windows Credential Manager (`gemini:antigravity` и `gemini:antigravity-unified` с учётом маркера активного слота `~/.gemini/antigravity-unified-session` в Antigravity 2.41+). Токены IDE вычитываются из SQLite базы данных VS Code `state.vscdb` (ключи `antigravityUnifiedStateSync.*`).
2. **Безопасное хранение:** При сохранении профиля данные шифруются/кодируются и записываются обратно в Credential Manager под уникальным именем с префиксом `agy-manager:account:cli-app:<name>` или `agy-manager:account:ide:<name>`.
3. **Обход лимитов размера:** generic-записи в Credential Manager ограничены размером в 2560 байт, в то время как JSON-сессия IDE может превышать 8 КБ. Профили IDE автоматически шардируются на части по 2000 байт и сохраняются в виде пронумерованных записей (`.../<index>`).
4. **Синхронизация и защита от перезаписи:** Перед применением нового профиля текущий активный профиль автоматически синхронизируется, чтобы сохранить любые ротированные ключи сессии.
5. **Актуальные квоты:** Запрос клиента и схема ответа проверены в Windows x64 CLI 1.5.28 и App 2.39.0. Патчер обращается к endpoint Google `daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary` с заголовком `User-Agent` клиента `aidev_client`, используя только стандартную библиотеку и при необходимости обновляя истёкший OAuth-токен в памяти (для unified-сессий 2.41+ публичная конфигурация `codeassistclient.UnifiedOAuthConfig` извлекается из локального бинарника через `gopclntab`). Сохранённые снимки кредитов/статуса IDE не используются как актуальные квоты. Этот внутренний API может измениться; неподдерживаемые ответы обрабатываются без выдумывания значений квот.
6. **Изоляция профилей macOS:** Для каждого профиля создаётся отдельная копия приложения со своим каталогом данных и файлом токена `~/.gemini/agy-profile-<hash>`. Helper-бинарники получают необходимые entitlements и локальную подпись.
7. **Вход через Google (`login`):** Запрашивает классический набор scope, используемый `language_server` (включая `aicode` — без него `SignOutMissingAICodeScope` сбрасывает сохранённый токен) с PKCE и обратным вызовом на loopback, обменивает код на endpoint токенов Google через тот же транспорт без перенаправлений и со скрытием ошибок, что и клиент квот, и сохраняет `{"token": {access_token, token_type, refresh_token, expiry, expires_in}, "auth_method": "consumer", "id_token_email"}` — без флага `unified` и без `writer_id`. В macOS запись выполняется через `/usr/bin/security -i` (по `stdin`, без передачи токена в аргументах процесса) с префиксом `go-keyring-base64:` из `zalando/go-keyring`, после чего очищаются слот `antigravity-unified` и маркер `~/.gemini/antigravity-unified-session`. В файловом режиме (Linux или macOS с `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`) временные файлы предварительно записываются, `fsync`-ятся и получают права `0600`, после чего атомарно заменяют оба классических слота — `~/.gemini/jetski-standalone-oauth-token` (App / Extension) и `~/.gemini/antigravity-cli/antigravity-oauth-token` (CLI 1.6+), с сохранением прежних файлов и unified-siblings обоих каталогов в `*.agybak-<timestamp>` и удалением общего маркера `~/.gemini/antigravity-unified-session`. Слушатель обратного вызова проверяет `state` и не записывает строку запроса в журнал.
</details>

<details>
<summary>🍎 <b>Подпись кода и Library Validation в macOS</b></summary>

Патчер полностью автоматизирует цепочку создания подписи и разрешений для запуска изменённых приложений на macOS:

1. **Порядок подписи:** Сначала применяются и верифицируются бинарные патчи, затем создаётся ad-hoc подпись для каждого изменённого Mach-O (`agy` и `language_server`), и в последнюю очередь подписывается внешний `.app`-бандл (порядок «изнутри наружу»). Каждая операция верифицируется через `codesign --verify`; при ошибке выполняется откат.
2. **Снятие карантина:** После успешной подписи патчер рекурсивно удаляет атрибут `com.apple.quarantine` с пропатченного `.app` (через API Python либо встроенную утилиту `/usr/bin/xattr`), предотвращая блокировку локально изменённого кода со стороны Gatekeeper.
3. **Electron и Library Validation:** До записи проверяются флаги подписи и entitlements. При активной Library Validation ad-hoc подпись теряет Team ID и конфликтует с Electron Framework. Флаг `--macos-disable-library-validation` добавляет исключение `com.apple.security.cs.disable-library-validation=true` в entitlements основного executable, сохраняя Hardened Runtime и все остальные разрешения.
4. **Резервные копии и откат:** Исходные метаданные подписи и entitlements сохраняются в соседнем каталоге `*.app.agysignbak`. Команда `restore` полностью восстанавливает исходную подпись бандла после отката последнего пропатченного таргета.
</details>

---

## <a id="warnings"></a>⚠️ Важные примечания

- **Совместимость версий:** Работоспособность патчера гарантируется только на **актуальных** версиях приложений. Он завязан на бинарные сигнатуры конкретных сборок, поэтому на устаревших версиях может не находить нужные инструкции и просто ничего не делать — статус отобразится как `unknown`, а файл останется нетронутым (безопасный отказ). В этом случае обновите приложение до последней версии.
- **Сброс при обновлениях:** При обновлении приложений пропатченные файлы будут перезаписаны оригинальными. Достаточно повторно запустить `python manager.py patch`.
- **Блокировка файлов и процессов:** Перед патчингом или переключением аккаунтов обязательно закройте все целевые приложения соответствующей области (CLI, App, IDE или редактор с установленным расширением). В противном случае операционная система заблокирует доступ к файлам, либо запущенное приложение перезапишет восстановленные токены из своего кэша в оперативной памяти.
- **Безопасность токенов:** Учётные данные и профили хранятся в Windows Credential Manager и локальной базе SQLite. При проверке квот access token передаётся только сервису квот Google, а refresh token — только OAuth-сервису Google по HTTPS. Токены и необработанные ответы сервисов не печатаются, перенаправления запрещены, обновлённые учётные данные не записываются обратно в сохранённый или активный профиль. Учётные данные не передаются сторонним сервисам. `login` отправляет код авторизации только в OAuth-сервис Google по HTTPS; слушатель обратного вызова привязан к `127.0.0.1`.
- **Условия использования:** Изменение проприетарного кода приложений может нарушать условия использования (ToS). Данный проект создан исключительно в образовательных целях — используйте его под свою ответственность.

---

## <a id="license"></a>📄 Лицензия

Проект распространяется под лицензией MIT. Подробности см. в файле [LICENSE](LICENSE).
