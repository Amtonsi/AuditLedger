# Сборка установщика AuditLedger для Windows x64

Сборка выполняется в Windows из окружения `.venv`, синхронизированного с `uv.lock`. Требуются NSIS 3.11 и Win64-версия собранного `audit-worker.exe`. Мастер использует экран согласия с MIT и прекращает запуск в тихом режиме. Установка создаёт выделенный экземпляр, рабочие процессы и каталог данных.

1. Соберите [единое руководство](../../docs/manuals/index.md) и нативные компоненты по инструкции ниже.
2. Подготовьте отдельный каталог входных файлов. Возьмите файл `COPYRIGHT` из исходного кода выбранной версии PostgreSQL и сохраните его как `postgres.COPYRIGHT`. В комплект входят нативные `auditledger-server.exe` и `audit-worker.exe`. CPython и приложение на Python в него не включаются.
3. Подготовьте бинарные каталоги PostgreSQL (в тестовом комплекте использована версия 18.6) с `bin`, `lib` и `share`, а также `pg_dump.exe` и `pg_restore.exe` той же редакции. Для age укажите каталог с `age.exe`, `age-keygen.exe` и оригинальной лицензией.
4. Загрузите БДУ и БДА командой `catalog-fetch-bases`. Для полной базы CVE передайте каталог, где есть `cve-baseline.zip` и `cve-baseline.json`. Для опубликованного ФСТЭК архива `vulxml.zip`, сохранённого без обёртки AuditLedger, передайте `--bdu-raw`.
5. Для каждого включаемого профиля Linux сохраните официальный архив в каталоге входных файлов под именем `профиль.xml.bz2` и передайте `--oval профиль`. Допустимые источники определены в `server/src/oval_profiles.rs`. Встроенное правило Windows проверяет подпись SMB.
6. Укажите новый каталог подготовки и каталог результата. Для проверки распакованного комплекта добавьте `--stage-only`. Сборка того же подготовленного комплекта выполняется с `--compile-only`.

### Сборка без путей профиля

Сервер включает готовые агенты обеих платформ. Сначала подготовьте их, затем соберите сервер и исполнитель. В журнале Cargo могут быть абсолютные имена каталогов. Храните журнал отдельно от файлов выпуска.

Для Windows-агента нужен совместимый с Windows 7 набор инструментов. Его корень передаётся через `AUDITLEDGER_TOOLCHAIN_ROOT`. Каталоги `toolchains/rustup-win7`, `toolchains/winlibs-16.2.0` и `.cargo-home` находятся под этим корнем. Следующий пример выполняется из корня исходников. Он предполагает отдельное дерево сборки без прежних артефактов и стандартное расположение `target`.

~~~powershell
$env:AUDITLEDGER_TOOLCHAIN_ROOT = 'C:\Build\Tools'
powershell.exe -NoProfile -File .\installer\agents\cargo-windows-agent.ps1 build --manifest-path windows-agent/Cargo.toml --release --locked --target x86_64-pc-windows-gnu --bin auditledger-agent
if ($LASTEXITCODE) { throw 'Windows agent build failed' }
New-Item -ItemType Directory -Path windows-agent/target/release -Force | Out-Null
Copy-Item -LiteralPath windows-agent/target/x86_64-pc-windows-gnu/release/auditledger-agent.exe -Destination windows-agent/target/release/auditledger-agent.exe
~~~

Для Linux подготовьте `linux-agent/target/x86_64-unknown-linux-gnu/release/auditledger-linux-agent` с зафиксированными зависимостями. При отдельной или перекрёстной сборке укажите в `CARGO_ENCODED_RUSTFLAGS` правила `--remap-path-prefix` для исходников, каталога Cargo, среды компилятора и сборочного каталога. Для зависимостей на C передайте соответствующие `-ffile-prefix-map` через `CFLAGS_x86_64_unknown_linux_gnu`. Перенесите в дерево сборки только полученный исполняемый файл и проверьте его SHA-256.

Сервер и исполнитель требуют актуального Rust с целевой платформой `x86_64-pc-windows-gnu` и компоновщика MinGW. В отдельном сеансе PowerShell с настроенным компилятором выполните следующие команды.

~~~powershell
. .\installer\build-paths.ps1
Set-AuditLedgerBuildPaths -Repository (Get-Location).Path -ToolchainRoot $env:AUDITLEDGER_TOOLCHAIN_ROOT
cargo build --locked --release --target x86_64-pc-windows-gnu -p audit-worker -p auditledger-server --bins --lib
if ($LASTEXITCODE) { throw 'Native build failed' }
~~~

Функция передаёт в Cargo оба варианта разделителя каталогов. В штатной обёртке агента она сохраняет режим совместимости с Windows 7. См. [замену путей в Rust](https://doc.rust-lang.org/rustc/remap-source-paths.html) и [формат переменной Cargo](https://doc.rust-lang.org/cargo/reference/environment-variables.html). Если используются свои каталоги исходников, кеша и распаковки, проверьте их отсутствие в результатах. Повторите сверку после извлечения агентов через `agent-payload`.

При подготовке и компиляции пакета проверяются три нативных файла, включая встроенных агентов. Отдельный сборщик установщиков агентов проверяет каждый извлечённый файл. Если найден путь профиля сборщика или каталога инструментария, пересоберите зависимость с исправленными параметрами. Проверка буквальных строк не гарантирует отсутствие сведений в сжатых данных, ресурсах или внешних файлах отладки.

### Проверка файла Windows

В пакете должен быть `auditledger/windows_rpc.ps1` в UTF-8 с BOM и переводами строк LF. Сервер сверяет его с исходником своей версии, когда выполняет `native-payload-smoke`. Путь к каталогу разработчика больше не используется. Если файл повреждён или отсутствует, восстановите согласованный комплект. Тест целостности не обращается к узлам.

Это устраняет зависимость от длины строки вызова. Для прежней версии одного сценария представление в Base64 занимало 76 144 символа. [Ограничение CreateProcessW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw) составляет 32 767 символов с завершающим нулём.

### Проверка зависимостей PostgreSQL

В сборках MinGW каталог `bin` иногда содержит только часть библиотек. В этом случае передайте при подготовке пакета `--postgres-runtime C:\Build\pg-runtime`. Подготовьте совместимые библиотеки из доверенного комплекта той же архитектуры и проверьте условия распространения. Сборщик копирует только отсутствующие `libcrypto-3-x64.dll`, `libssl-3-x64.dll`, `libiconv-2.dll`, `libintl-8.dll`, `libzstd.dll` и `zlib1.dll`. Уже вложенные версии сохраняются.

При подготовке и перед компиляцией EXE сборщик запускает `initdb`, `postgres`, `pg_ctl`, `psql`, `pg_dump` и `pg_restore` с аргументом `--version`. Рабочая папка и `PATH` указывают на каталог `postgres\bin` внутри пакета. При коде `0xC0000135` проверьте отсутствующие зависимости и заново подготовьте пакет. Проверка запуска не заменяет установку на чистой Windows, импорт каталогов и проверку `/readyz` после перезагрузки.

### Пример сборки

~~~powershell
$stage = 'C:\Build\AuditLedger\staging'
$assets = 'C:\Build\AuditLedger\assets'
.\.venv\Scripts\python.exe installer/windows/build.py --staging $stage --assets $assets `
    --postgres C:\Build\pg17 --pg-tools C:\Build\pg17\bin --age C:\Build\age `
    --server target/x86_64-pc-windows-gnu/release/auditledger-server.exe `
    --worker target/x86_64-pc-windows-gnu/release/audit-worker.exe --bdu C:\Build\data\bdu.zip --bda C:\Build\data\bda.zip `
    --cve C:\Build\data --oval ubuntu-noble --nsis C:\Build\NSIS\makensis.exe --output output/installer
~~~

При раздельной сборке сначала добавьте к команде `--stage-only`. На этом этапе можно опустить `--nsis` и `--output`. Затем соберите установщик из подготовленного каталога.

~~~powershell
.\.venv\Scripts\python.exe installer/windows/build.py --compile-only --staging $stage `
    --nsis C:\Build\NSIS\makensis.exe --output output/installer
~~~

Для изменения руководства, исходных каталогов или контрольных сумм повторите подготовку. Вызов с `--compile-only` использует готовое содержимое `$stage` и отклоняет новые значения `--guide`, `--oval` и контрольных сумм источников. Параметры `--stage-only` и `--compile-only` несовместимы.

В результате создаются EXE и SHA‑256. Редакция CVE, происхождение OVAL и хеши стартовых данных записаны в `catalogs/manifest.json` внутри комплекта. Для распространения используйте собственную Authenticode-подпись, если она предусмотрена вашим процессом выпуска. SHA‑256 служит проверкой целостности файла.

Production payload проверяется fail-closed: БДУ должна содержать не менее **100 000 записей** и занимать не менее **16 MiB**, БДА — не менее **2 500 записей** и **1 MiB**, CVE baseline — не менее **400 000 записей** и **512 MiB**. Это нижние защитные пороги против synthetic или обрезанных входов, а не привязка к дате снимка. Для БДА допускается штатный охват `selection`; охват `complete` от неё не требуется.

Чтобы закрепить конкретные production-источники, при подготовке передайте `--bdu-sha256 <SHA-256>`, `--bda-sha256 <SHA-256>` и `--cve-sha256 <SHA-256>`. Хеш БДУ относится к файлу из `--bdu`, включая исходный `vulxml.zip` при `--bdu-raw`; хеш CVE относится к `cve-baseline.zip`. Неверный формат или несовпадение хеша прекращает сборку. Число записей, размер и SHA‑256 каждого каталога сохраняются в `catalogs/manifest.json`; `--compile-only` требует эти измерения и повторно проверяет пороги, размеры и хеши staged-файлов. Старый staged payload без измерений нужно подготовить заново.

Дополнительные сетевые средства подключаются отдельно. Установщики Nmap/Npcap и Wireshark имеют собственные условия. Оценку OVAL, требующую OpenSCAP, выполняйте на поддерживаемой платформе или используйте доверенный импорт результатов. [Уведомления о компонентах](../../docs/third-party.md).

Для включения Npcap в распространяемый комплект нужны установщик Npcap OEM и право OEM Redistribution. На этапе подготовки передайте вместе `--npcap-oem C:\Build\Npcap\npcap-oem.exe`, `--npcap-sha256 <SHA-256>` и `--npcap-license C:\Build\Npcap\license.txt`. Мастер проверяет подпись и хеш перед запуском. Опция появляется после добавления OEM-комплекта. Драйвер устанавливается отдельным шагом после готовности сервера, с доступом к захвату пакетов для администраторов. Действующий Npcap сохраняется. [Лицензия Npcap OEM](https://npcap.com/oem/) · [Параметры установщика](https://npcap.com/guide/npcap-users-guide.html).
