# Сборка установщика AuditLedger для Windows x64

Сборка выполняется в Windows из окружения `.venv`, синхронизированного с `uv.lock`. Требуются NSIS 3.11 и Win64-версия собранного `audit-worker.exe`. Мастер использует экран согласия с MIT и прекращает запуск в тихом режиме. Установка создаёт выделенный экземпляр, рабочие процессы и каталог данных.

1. Соберите [единое руководство](../../docs/manuals/index.md) и исполнитель `cargo build --locked --release`.
2. Подготовьте отдельный каталог входных файлов. Возьмите файл `COPYRIGHT` из исходного кода выбранной версии PostgreSQL и сохраните его как `postgres.COPYRIGHT`. В комплект входят нативные `auditledger-server.exe` и `audit-worker.exe`. CPython и приложение на Python в него не включаются.
3. Подготовьте бинарные каталоги PostgreSQL (в тестовом комплекте использована версия 18.6) с `bin`, `lib` и `share`, а также `pg_dump.exe` и `pg_restore.exe` той же редакции. Для age укажите каталог с `age.exe`, `age-keygen.exe` и оригинальной лицензией.
4. Загрузите БДУ и БДА командой `catalog-fetch-bases`. Для полной базы CVE передайте каталог, где есть `cve-baseline.zip` и `cve-baseline.json`. Для опубликованного ФСТЭК архива `vulxml.zip`, сохранённого без обёртки AuditLedger, передайте `--bdu-raw`.
5. Для каждого включаемого профиля Linux сохраните официальный архив в каталоге входных файлов под именем `профиль.xml.bz2` и передайте `--oval профиль`. Допустимые источники определены в `server/src/oval_profiles.rs`. Встроенное правило Windows проверяет подпись SMB.
6. Укажите новый каталог подготовки и каталог результата. Для проверки распакованного комплекта добавьте `--stage-only`. Сборка того же подготовленного комплекта выполняется с `--compile-only`.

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
