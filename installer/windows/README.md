# Сборка установщика AuditLedger для Windows x64

Сборка выполняется в Windows из окружения `.venv`, синхронизированного с `uv.lock`. Требуются NSIS 3.11 и Win64-версия собранного `audit-worker.exe`. Мастер использует экран согласия с MIT и прекращает запуск в тихом режиме. Установка создаёт выделенный экземпляр, рабочие процессы и каталог данных.

1. Соберите [единое руководство](../../docs/manuals/index.md) и исполнитель `cargo build --locked --release`.
2. Подготовьте отдельный каталог входных файлов. Сохраните официальную [поставку CPython 3.14.10 x64](https://www.python.org/downloads/release/python-31410/) как `python.zip`. Скрипт проверяет SHA‑256. Сохраните `COPYRIGHT` из официального исходного дерева PostgreSQL 17.12 как `postgres.COPYRIGHT`.
3. Подготовьте бинарные каталоги PostgreSQL 17.12 с `bin`, `lib` и `share`, а также `pg_dump.exe` и `pg_restore.exe` той же редакции. Для age укажите каталог с `age.exe`, `age-keygen.exe` и оригинальной лицензией.
4. Загрузите БДУ и БДА командой `catalog-fetch-bases`. Для полной базы CVE передайте каталог, где есть `cve-baseline.zip` и `cve-baseline.json`. Для опубликованного ФСТЭК архива `vulxml.zip`, сохранённого без обёртки AuditLedger, передайте `--bdu-raw`.
5. Для каждого включаемого профиля Linux сохраните официальный архив в каталоге входных файлов под именем `профиль.xml.bz2` и передайте `--oval профиль`. Допустимые источники определены в `auditledger/oval_profiles.py`. Встроенное правило Windows проверяет подпись SMB.
6. Укажите новый каталог подготовки и каталог результата. Для проверки распакованного комплекта добавьте `--stage-only`. Сборка того же подготовленного комплекта выполняется с `--compile-only`.

~~~powershell
$stage = 'C:\Build\AuditLedger\staging'
$assets = 'C:\Build\AuditLedger\assets'
.\.venv\Scripts\python.exe installer/windows/build.py --staging $stage --assets $assets `
    --postgres C:\Build\pg17 --pg-tools C:\Build\pg17\bin --age C:\Build\age `
    --worker target/release/audit-worker.exe --bdu C:\Build\data\bdu.zip --bda C:\Build\data\bda.zip `
    --cve C:\Build\data --oval ubuntu-noble --nsis C:\Build\NSIS\makensis.exe --output output/installer
~~~

В результате создаются EXE и SHA‑256. Редакция CVE, происхождение OVAL и хеши стартовых данных записаны в `catalogs/manifest.json` внутри комплекта. Для распространения используйте собственную Authenticode-подпись, если она предусмотрена вашим процессом выпуска. SHA‑256 служит проверкой целостности файла.

Дополнительные сетевые средства подключаются отдельно. Установщики Nmap/Npcap и Wireshark имеют собственные условия. Оценку OVAL, требующую OpenSCAP, выполняйте на поддерживаемой платформе или используйте доверенный импорт результатов. [Уведомления о компонентах](../../docs/third-party.md).

Для включения Npcap в распространяемый комплект нужны установщик Npcap OEM и право OEM Redistribution. На этапе подготовки передайте вместе `--npcap-oem C:\Build\Npcap\npcap-oem.exe`, `--npcap-sha256 <SHA-256>` и `--npcap-license C:\Build\Npcap\license.txt`. Мастер проверяет подпись и хеш перед запуском. Опция появляется после добавления OEM-комплекта. Драйвер устанавливается отдельным шагом после готовности сервера, с доступом к захвату пакетов для администраторов. Действующий Npcap сохраняется. [Лицензия Npcap OEM](https://npcap.com/oem/) · [Параметры установщика](https://npcap.com/guide/npcap-users-guide.html).
