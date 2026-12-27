# Испытания

[Проверка QA32 от 27 декабря 2026 года](acceptance/windows-20261227.md) содержит отдельные результаты и контрольные суммы комплекта. Числа и ограничения исходного цикла 1.0.0 ниже сохранены для воспроизведения.

## Текущий воспроизводимый цикл

Ниже **корнем рабочего задания** называется каталог, содержащий `AuditLedger/`, `qa/` и `run-python-test.ps1`, а **корнем проекта** — каталог `AuditLedger/`. Корень запуска указан отдельно для каждой группы: от него зависят относительные пути.

Все числа в этом разделе относятся к текущему циклу испытаний. После изменений кода, зависимостей, сборочных сценариев или тестов команды нужно повторить, а счётчики и отчёты — обновить. Успешный прошлый прогон не переносится автоматически на новую ревизию.

Для candidate 1.0.0 сохранены подтверждённые результаты автоматических наборов. Они не заменяются промежуточными статусами более ранней async-интеграции. **Финальные live-приёмка, чистая установка, ScanOVAL parity и публикация — pending; `release_ready` не заявляется.**

### Планировщик 1.0.0 и lossless-контракт

- Native Rust-планировщик запускает два асинхронных project worker. Два ordinary могут выполняться параллельно, включая задания одного проекта. Ожидающий exclusive не задерживает более поздние ordinary; запущенный exclusive требует отсутствия других активных project operations и блокирует их выдачу до завершения.
- Миграция 050 убирает верхний предел 4 и оставляет `parallelism > 0`; принимаются положительные значения `i32`, включая 1 000. Отдельный unit-тест запускает 1 000 источников и проверяет порядок результатов. **Live-нагрузка на 1 000 узлов — pending**, поэтому значение не следует представлять как подтверждённую production-ёмкость.
- Связанный набор Python parallelism/recovery содержит **18/18 passed**: исправлены принятие положительного `i32`, повторная постановка managed orphan и восстановление ordinary с `NULL worker_slot` при сохранении delegated managed. Targeted-проверка panic в project worker также `GREEN`: `process_next` panic не завершает worker. Полный Python integration candidate 1.0.0 — **73 passed, 3 skipped, 0 failed**, дополнительно **24 subtests passed**. Эти результаты не заменяют финальную live-приёмку — она **pending**.

Сохранённая targeted-команда выполнялась из корня проекта в уже поднятом изолированном PostgreSQL fixture с `AUDIT_TEST_DATABASE_URL` и очищенными временными секретами:

```powershell
.venv/Scripts/python.exe -m unittest -v test_integration.IntegrationTests.test_task_and_profile_parallelism_accept_positive_i32_values test_integration.IntegrationTests.test_claim_project_requeues_managed_orphan_without_finishing_it test_integration.IntegrationTests.test_claim_project_recovers_ordinary_null_slot_but_preserves_delegated_managed test_integration.IntegrationTests.test_claim_project_preserves_delegated_managed_running_without_slot test_integration.IntegrationTests.test_claim_project_allows_two_ordinary_tasks_from_one_project test_integration.IntegrationTests.test_claim_project_skips_blocked_exclusive_for_later_ordinary test_integration.IntegrationTests.test_inventory_reassessment_preserves_source_task_exclusive test_integration.IntegrationTests.test_040_server_tasks_permissions_queue_and_schedule test_integration.IntegrationTests.test_043_window_enforcement_preserves_queued_profile test_integration.IntegrationTests.test_044_shared_profile_and_comparison_use_saved_run_parameters test_integration.IntegrationTests.test_045_dependency_and_exclusive_job_wait_for_their_prerequisites test_integration.IntegrationTests.test_maintenance_window_stop_does_not_release_dependent_task test_integration.IntegrationTests.test_managed_reassessment_uses_saved_facts_and_keeps_history test_integration.IntegrationTests.test_due_first_recurring_start_waits_for_manual_run test_integration.IntegrationTests.test_stale_cancel_form_leaves_the_next_run_queued test_integration.IntegrationTests.test_interrupted_managed_task_keeps_all_committed_snapshots_in_its_result test_integration.IntegrationTests.test_folder_snapshot_history_keeps_committed_progress_after_worker_interruption test_integration.IntegrationTests.test_empty_audit_does_not_release_dependent_task
```

- Отдельный сохранённый прогон Windows agent содержит **180/180 passed** и один ignored synthetic benchmark. PE import/subsystem — **2/2 passed**. SHA-256 candidate agent — `94f6cea1ee5d0e577ab9a6622d74fe1778c45156deaa2bb0e21878de9c28cfdb`.
- `oval_windows_facts` — **61/61 passed**, OVAL related — **94/94 passed**, comparator — **25/25 passed**.
- RPC resume — `GREEN`: checkpoint и уже зафиксированные снимки сохраняются, повторное сохранение идемпотентно. AppX включает framework packages. Defender работает fail-closed и требует полного файлового покрытия. Native installer имеет destructive reinit guard: существующий каталог данных не перезаписывается и не инициализируется повторно.
- Lossless-контракт выделяет 8 МиБ одному agent pass и до 32 768 уникальных ссылок файловых доказательств на downstream-этапе. Проверки выше 12 000 пройдены; при переполнении предела сохраняется fail-closed `partial`.
- В сохранённых attempt20-снимках Windows 10 и Windows 7 раздел `files` завершён без `records_limited`, `continuation_pending=false` и дубликатов ссылок. Общий managed outcome остаётся `partial` из-за других разделов и предупреждений. **Финальная live-приёмка lossless и сравнение производительности — pending.**

### Ограничения Windows 1.0.0

| Платформа | Поддерживаемый сценарий | Ограничения и незавершённые проверки |
|---|---|---|
| Windows XP | Только WSH legacy-сбор и подписанный offline-снимок | Native-агент и серверный EXE не поддерживаются. Сохранённый live guest имеет частичный MSI. ScanOVAL для XP не существует, поэтому XP исключён из parity-цели. |
| Windows 7 SP1 | Native-агент; установщик использует PowerShell 2.0+, WMF 5.1 не нужен; TLS 1.2 в native runtime | PE import/subsystem — статические проверки, не доказательство установки и службы. В attempt20 `files` завершён, другие разделы частичны. Финальные установка, upgrade и live-цикл — **pending**. |
| Windows 10 | Native-агент и серверный EXE x64 | Современные провайдеры используются только при наличии. В attempt20 `files` завершён, но локальные учётные записи, политика и servicing остаются частичными; OVAL/ScanOVAL parity не заявляется. |
| Windows 11 | Native-агент и серверный EXE x64 | Upgrade принят: один UAC, exit code 0 установщика и сценария, SHA-256 `5d9eb7dd7b8782cf0e582581113756e31a8fa0144c0a7da91672aae6bdca5975`, профиль сохранён, служба `Running`, stop/start без orphans, cleanup passed. Чистая установка текущего комплекта, перезагрузка ОС и дополнительные live-циклы — **pending**. |

ScanOVAL для Windows XP не существует. Цель 100 % относится только к same-state Windows 10 и Windows 7 и пока **не достигнута**.

### Python и HTTP

Запуск из корня рабочего задания:

```powershell
powershell run-python-test.ps1 --discover
powershell run-python-test.ps1 --pytest tests/test_http_availability.py
```

Результаты текущего цикла:

- полный unittest-набор: **340 tests**, из них **335 passed** и **5 skipped**, без failures/errors;
- HTTP/availability pytest-набор: **15/15 passed**.

`run-python-test.ps1` передаёт аргументы воспроизводимому runner, который выполняет тесты из корня проекта и поднимает отдельный временный PostgreSQL на loopback с случайным паролем. Такой прогон не использует рабочую БД.

### Rust-сервер и PostgreSQL

Запуск из корня рабочего задания:

```powershell
powershell qa/test-server-unit.ps1
powershell qa/test-server-postgres.ps1
```

Результаты candidate 1.0.0:

- server unit: **333 passed**, **57 ignored**, **0 failed**;
- server PostgreSQL: **58 passed**, **0 failed**, `cleanup_status=passed`; отчёт сохраняется в `qa/evidence/server-postgres-tests.json`. Эти результаты не заменяют финальную live-приёмку и чистую установку — они **pending**.

PostgreSQL-сценарий сначала проверяет создание и удаление временного кластера, затем создаёт новый кластер в уникальном каталоге `%TEMP%`, использует свободный loopback-порт и временные случайные секреты. Тестовая БД, ключи и учётные данные относятся только к этому кластеру. В `finally` сервер останавливается, каталог кластера удаляется, а временные переменные с DSN и паролем очищаются. В отчётах DSN, пароли и токены маскируются. Успешный `cleanup_status` является обязательной частью результата, а не необязательным завершающим шагом.

### Установщик на изолированной базе

Выполните команды в корне репозитория Windows после [сборки сервера и исполнителя](../installer/windows/README.md#сборка-без-путей-профиля). В одной сессии задайте AUDITLEDGER_QA_AGE_DIR с проверенными age.exe и age-keygen.exe и AUDITLEDGER_QA_PG_BIN с комплектом PostgreSQL, у которого рядом с bin есть lib и share. Для тестов нужен тот же набор переменных сборки и компоновщик.

~~~powershell
cargo test --release --locked --offline --target x86_64-pc-windows-gnu -p auditledger-server --test native_installer -- --test-threads=1
if ($LASTEXITCODE) { throw 'Installer test failed' }
cargo test --release --locked --offline --target x86_64-pc-windows-gnu -p auditledger-server --test native_installer_postgres -- --ignored --test-threads=1
if ($LASTEXITCODE) { throw 'PostgreSQL installer test failed' }
~~~

Первая команда проверяет в том числе временную копию сервера без файла Windows, с изменённым файлом и с корректной версией. Вторая поднимает сервер и тестовую базу только на локальных адресах. Она проверяет готовность, канал TLS, права приложения и связь с исполнителем. Каталоги содержат по одной искусственной записи. Проверка завершается после остановки процессов и удаления временного каталога. Для комплекта с полными каталогами отдельно используйте scripts/acceptance/staged-package-smoke.py.

### Windows и Linux agents, PE и UI

Запускайте тесты Windows-агента из корня проекта с настроенным набором инструментов. Обёртка входит в репозиторий и передаёт параметры совместимости зависимостям. [Порядок сборки и проверка путей](../installer/windows/README.md#сборка-без-путей-профиля).

~~~powershell
$env:AUDITLEDGER_TOOLCHAIN_ROOT = 'C:\Build\Tools'
powershell.exe -NoProfile -File .\installer\agents\cargo-windows-agent.ps1 test --manifest-path windows-agent/Cargo.toml --release --locked --offline --target x86_64-pc-windows-gnu
~~~

Результат candidate 1.0.0: **180/180 passed** и один ignored synthetic benchmark для Windows agent после lossless-исправления.

После сборки запустите из корня репозитория проверку исполняемого файла агента. Для первого запуска uv понадобится доступ к [pefile 2024.8.26](https://pypi.org/project/pefile/2024.8.26/). После заполнения кэша можно добавить параметр --offline перед --script. Сам агент при этой проверке не запускается.

~~~powershell
uv run --script scripts/acceptance/check_windows7_agent.py windows-agent/target/release/auditledger-agent.exe
~~~

В выводе есть SHA-256, архитектура, версия подсистемы, количество библиотек и функций. Проверяются x64, подсистема не выше 6.1, обычные и [отложенные импорты PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) из перечня известных несовместимостей. Например, [RoGetActivationFactory](https://learn.microsoft.com/en-us/windows/win32/api/roapi/nf-roapi-rogetactivationfactory) требует Windows 8 или более новую клиентскую ОС. Отдельно проверяйте установку и запуск службы на Windows 7.

Для Linux agent используется уже настроенный локальный Rust toolchain и локальный кэш зависимостей. Запуск из каталога `linux-agent/` проекта:

```sh
cargo test --locked --offline
```

Результат текущего цикла: **31/31 passed**, 0 ignored. Сложные секретные или нестабильные ENV для этой документированной команды не требуются; настройка toolchain не подменяет результат теста и не доказывает поведение ELF на целевой ОС.

UI-набор запускается из корня проекта:

```sh
node --test tests/ui_animation.test.mjs
```

Результат текущего цикла: **11/11 passed**.

UI business matrix: `accepted=true`; **179** static controls, **219** runtime controls, **150** mobile controls и **14** animation checks; **0 failed/unverified**. No-op acceptance подтверждён: `neutral_session_activity_observed_business_writes_zero`. `strict_console_free=false` только из-за **5** внешних сообщений Kaspersky/CSP; application console errors — **0**.

### Дополнительные QA-контракты

Полный QA unittest запускается из каталога `qa/`:

```sh
python -X utf8 -m unittest discover -s . -p 'test_*.py' -v
```

Результат текущего цикла: **137/137 passed**.

Остальные команды запускаются из корня рабочего задания:

```powershell
powershell qa/test_vm_guest_vix.ps1
powershell qa/test_vm_credential.ps1
powershell -Command "Invoke-Pester -Path qa/test_windows11_scheduled_upgrade.Tests.ps1"
python -X utf8 -m unittest qa.test_upload_github_release_resume -v
```

| Сценарий | Результат текущего цикла | Границы результата |
|---|---:|---|
| VMware VIX | **32/32 passed** | Контракты обработки VIX, очистки дескрипторов, одобренных путей и ошибок; не заменяют отдельный живой acceptance в гостевой ОС. |
| DPAPI credentials | **3/3 passed** | Сохранение и повторное чтение тестового credential, отсутствие открытого секрета и ограничительные ACL; временный каталог удаляется. |
| Windows 11 scheduled task | **9/9 passed** | Статические и mock-проверки регистрации и ветвей launcher; успешная живая регистрация задачи этим результатом не подтверждается. |
| Read-only NSIS | **13/13 passed** | Только read-only NSIS-проверки. |
| Controlled + optimized | **2/2 + 2/2 passed** | Отдельные controlled- и optimized-наборы. |
| Build guards | **8/8 passed** | Сборочные защитные контракты. |
| GitHub release upload/resume | **18/18 passed** | Возобновление, контроль хешей, защита от перезаписи, сборка частей и отсутствие токена в выводе; сетевой адаптер заменён in-memory fake, реальная публикация не выполняется. |
| Snapshot verifier | **15/15 passed** | Результат относится только к snapshot verifier. |

### Live-результаты, границы и секреты

- Linux live, **2026-12-23**: сценарий завершён, обработано **333 packages** за **12,752675 s**; verifier реально завершился с `exit 0`. Для `check-config` зафиксировано ограничение доступа при непривилегированном запуске.
- Windows XP legacy live guest: гостевой прогон занял **25,406 s**, offline import выполнен; legacy OVAL — **3/3 true**. MSI — **partial**, **1 error**. ScanOVAL для XP не существует, поэтому результат XP не входит в ScanOVAL parity.
- Windows 11 native upgrade: accepted после одного UAC; installer/script exit code 0; agent SHA-256 `5d9eb7dd7b8782cf0e582581113756e31a8fa0144c0a7da91672aae6bdca5975`; enrollment profile сохранён; `AuditLedgerAgent` — `Running`; stop/start без orphan-процессов; cleanup passed. Evidence: `qa/evidence/native-laptop-upgrade-20/result.json`.

Эти результаты не подтверждают 100 % same-state parity для Windows 10 и Windows 7, полную миграцию или длительную стабильность. Windows XP исключён из parity-цели, поскольку ScanOVAL для XP не существует.

В текущем цикле деструктивные действия на live-контуре не выполнялись: рабочие сервер и БД не изменялись, реальный release не публиковался. Контрактные тесты и временные кластеры не следует описывать как живую приёмку production.

Пароли, токены, закрытые ключи, DSN с паролем и расшифрованные приватные данные в команды, журналы и отчёты не включаются. Временные QA-секреты не являются реквизитами production и должны удаляться или маскироваться описанными сценариями.

VMware Tools/VIX применяется только как QA-механизм доставки и запуска в авторизованных тестовых ВМ. Реальный гостевой сценарий требует доступности VMware Tools до login и операций в гостевой ОС; это не рабочий транспорт установленного agent. После установки agent обращается к серверу самостоятельно по своему защищённому каналу.

## Python и Rust

Для разработки на Python из корня проекта соберите и проверьте `audit-worker`. Здесь Cargo выбирает только пакет исполнителя.

```sh
uv sync --locked
cargo build --locked -p audit-worker
cargo test --locked -p audit-worker
uv run --locked python -m unittest discover -s tests -v
```

Для сборки и тестов `auditledger-server` сначала [подготовьте агенты Windows и Linux](deployment.md#docker-compose). Сервер включает оба исполняемых файла при компиляции. Требования к отдельным проверкам установщика приведены в разделе «Установщик на изолированной базе».

## Движок сверхновой

Сервер отдаёт готовый `auditledger/static/supernova.wasm` из комплекта приложения. После правок в `star-engine` пересоберите модуль.

```sh
rustup target add wasm32-unknown-unknown
cargo rustc -p star-engine --release --locked --target wasm32-unknown-unknown -- -C opt-level=z -C strip=symbols
```

Скопируйте `target/wasm32-unknown-unknown/release/star_engine.wasm` в `auditledger/static/supernova.wasm`.

## Интеграция с PostgreSQL и HTTP

Задайте `AUDIT_TEST_DATABASE_URL` для отдельного тестового экземпляра. Учётной записи нужен `CREATEDB`. Тест создаёт и удаляет только уникальную БД с префиксом `audit_test_`. Для реального сквозного сценария задайте `AUDIT_TEST_WORKER` как абсолютный путь к `target/debug/audit-worker` либо `audit-worker.exe`. Запустите `python -m unittest discover -s tests -v` после активации окружения.

Сценарии используют настоящие запросы к Uvicorn, миграции, CSRF и формы. Проверяются межпроектная видимость, отмена, истечение аренды, повтор, запрет старого fencing token, загрузка и публикация выборок, атомарность при плохих данных, исходные файлы и CSV. Тест исполнения с Rust пропускается при отсутствии бинарника.

При проверке со снимком из Linux QEMU установите `AUDIT_LINUX_TEST_SNAPSHOT` в путь к нему. Данный воспроизводимый образец ожидает `linux.aslr=2` и `linux.ipv4_forwarding=0`. Запуск на нативном Linux использует `capture` для собственного снимка стенда с текущими значениями.

## Контроль производительности без потери покрытия

Для любой оптимизации, на которую ссылаются как на ускорение, обязателен отдельный `compare` сохранённых baseline и candidate. Нельзя признавать выигрыш по одним таймингам или уменьшать набор проверок и собираемых данных ради улучшения показателей.

Запуск из корня рабочего задания:

```sh
python qa/performance_benchmark.py compare --baseline baseline.json --candidate candidate.json --output comparison.json
```

`compare` сопоставляет операции по ОС, длительности и покрытие. Отсутствие ОС, ошибка операции или отличие покрытия делает результат непригодным для заявления об ускорении: `benchmark_passed`, `coverage_identical` и `speedup_accepted` должны быть истинными, а `coverage_differences` — пустыми для каждой ОС. При нарушении этого условия сценарий возвращает код 2. Синтетический benchmark сам по себе не доказывает ускорение на live-операциях.

В архивном испытании `attempt19` прогон для Windows 10 занял **1221,116457 с**, для Windows 7 — **1381,617317 с**. В обоих случаях снимок достиг ограничения в 12 000 уникальных путей (`records_limited=true`). Файловый раздел остался неполным (`partial`). Замер отклонили из-за ограничения данных и одновременной работы четырёх виртуальных машин и агента на стенде с ограниченными ресурсами. В следующем испытании `attempt20` отсечение файловых сведений в сохранённых снимках устранили. Другие разделы оставались неполными. По этим замерам нельзя судить об ускорении или замедлении работы. Итоговая проверка производительности на действующей системе в этом протоколе отсутствует.

## Реальные образцы

Параметр `AUDIT_REAL_SOURCE_SAMPLES` указывает на необязательный каталог. Используйте оригинальные файлы из [официальных источников](data-sources.md).

| Имя файла | Что сохранить |
|---|---|
| `bda-c010.html`, `bda-w002.html` | HTML карточек BDA:C010 и BDA:W002 |
| `cve-record.json` | JSON CVE-1999-0001 из CVE List |
| `nvd-cves.json`, `nvd-cpes.json`, `nvd-cpematch.json` | По одной странице соответствующего API 2.0 с `resultsPerPage=1` |
| `bdu-selection.xml` | Необязательная выборка из 10 записей исходной выгрузки с корректным счётчиком |

Испытания используют только локально сохранённые файлы. Модель конфигурационных отказов и поддельные архивы в `tests/` помечены как синтетические. [Фактические результаты](progress.md).

## Сверка Windows OVAL со ScanOVAL

Для каждой части редакции ФСТЭК сохраните соответствующие `OVAL Definitions`, `System Characteristics` и `Results` от одного прогона ScanOVAL. Запустите команду из корня репозитория. Имя выходного JSON должно быть свободным.

```text
uv run --locked python -m scripts.acceptance.compare-scanoval definitions.xml system-characteristics.xml results.xml comparison.json --require-status-parity
```

Сравнение использует идентификатор, версию и экземпляр определения. Код завершения 1 означает пропуск определения или несовпадение статуса. JSON содержит SHA-256 входов, число совпадений и распределение расхождений. Совпадение статусов на сохранённом снимке проверяет движок оценки. Полноту сетевого сбора проверяют на свежих снимках отдельно.

Для сравнения нормализованного baseline с экспортированным snapshot агента дополнительно используется `qa/run_scanoval_comparison.py`. Запуск из корня рабочего задания:

```sh
python qa/run_scanoval_comparison.py baseline.json snapshot.json comparison.json --oval-manifest oval-manifest.json
```

Аргумент `--oval-manifest` необязателен и нужен для учёта ссылок определений на переменные. Скрипт не изменяет входы, записывает полный JSON сопоставления и возвращает код 2, если сравнение не успешно. Цель 100 % относится только к same-state Windows 10 и Windows 7: совпадения должны равняться reference и actual, а `unexpected`, `unsupported` и `no_evidence` вне совпадений должны быть нулевыми. Расшифрованный baseline и завершённое сопоставление остаются **pending**, поэтому цель пока не достигнута. Windows XP исключён, поскольку ScanOVAL для XP не существует.

OVAL появился после Unicode-исправления, но полный parity не доказан из-за partial evidence.

## Что ещё предстоит проверить

Результаты автоматических наборов выше не заменяют оставшиеся испытания. Полный same-state ScanOVAL parity только для Windows 10 и Windows 7, включая pending decrypted baseline, нагрузочная и длительная стабильность, финальная live-приёмка, live-нагрузка на 1 000 узлов, lossless acceptance, stop/start и перезагрузка Linux-службы, дополнительные Windows 7/10/11 live-циклы, чистая установка и публикация ещё должны быть выполнены и задокументированы отдельно. До этого не делаются заявления о 100 % совпадении со ScanOVAL, доказанной стабильности, `release_ready` или завершённой чистой установке. Windows XP из ScanOVAL parity исключён, поскольку ScanOVAL для XP не существует.
