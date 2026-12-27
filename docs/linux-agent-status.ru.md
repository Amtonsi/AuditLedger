# Linux agent: текущий статус, подтверждённые результаты и оставшаяся работа

## Проверки после выпуска 1.0.0

[25 декабря](acceptance/windows-20261225.md) на копии Debian 12 оба установщика, 0.1.6 и 1.0.0, отказались перезаписывать работающую установку 1.0.0. Конфигурация, программа и процесс службы сохранились. Проверена защита от замены установленного экземпляра. Переход на старую версию с переносом данных не выполнялся.

В [QA32](acceptance/windows-20261227.md) запущены семь тестовых программ на изолированном ядре Linux. Пройдена 31 проверка из 31. Использован синтетический сборщик. Проверки systemd и перезагрузки, описанные ниже, относятся к более ранним испытаниям на Debian 12.

## Статус на момент исходных испытаний

В AuditLedger есть работающий native Linux agent на Rust, установщик с запуском через systemd, результаты двух ранних live acceptance на Debian 12 — 2026-12-22 и 2026-12-23 — и последующий финальный acceptance `.run` 1.0.0 с чистой установкой, stop/start и автозапуском после reboot. Это **не заявление о полной миграции Linux-функциональности, производственной стабильности или готовности к публикации**.

Документ разделяет реализованный код, результаты, подтверждённые сохранёнными evidence, и проверки, которые ещё предстоит выполнить. Локальный прогон сборки без ВМ и последующий live acceptance финального `.run` описаны отдельно, чтобы не смешивать их доказательную силу.

## Что уже сделано

### Native agent и пакет подключения

- Исполняемый файл `auditledger-linux-agent` написан на Rust, собран для `x86_64-unknown-linux-gnu` и имеет ELF-заголовок `7f454c46`.
- Python runtime и Python-скрипт агента в Linux-пакете не используются. Это подтверждено как проверками упаковки, так и `ldd` на QA-цели. Бинарный файл при этом динамически связан с системными библиотеками (`libc`, `libpthread`, `libdl`, загрузчик ELF); утверждение о полностью статической сборке отсутствует.
- Отсутствие Python runtime не означает отсутствие внешних системных зависимостей: сбор инвентаря выполняется через `/bin/sh` и установленный рядом `linux_inventory.sh`.
- Enrollment ZIP содержит `auditledger-linux-agent`, `linux_inventory.sh`, `install_endpoint_agent_linux.sh`, `agent.json` и `README.txt`; Python-файлы в нём отсутствуют.
- Агент проверяет профиль и числовой IP сервера, поддерживает `check-config`, основной HTTPS-канал на порту 443 и необязательный framed fallback на отдельном порту из профиля.
- TLS поддерживает закреплённый CA из профиля, CA из `ca.pem` либо системное хранилище доверия. Ошибки CA и IP SAN не считаются временными и не активируют fallback.
- Опрос сервера выполняется каждые 12 секунд. Сбор запускается только при наличии задания. Результат оформляется как JSON `auditledger-linux-agent/1`, сжимается gzip и отправляется на сервер; задан предел 32 MiB.
- Повторная отправка использует те же gzip-байты без повторного сбора инвентаря. Для временных сетевых и gateway-ошибок предусмотрены fallback и до трёх попыток отправки.

### Установка и systemd hardening

Установщик проверяет конфигурацию до изменения системы, использует временные файлы с последующим атомарным `mv` и содержит rollback для бинарного файла, shell-сборщика, профиля, CA и unit-файла. Существующая установка не перезаписывается. Self-extracting launcher после распаковки явно назначает native ELF режим `0755`: это необходимо, поскольку собранный на Windows tar-payload может содержать режим `0666`, а внутренний установщик требует исполняемый файл.

Предусмотрены права `0755` для каталога приложения и ELF, `0644` для `linux_inventory.sh`, `0700` для каталога состояния и `0600` для `agent.json` и необязательного `ca.pem`.

Unit `auditledger-agent.service` включает:

- `DynamicUser=yes` — динамический системный пользователь без постоянной учётной записи;
- `NoNewPrivileges=yes`;
- `ProtectSystem=strict`;
- `ProtectHome=yes`;
- `LoadCredential=agent.json:/etc/auditledger-agent/agent.json` и, при наличии CA, аналогичный `LoadCredential` для `ca.pem`;
- `ExecStart=/opt/auditledger-agent/auditledger-linux-agent <IP> --state %d`, где `%d` указывает на каталог учётных данных systemd;
- `Restart=on-failure` и `RestartSec=8`.

В QA профиль передавался через systemd credentials: фактический путь состояния был `/run/credentials/auditledger-agent.service`.

### Остановка, запуск и границы подтверждения

Плановая остановка выполняется через systemd:

```sh
sudo systemctl stop auditledger-agent.service
systemctl is-active auditledger-agent.service
sudo systemctl start auditledger-agent.service
systemctl is-active auditledger-agent.service
```

Перед остановкой администратору следует завершить или отменить активное задание на сервере. Unit использует `Restart=on-failure` и `RestartSec=8`; это не заменяет контроль состояния после ручного stop/start.

В текущем Rust service loop нет отдельного application-level протокола graceful stop с сохранением позиции незавершённого Linux-сбора. Финальный acceptance `.run` 1.0.0 подтвердил ручной stop/start (`inactive` после stop, затем `active/running`), автозапуск после reboot и повторное получение задания с новым snapshot. **Остановка во время активного сбора или передачи остаётся pending**; подтверждённый stop/start не доказывает сохранение незавершённой операции.

### Enrollment и QA-доставка через VMware Tools

Для QA был выпущен отдельный enrollment-пакет для `192.168.152.145`. Передача payload в гостевую ОС и запуск установочного сценария выполнялись через VMware Tools/VIX. Это механизм QA-развёртывания, а не рабочий транспорт агента: после установки агент самостоятельно обращается к серверу по TLS.

Секреты подключения, enrollment token, пароли, закрытые ключи и содержимое зашифрованного отчёта в настоящий документ не включены.

## Подтверждённые live acceptance на Debian 12

Обе проверки относятся к виртуальной машине **Debian 12**, адрес `192.168.152.145`, hostname `auditledger-linux-test`. Имя VMX-файла в каталоге QA не меняет зафиксированную платформу цели.

### Первый live acceptance — 2026-12-22

| Проверка | Зафиксированный результат |
|---|---|
| Установка | `2026-12-22T14:53:06Z`; конфигурация признана valid |
| Служба после установки | `auditledger-agent.service`: `ActiveState=active`, `SubState=running` |
| Последующая проверка | `2026-12-22T15:18:50Z`; служба оставалась `active/running` |
| Основной процесс | `/opt/auditledger-agent/auditledger-linux-agent` |
| Hardening | `DynamicUser=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes` |
| Native runtime | ELF `7f454c46`; `python_runtime_dependency=no` |
| Библиотеки по `ldd` | `linux-vdso.so.1`, `libpthread.so.0`, `libc.so.6`, `libdl.so.2`, `ld-linux-x86-64.so.2` |
| Операция инвентаризации | `completed` |
| Запрос агенту | `consumed`; состояние агента `received` |
| Результат по хосту | `complete`, транспорт `agent` |
| Охват | Один хост: `scheduled=1`, `discovered=1`, `received=1`, `checked=1`, `phase=done` |
| Протокол managed inventory | `auditledger-inventory/1` |

### Точные acceptance timings первого цикла

| Интервал или этап | Значение из acceptance JSON |
|---|---:|
| Установка в гостевой ОС, `guest_install_ms` | **746 ms** |
| Копирование payload | **12 s** |
| Запуск helper-сценария | **3 s** |
| Operation `started_at` → `finished_at` | **77.193 ms** |
| Operation `created_at` → `finished_at` | **2507.217 ms** |
| Создание request → snapshot | **1321.821 ms** |
| Создание request → facts | **1574.25 ms** |

Эти значения описывают один QA-прогон и не являются нагрузочным тестом или гарантией производительности.

SHA-256 сохранённого snapshot первого цикла:

```text
bfbe4fe246d2db98cebc06d07098efbf222135db548a1fb1b80b046bb4631c9b
```

### Второй live acceptance — 2026-12-23

| Проверка | Зафиксированный результат |
|---|---|
| Operation | `cdd1d5c3-d578-4d51-8b0d-ca08e0acc910` |
| Snapshot | `4bda86f7-b33c-4148-8f7a-8bc2b5c84146` |
| Цель | Debian GNU/Linux 12 (bookworm), `192.168.152.145`, x86_64 |
| Операция инвентаризации | `completed`; результат по хосту `complete`, транспорт `agent` |
| Запрос агенту | `consumed`; состояние агента `received` |
| Пакеты | **333** |
| Ошибки и предупреждения | **0 operation errors**, **0 report warnings** |
| Operation `created_at` → `finished_at` | **12,752675 s** |
| Operation `started_at` → `finished_at` | **16,699 ms** |
| Служба | `auditledger-agent.service`: `active/running` |
| Native runtime | На диске подтверждён ELF `7f454c46` |
| Native integrity checks | **15/15 passed** |
| SHA-256 snapshot | `560bcf184ff7921530df28466f5719d9ffeea0d165c6f1a41ab2f1ba17eacff2` |

Второй цикл также подтвердил получение snapshot, совпадение operation/snapshot IDs и checksum, server-side decryption и отсутствие активных операций после завершения. Значения timings относятся только к этому прогону и не являются гарантией производительности.

### Обновлённый общий verifier

`qa/verify_agent_snapshot.py` теперь явно поддерживает Linux native fileless schema, сохраняя проверки Windows/legacy:

- набор `qa/test_verify_agent_snapshot.py`: **15/15 passed** — 12 Windows/legacy и 3 Linux native fileless теста;
- реальный snapshot `4bda86f7-b33c-4148-8f7a-8bc2b5c84146` после обновления verifier обработан с **exit code 0**;
- для Linux native результата `files.status=not_applicable`, `file_records=0`: отсутствие Windows file-walk не считается ошибкой;
- обязательные секции `software` и `system` должны иметь статус `collected`; отсутствие любой из них отклоняется;
- непустые `report.warnings` по-прежнему отклоняются.

Таким образом, первоначальное ограничение generic verifier, сохранённое в сводке acceptance до его обновления, устранено: текущий verifier принимает подтверждённый Linux native snapshot без подмены обязательных проверок.

### Root cause ручного `check-config` во втором acceptance

Оба ручных запуска `check-config` выполнялись от **непривилегированного VIX user**, а не из контекста службы. Read-only probes показали отсутствие у этого пользователя search/read-доступа к `/etc/auditledger-agent` (`0700`, профиль `0600`) и `/run/credentials/auditledger-agent.service`. Поэтому чтение `agent.json` завершалось ошибкой до разбора JSON, а общее сообщение `invalid agent configuration` не означает невалидный runtime config.

Служба при этом получила профиль через собственный systemd credential context, оставалась `active/running` и успешно завершила native inventory. **Production fix не нужен**: права не ослабляются, изоляция `DynamicUser`/`LoadCredential` сохраняется. Содержимое on-disk профиля в ходе разбора не читалось; отдельной привилегированной проверки его содержимого не выполнялось.

## Тесты: подтверждённые прогоны и состав наборов

### Подтверждено сохранёнными evidence

- В гостевой ОС выполнены проверка конфигурации при установке, запуск службы и повторные проверки её состояния.
- Проверены ELF magic, отсутствие Python runtime dependency и список динамических библиотек.
- Проверены фактические `ExecStart`, `DynamicUser`, `ProtectSystem`, `ProtectHome` и `NoNewPrivileges`.
- Выполнены **два сквозных live-цикла** — 2026-12-22 и 2026-12-23: регистрация запроса, опрос агентом, сбор, передача snapshot, получение facts и завершение managed inventory со статусом `complete`.
- Во втором цикле зафиксированы **333 пакета**, 0 ошибок операции, 0 предупреждений и **15/15 native checks**; обновлённый общий verifier завершил проверку реального snapshot с exit code 0.
- Сводка первого acceptance содержит `pester_passed=2` и `python_unittest_passed=1`. Имена этих helper-тестов и их полный вывод в данном JSON не сохранены, поэтому приравнивать эти числа ко всем перечисленным ниже наборам нельзя.

### Повторно выполненные наборы

- **31/31 Rust-тест Linux agent пройден**, 0 failed, 0 ignored. Повторный прогон фактически выполнен отдельно от live acceptance; состав набора прежний: 9 unit в `src/lib.rs`, 4 в `tests/config.rs`, 3 в `tests/cli_config.rs`, 6 в `tests/service.rs`, 5 в `tests/https_protocol.rs`, 4 в `tests/framed_protocol.rs`. Команда выполнялась с `cargo test --locked --offline`; исходный сбой окружения линковки Windows `msvcrt.lib` был устранён использованием проверенного shim и SDK-путей и не связан с Linux source или ELF.
- Общий Python unittest-набор проекта: **335 passed, 5 skipped, 0 failed/errors**. В него входят 8 тестов `test_linux_native_installer.py` и 8 тестов `test_compose_native_runtime.py`. Дополнительный pytest-набор HTTP/availability: **15/15 passed**.
- Отдельный набор общего snapshot verifier: **15/15 passed**, включая 3 новых Linux native fileless теста.
- Приведённые ниже 31 Rust и 16 Python-тестов, а также 15 тестов verifier подтверждены фактическими повторными прогонами. Это не заменяет живые проверки в гостевой ОС и не доказывает нагрузочную стабильность.

### Состав наборов

В `linux-agent/` объявлен **31 Rust-тест**:

- `src/config.rs` — 2: канонизация UUID и отклонение path injection; разбор `--state` перед адресом сервера.
- `src/collector.rs` — 2: обязательный RFC 3339 для `captured_at`; отсутствие инвентаря в `Debug` snapshot.
- `src/transport.rs` — 4: границы `Retry-After`; ограниченный chunked response; запрет fallback для постоянных ошибок; системное хранилище доверия без закреплённого CA.
- `src/error.rs` — 1: классификация временных и постоянных ошибок.
- `tests/config.rs` — 4: числовой IP и `--state`; проверка Linux-профиля и fallback; порт 443 и запрет совпадения fallback; отсутствие секретов в `Debug`.
- `tests/cli_config.rs` — 3: успешный `check-config` без service loop; отклонение нечислового сервера; отклонение неверного профиля без вывода секретов.
- `tests/service.rs` — 6: один сбор и Linux snapshot по заданию; отсутствие сбора при idle poll; интервал 12 секунд; предел 32 MiB; повторное использование gzip; повтор HTTPS без повторного сбора.
- `tests/https_protocol.rs` — 5: pinned CA, Bearer и точный poll route; повторы gateway-ошибок с тем же gzip; отклонение oversized JSON; отклонение неверного CA; отклонение сертификата без подходящего IP SAN.
- `tests/framed_protocol.rs` — 4: legacy poll frame; result с receipt и payload; повтор с тем же payload; ограничение длины framed response.

В Python-наборах объявлено ещё **16 тестов**:

- `tests/test_linux_native_installer.py` — 8: отсутствие Python dependency; точный состав native ZIP и ELF; проверка конфигурации до системных изменений; права и атомарная установка; rollback; очистка launcher; отсутствие секретов профиля в выводе; синтаксис POSIX shell.
- `tests/test_compose_native_runtime.py` — 8: native command matrix и зависимости Compose; отсутствие Python runtime у `migrate/api/scheduler/worker`; сохранение DSN, TLS и snapshot environment; healthcheck, порт, volume и security contract; native final stages Docker; включение Windows и Linux payload в Rust build; loopback relay опубликованного API-порта; разные loopback endpoints для worker и API.

Отдельно в `qa/test_verify_agent_snapshot.py` подтверждены **15 тестов общего verifier**: 12 Windows/legacy и 3 Linux native fileless — принятие корректного snapshot без Windows file-walk, отклонение отсутствующих обязательных секций `software`/`system` и отклонение warnings.

Таким образом, в повторных прогонах пройдено **62 теста этого контура**: 31 Rust, 16 Python и 15 verifier. Тесты Compose относятся прежде всего к серверной сборке и упаковке; они не заменяют проверку Linux agent в гостевой ОС.

## Независимая локальная проверка — 2026-12-24

Проверка выполнена на Windows-хосте без ВМ, live server, установки в системные каталоги и чтения регистрационных учётных данных. Она дополняет, но не заменяет описанные выше live acceptance и не меняет их исторические счётчики тестов.

### Исправление self-extracting launcher

Реальный `.run`, собранный до исправления, содержал `auditledger-linux-agent` с tar-режимом `0666`. После извлечения с `umask 077` такой файл не гарантированно исполняем на Linux, тогда как `install_endpoint_agent_linux.sh` проверяет его через `test -x`. В `installer/agents/linux.sh` после извлечения добавлен `chmod 0755` для native ELF.

Поведенческий тест сначала завершился ожидаемой ошибкой из-за отсутствия `chmod`; после исправления изолированный launcher успешно запустил synthetic native payload с исходным режимом `0600`. В тесте использовались подменные `id`, `uname` и установочный скрипт во временном каталоге, поэтому systemd и системные каталоги не затрагивались.

### Повторяемые команды и результаты

Из корня репозитория:

```sh
./.venv/Scripts/python.exe -m unittest tests.test_linux_native_installer -v
```

Результат: **10 passed, 0 failed/errors**. Набор теперь дополнительно проверяет реальную сборку `.run`, его `--help`, точный tar-payload, совпадение embedded ELF с release-бинарником и запуск launcher при неисполняемом исходном режиме payload.

Из `linux-agent/`:

```sh
PATH="$PWD/.tooling/rustup/toolchains/1.100.0-x86_64-pc-windows-msvc/bin:$PATH" \
CARGO_HOME="$PWD/.tooling/cargo" \
./.tooling/rustup/toolchains/1.100.0-x86_64-pc-windows-msvc/bin/cargo.exe \
  build --locked --offline --release --target x86_64-unknown-linux-gnu

PATH="$PWD/.tooling/rustup/toolchains/1.100.0-x86_64-pc-windows-msvc/bin:$PATH" \
CARGO_HOME="$PWD/.tooling/cargo" \
./.tooling/rustup/toolchains/1.100.0-x86_64-pc-windows-msvc/bin/cargo.exe \
  test --locked --offline --release --target x86_64-unknown-linux-gnu --no-run
```

Обе команды завершились успешно. Вторая собрала и слинковала все 7 test executables с объявленными 31 Rust-тестами, но **не выполняла их**. Линкер выдал нефатальное предупреждение `ignoring deprecated linker optimization setting '1'`.

Обычный Windows-host `cargo test --locked --offline` не завершился: `LNK1104: не удается открыть файл "msvcrt.lib"`. Повтор с `RUSTFLAGS="-C target-feature=+crt-static"` и явными MSVC/SDK-путями дошёл до компоновки агента и тестов, но завершился `LNK1104: не удается открыть файл "OLDNAMES.lib"`. Это ограничение текущей Windows SDK/MSVC-среды; успешный `--no-run` для Linux не выдаётся за выполненные 31 тест.

### Реальный артефакт

Из корня репозитория, при отсутствии заранее созданного выходного каталога:

```sh
./.venv/Scripts/python.exe installer/agents/build.py \
  --output output/linux-agent-run-final \
  --nsis target/x86_64-pc-windows-gnu/release/auditledger-server.exe \
  --server target/x86_64-pc-windows-gnu/release/auditledger-server.exe \
  --platform linux

sh output/linux-agent-run-final/AuditLedger-Agent-1.0.0-Linux-Setup.run --help
(cd output/linux-agent-run-final && sha256sum -c SHA256SUMS.txt)
```

`--help` завершился с кодом 0 без установки. Обе строки `SHA256SUMS.txt` прошли проверку. Файл имеет режим `0755`, размер **1 089 968 байт**, SHA-256:

```text
5de37e58649c592e7301bd947de2139ad6363e88539630f8521d6da61745f6e7
```

В tar-payload ровно четыре файла: `terms.txt`, `install_endpoint_agent_linux.sh`, `auditledger-linux-agent`, `linux_inventory.sh`; `agent.json` и Python-файлы отсутствуют. Embedded native совпадает с пересобранным ELF, имеет размер **2 242 320 байт** и SHA-256 `dcde4ff99bfa3e1a989fb038bddbf973c2d09ba4933cb8c781969a90c1ca9ab6`.

Проверка `sh -n` применяется к текстовым `installer/agents/linux.sh` и `auditledger/install_endpoint_agent_linux.sh`, а не ко всему `.run`: после shell-header в артефакте находится gzip-поток, который shell-парсер не должен интерпретировать как исходный текст.

## Финальный acceptance `.run` 1.0.0: установка, stop/start и reboot

Финальный self-extracting `.run` с SHA-256 `5de37e58649c592e7301bd947de2139ad6363e88539630f8521d6da61745f6e7` проверен на существующей Debian 12 QA VM. Перед установкой предыдущая QA-установка была сохранена в backup; это **не rollback и не установка на новую независимую VM**.

| Проверка | Подтверждённый результат |
|---|---|
| Чистая установка после backup | Конфигурация valid; запущенный установщик сообщил о включении службы в автозагрузку; интервал `2026-12-23T23:14:33Z` → `2026-12-23T23:14:34Z` |
| systemd после установки | `ActiveState=active`, `SubState=running`; основной процесс `/opt/auditledger-agent/auditledger-linux-agent` |
| Native payload | `elf_magic=7f454c46`; binary SHA-256 `dcde4ff99bfa3e1a989fb038bddbf973c2d09ba4933cb8c781969a90c1ca9ab6` |
| Hardening | `DynamicUser=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes` |
| Ручной stop/start | После stop зафиксировано `stop_state=inactive`; после start — `active/running`, новый `MainPID=6903`; binary SHA-256 не изменился |
| Автозапуск после reboot | Unit `enabled`, затем `active/running`; `MainPID=515`, запуск `2026-12-23T23:16:51Z`, повторная проверка при `uptime_seconds=64` подтвердила тот же binary SHA-256 |

Первая ранняя проверка состояния после reboot была гонкой загрузки, **не дефектом агента или unit-файла**. Она заменена ожиданием condition wait; последующая boot-диагностика показала `is_enabled=enabled`, `is_active=active` и запись systemd об успешном запуске службы.

### Snapshot до и после reboot

| Этап | Operation | Snapshot | Результат и SHA-256 snapshot |
|---|---|---|---|
| До reboot | `8133f0c9-78f5-4593-be77-cd798241f3d0` | `1e358b33-4a5b-448e-a24f-22a1116db4d6` | `completed`, request `consumed`, transport `agent`; `b1ea6e92c36bcc3f0d3a261a51f9f12102c29a784f2f243978e225b76199851c` |
| После reboot | `13e4cf08-f1c7-4c0e-9000-66327a5a9871` | `a3097d97-30df-4b3c-aaf2-9738d7347db8` | `completed`, request `consumed`, transport `agent`; `254bc96793bbdc40272ed7d66095306784b60d18c3d85ab5e78c095d90376a84` |

Snapshot до reboot успешно расшифрован на сервере: `warnings=[]`, собрано **333** пакета software. Это подтверждает повторный цикл сбора после установки и новый цикл после reboot. Указанные предупреждения и число пакетов относятся к snapshot до reboot и не переносятся автоматически на snapshot после reboot.

### Recovery текущего агента

Для текущего агента подтверждён отдельный сценарий восстановления: backup создан в `/var/tmp`, текущий агент остановлен и перенесён, после чего контролируемая установка завершилась ожидаемой ошибкой из-за отсутствия `agent.json` (`controlled_failure_observed=yes`, `2026-12-23T23:32:29Z`). Восстановление вернуло службу в `active`; `recovered_sha256=dcde4ff99bfa3e1a989fb038bddbf973c2d09ba4933cb8c781969a90c1ca9ab6`.

**Downgrade к предыдущей версии не выполнялся.** Её backup в `/tmp` был потерян при reboot, поэтому результат относится только к recovery текущего агента. Остановка во время активной передачи также не проверялась.

Acceptance включает recovery текущего агента, но не downgrade, memory soak, длительную стабильность или полный regression-набор.

## Что пока не доказано

1. **Полный ScanOVAL parity остаётся unknown.** Во втором acceptance Linux OVAL profiles отсутствовали, Linux OVAL evaluation и ScanOVAL import metadata для операции не были доступны. Evidence подтверждает managed inventory, сохранение и проверку snapshot, но не содержит сравнения полного ScanOVAL-результата native Linux-цепочки с эталоном: покрытия определений, результатов по каждому определению, ошибок и расхождений.
2. **Нагрузочная и длительная стабильность.** Завершённые live-циклы, ручной stop/start и короткая проверка после reboot не доказывают продолжительную работу, стабильность памяти и дескрипторов, поведение при серии заданий, больших snapshot, длительных сетевых сбоях или повторных fallback. Memory soak и long-duration прогон не выполнялись.
3. **Другие дистрибутивы и архитектуры.** QA выполнен только на Debian 12 x86_64 с systemd и GNU ELF. Другие дистрибутивы, версии libc, Unix-подобные системы, musl и не-x86_64 архитектуры не подтверждены.
4. **Новая независимая VM, downgrade и сценарии установки.** Чистая установка финального `.run` подтверждена на существующей QA VM после сохранения предыдущей установки в backup, включая автозапуск и повторный snapshot после reboot. Recovery текущего агента после контролируемой ошибки подтверждён, но downgrade к предыдущей версии, установка на отдельную новую VM, upgrade и повторная установка поверх существующего экземпляра не проверялись.
5. **Публикация.** Evidence не подтверждает формирование и опубликование финального release, проверку опубликованного пакета после загрузки или доступность конечному пользователю.

## Оставшиеся задачи перед публикацией

1. При необходимости расширения матрицы подтверждения выполнить установку того же кандидатного `.run` на новую независимую Debian 12 VM; уже подтверждённые чистая установка после backup, stop/start, reboot и повторный snapshot на существующей QA VM не дублировать как pending.
2. Выполнить и сохранить полный вывод всех Rust- и Python-тестов, включая условия окружения и итоговые счётчики `passed/failed/skipped`; отдельно протоколировать QA helper-тесты.
3. Провести эталонное сравнение ScanOVAL parity и зафиксировать как совпадения, так и все расхождения, без подмены проверки одним статусом `complete`.
4. Выполнить нагрузочный и длительный прогон: повторные задания, большие ответы, тайм-ауты, обрывы сети, gateway-ошибки, fallback и контроль ресурсов. Отдельно записать остановку во время активного сбора и передачи, поведение незавершённого задания, memory soak и long-duration стабильность; подтверждённые короткие stop/start и reboot не засчитывать как эти сценарии.
5. Определить поддерживаемую матрицу дистрибутивов и архитектур и проверить каждую заявленную строку отдельно; не переносить результат Debian 12 на остальные системы без проверки.
6. Отдельно проверить оставшиеся негативные и эксплуатационные сценарии установщика: отказ от перезаписи, downgrade к предыдущей версии, сохранение прав, отсутствие секретов в журналах и поведение при обновлении. Recovery текущего агента уже подтверждён и не должен засчитываться как downgrade или остановка во время активной передачи.
7. Сформировать финальный публикационный комплект с Linux agent, установщиком, русским руководством, контрольными суммами и явными ограничениями; после публикации проверить именно загруженный артефакт.

## Использованные материалы

- `qa/evidence/linux-agent-1.0.0-install.log`
- `qa/evidence/linux-agent-1.0.0-stop-start.log`
- `qa/evidence/linux-agent-1.0.0-after-reboot.log`
- `qa/evidence/linux-agent-1.0.0-boot-diagnostic.log`
- `qa/evidence/linux-agent-1.0.0-recovery.log`
- `evidence/vmware-targets/linux-debian12-v100-agent-snapshot.json`
- `evidence/vmware-targets/linux-debian12-v100-agent-snapshot-decrypted.json`
- `evidence/vmware-targets/linux-debian12-v100-reboot-agent-snapshot.json`
- `qa/linux-acceptance/linux-agent-acceptance.json`
- `qa/linux-acceptance/install-linux-agent-run.sh`
- `qa/linux-acceptance/verify-linux-agent.sh`
- `evidence/vmware-targets/linux-debian12-agent-snapshot.json`
- `evidence/vmware-targets/linux-acceptance-20261223-acceptance-summary.json`
- `evidence/vmware-targets/linux-acceptance-20261223-check-config-root-cause.json`
- `evidence/vmware-targets/linux-acceptance-20261223-check-config-readonly-access-probes.json`
- `qa/verify_agent_snapshot.py`
- `qa/test_verify_agent_snapshot.py`
- `AuditLedger/linux-agent/`
- `AuditLedger/auditledger/install_endpoint_agent_linux.sh`
- `AuditLedger/installer/agents/linux.sh`
- `AuditLedger/tests/test_linux_native_installer.py`
- `AuditLedger/tests/test_compose_native_runtime.py`
- `qa/linux_guest_vix.ps1` и `qa/enroll_linux_agent.py` — только для подтверждения механики QA enrollment и доставки через VMware Tools, без включения секретов.
