# Испытания

## Python и Rust

```sh
uv sync --locked
uv run --locked python -m unittest discover -s tests -v
cargo test --locked
cargo build --locked
```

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
