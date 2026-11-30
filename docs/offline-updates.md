# Офлайн-обновления

Переносимый пакет представляет собой ZIP приложения. `manifest.json` содержит версию, источник, покрытие, фактические URL, размеры и SHA-256 исходных файлов. Пакет хранит оригиналы как получены или переданы оператором. Выборки прямо помечены `selection` в БД и интерфейсе.

Одной командой можно скачать БДУ, БДА и полный ежедневный архив CVE.

```sh
uv run --locked python -m auditledger catalog-fetch-bases ./bases
```

Команда создаёт каталог и сохраняет `bdu.zip`, `bda.zip` и `cve-baseline.zip`. Добавьте `--source bdu`, `--source bda` или `--source cve` для выборочной загрузки. Для каждого успешного источника выводятся путь и охват. Сбой источника оставляет предыдущий файл и позволяет продолжить загрузку остальных. При частичном успехе команда возвращает ненулевой код.

`bdu.zip` и `bda.zip` готовы для `catalog-import`. Полный архив CVE сохраняется в исходном формате CVE Project после проверки размера и SHA-256 из выпуска. Если GitHub ограничил анонимные запросы, можно задать `AUDIT_CVE_GITHUB_TOKEN`. Токен используется только при запросе метаданных выпуска. Для импорта отдельных CVE в каталог применяется штатная упаковка JSON CVE Record. [Ежедневные выпуски CVE Project](https://github.com/CVEProject/cvelistV5/releases).

```sh
# На машине с интернетом
uv run --locked python -m auditledger catalog-fetch bda bda.zip
# На машине с доступом к закрытой БД
uv run --locked python -m auditledger catalog-import bda bda.zip
```

Упаковка документа, полученного вручную.

```sh
uv run --locked python -m auditledger catalog-pack bdu manual.zip \
  --document https://bdu.fstec.ru/files/documents/vulxml.zip local-vulxml.zip
uv run --locked python -m auditledger catalog-import bdu manual.zip
```

Перед загрузкой в БД сверяются манифест, набор файлов и контрольные суммы. Некорректная запись отменяет публикацию всей новой редакции. Повторный импорт идентичной редакции не дублирует данные. Для активации сохранённой исторической редакции предусмотрена команда `catalog-rollback <source> <revision>`.

## Подпись Ed25519

Задайте `AUDIT_PACKAGE_SIGNING_KEY` с путём к локальному ключу Ed25519 в PEM PKCS#8. Команды `catalog-pack` и `catalog-fetch` сохраняют `signature.json` рядом с манифестом. Ключ остаётся на машине подписания. При импорте настройте `AUDIT_PACKAGE_TRUST_DIR`, где открытый ключ в PEM имеет имя `<SHA-256 raw public key>.pem`. Значение `AUDIT_REQUIRE_SIGNED_PACKAGES=1` делает подпись обязательной.

Команда для определения имени открытого ключа после его экспорта из доверенного хранилища.

```sh
uv run --locked python -c 'import hashlib, pathlib; from cryptography.hazmat.primitives.serialization import load_pem_public_key; print(hashlib.sha256(load_pem_public_key(pathlib.Path("public.pem").read_bytes()).public_bytes_raw()).hexdigest())'
```

Подпись проверяет происхождение собственного пакета AuditLedger от локально доверенного ключа. Подлинность ответа upstream при загрузке обеспечивается HTTPS. Условия обработки данных определяет их поставщик.

## Установка в закрытой сети

Подготовьте колёса Python для целевой ОС и версии CPython на подключённой машине. `uv export --locked --no-dev --format requirements-txt` формирует перечень с хешами. Скачайте его через `pip download --require-hashes -r requirements.txt -d wheelhouse` в среде той же ОС и архитектуры. Установите зависимости через `pip install --no-index --find-links wheelhouse --require-hashes -r requirements.txt`. Перенесите исходники Python, контракты, миграции, шаблоны и статику вместе с собранным `audit-worker` для целевого хоста. Для самостоятельной сборки Rust подготовьте `cargo vendor` с конфигурацией, которую выводит Cargo.

Сценарии повторного импорта и отказа обновления приведены в [испытаниях](testing.md).
