# Adrenaline

[English](README.md) · [Polski](README.pl.md)

Adrenaline — сканер поверхности атаки и уязвимостей сайтов и API. CLI на Rust и встроенный веб-интерфейс показывают активы, замечания по конфигурации с доказательствами, известные уязвимости обнаруженных версий и изменения между сканами, а результаты выгружаются в SARIF и CycloneDX. Проверяйте свои ресурсы или ресурсы, на тестирование которых у вас есть разрешение.

## Веб-интерфейс

![Главная с демонстрационными данными](docs/overview.png)

![Находки с демонстрационными данными](docs/scan.png)

## Запуск в Docker

Задайте секретный `ADRENALINE_TOKEN` в оболочке или скопируйте `.env.example` в `.env` и заполните его там.

```sh
docker compose up --build -d
```

Откройте <http://127.0.0.1:8484> и введите токен в **Настройках**. История сохраняется в томе `adrenaline-data`. Для остановки контейнера используйте `docker compose down`.

## Запуск готового бинарника

Скачайте архив для своей платформы из [релизов GitHub](https://github.com/DeathlyHallow5/adrenaline/releases), распакуйте и запустите программу из её каталога.

```sh
./adrenaline serve --db adrenaline.db
```

В Windows используйте `adrenaline.exe`. Интерфейс доступен на <http://127.0.0.1:8484>. Для прослушивания адреса вне localhost нужен токен.

## Сканирование и отчёты

В интерфейсе доступны живые события, граф активов, находки с доказательствами, история и сравнение сканов. Откройте сохранённый скан и нажмите **Скачать HTML-отчёт**. Скачанный файл можно открыть в браузере и сохранить как PDF через диалог печати.

```sh
./adrenaline modules
./adrenaline scan example.test --out scan.json
./adrenaline diff old.json scan.json --fail-on high
```

Замените `example.test` на разрешённую цель. Локальные и частные адреса по умолчанию заблокированы. Для изолированного стенда укажите его HTTP URL с портом и добавьте `--allow-private --skip ports`.

Скан также записывает принятые версии TLS, предпочтённый набор шифров и `security.txt` каждого HTTPS-сервиса, а у каждой находки есть стабильный идентификатор правила.

Любой сохранённый скан выгружается как SARIF 2.1.0 (`--sarif`, `adrenaline export sarif`) для сканирования кода на GitHub и в IDE и как CycloneDX 1.6 SBOM с VEX-анализом из вашего ручного разбора (`--cyclonedx`, `adrenaline export cyclonedx`). `adrenaline serve --webhook URL` сообщает о новых находках после каждого скана, передавая только идентификаторы и счётчики. См. [DEVELOPMENT.md](DEVELOPMENT.md#sarif-cyclonedx-and-the-webhook).

Чтобы просканировать URL от имени вошедшего пользователя, передайте заголовки запроса через `--headers-file headers.txt` (по одному `Имя: значение` на строку) или `--header "Authorization: Bearer …"`, либо заполните поле **Заголовки аутентификации** в панели. Они отправляются только на origin этого URL; в снимках, базе и отчётах остаются только имена заголовков. См. [DEVELOPMENT.md](DEVELOPMENT.md#authenticated-scanning).

Чтобы получать известные уязвимости обнаруженных версий технологий, передайте локальные записи OSV через `--advisories ./osv/` командам `adrenaline scan` или `adrenaline serve`. `adrenaline advisories ./osv/` проверяет файлы и перечисляет покрытые продукты. Такие находки содержат идентификатор бюллетеня, CVE, CWE и CVSS и помечены как предварительные до подтверждения. Подробности в [DEVELOPMENT.md](DEVELOPMENT.md#advisory-correlation), план развития в [дорожной карте](docs/ROADMAP-VULN.ru.md).

## Сборка из исходников

Понадобятся Node.js 24 и актуальный стабильный Rust. Соберите веб-интерфейс перед компиляцией бинарника.

```sh
npm ci --prefix web
npm run build --prefix web
cargo build --locked --release -p adrenaline
cargo test --locked --workspace
```

## О проекте

Adrenaline вырос из [SWOT (Smart Website OSINT Tool) от VHJ5TmV0](https://github.com/VHJ5TmV0/SWOT): в 2025 году проект начинался как его форк. С тех пор он переписан с нуля на Rust, со своим движком, панелью и моделью данных, и развивается как самостоятельный проект; имя сохраняет память о происхождении. SWOT 2 на Python доступен в [истории репозитория](https://github.com/DeathlyHallow5/adrenaline/tree/047839a). Adrenaline использует собственную базу SQLite.

Лицензия GPL-3.0-or-later. Интерфейс вдохновлён Attack Surface Intelligence от Vardagenkali.
