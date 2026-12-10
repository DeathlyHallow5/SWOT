# Adrenaline development milestones

## Stage 0 — done (2026-12-06)
- Standalone repo (detached from VHJ5TmV0/SWOT, old fork archived as SWOT-legacy-fork).
- Workspace: `crates/adrenaline-core` (engine library) and `crates/adrenaline` (CLI).
- `model.rs` assets, edges, findings and the event stream; `scope.rs` target parsing, SSRF guard and scope;
  `rate.rs` shared request budget with burst and cancellation; `module.rs` module trait, phases and the
  de-duplicating, scope-checked context; `engine.rs` phase-by-phase runner.
- CLI: `adrenaline modules`, `adrenaline scan <target> [--rate N] [--only a,b] [--json] [--allow-private]`.
- CI: fmt, clippy `-D warnings`, tests.

## Stage 1 — done (2026-12-06)
Native scanners in `adrenaline-core/src/scanners/`, all through the rate limiter and scope guard:
- `crtsh` — certificate transparency (passive);
- `dns-brute` — ~80 common names, wildcard-aware;
- `dns` — A/AAAA, CNAME, MX, NS, TXT; SPF and DMARC issues; dangling CNAME / subdomain takeover
  (21 providers); public names pointing to internal IPs;
- `http` — HTTP/HTTPS per host, pinned to admitted IPs, no redirect following: status, title, headers,
  ~40 technology fingerprints, TLS certificate (expired, expiring, self-signed, name mismatch, SAN names
  fed back as hosts), CORS reflection with credentials, missing HTTP→HTTPS redirect;
- `headers` — HSTS, CSP, framing, nosniff, version disclosure, cookie flags;
- `exposures` — .git, .env (values never stored), actuator/env, server-status, phpinfo, .DS_Store;
  content must match, so soft-404s do not count.
Checked against a local lab (`--allow-private`) and example.com.

## Stage 2 — done (2026-12-06)
- New `ports` phase between resolve and probe. `ports`: TCP connect scan of 57 common ports on admitted IPs
  only (scope re-checked per connection, shared rate budget), banner read, exposure findings (container
  APIs, databases, remote desktop, file sharing, clear-text protocols). `http` also probes web services
  found on non-standard ports.
- `signatures`: TOML catalogue (`crates/adrenaline-core/signatures/default.toml`, 28 signatures: admin panels,
  open Elasticsearch, Prometheus, API docs, GraphQL, directory listing, Django/Laravel debug), versions
  extracted by regex, user files via `--signatures`; `adrenaline signatures [file]` validates a file.
  Format inspired by Vardagenkali/hacknation.
- Snapshots and diff: `adrenaline scan -o scan.json`, `adrenaline diff old.json new.json [--json] [--fail-on high]`
  (new / gone assets, changed status, title, versions, banners, certificates; new and resolved findings).

## Stage 3 — done (2026-12-06)
- `adrenaline serve [--listen 127.0.0.1:8484] [--db adrenaline.db] [--allow-private] [--max-rate 100] [--token]`:
  axum API over SQLite (scans, event log, snapshots, settings). Non-loopback listen requires a token
  (bearer or `?token=`); private targets only if the server allows them.
- API: `GET /api/health`, `GET /api/modules`, `GET|POST /api/scans`, `GET|DELETE /api/scans/{id}`,
  `POST /api/scans/{id}/cancel`, `GET /api/scans/{id}/events` (SSE: replay from `after` /
  `Last-Event-ID`, then live, then `end`), `GET /api/scans/{id}/diff[?against=]` (default: previous
  finished scan of the target), `GET /api/targets`, `GET|PUT /api/settings` (keys masked on read).
- Passive sources with API keys: shodan, securitytrails, virustotal, censys (`API_ID:SECRET`). Keys from
  `ADRENALINE_<NAME>_KEY` or server settings; never stored in results.
- Shared runner for CLI and server.

## Stage 4 — dashboard
Next.js static export embedded in the binary: targets, live scan view, attack-surface graph,
findings with filters, diff view, settings; en/ru/pl. Design inspired by Vardagenkali/hacknation.

## Stages 5–6 — reports and packaging
Saved scans export a standalone HTML report, printable to PDF. The Docker image embeds the dashboard,
and the tag workflow builds release binaries for Linux, macOS and Windows.

## Decisions
Rust backend (axum + SQLite) + Next.js static export embedded in one binary; Docker; native-only scanners
(no nuclei/zap/subfinder binaries); from hacknation: fingerprints+signatures, scan diff, safe port pipeline
(design only as inspiration, credit Vardagenkali/hacknation); new: attack-surface graph, HTML/PDF report,
API-key sources (Shodan, Censys, VirusTotal, SecurityTrails); UI en/ru/pl; README in 3 languages.

## Следующее обновление — аудит приложений и API

### Что уже есть

- Rust CLI и веб-панель со снимками сканов в SQLite, SSE, графом активов, сравнением и HTML-отчётом.
- Обнаружение хостов, сервисов и технологий. Проверки TLS, заголовков, cookie и открытых ресурсов.
- Изолированный HTTP-стенд на синтетических данных. Две страницы проверяют наличие и отсутствие
  заголовков, а две API-операции показывают разные политики кеширования.
- Базовый прогон Acunetix завершился за 15 секунд и сохранил 8 маршрутов и 5 находок. Экспорт XML
  содержит `ScanGroup/Scan`, карту `Crawler` и находки `ReportItems/ReportItem`.
  Две записи про HTTP и TLS объясняются конфигурацией стенда, который намеренно работает по HTTP.

### Что нужно улучшить в текущей версии

| Область | Текущее состояние | Что изменить |
| --- | --- | --- |
| Покрытие | HTTP-модуль в основном начинает с корня каждого обнаруженного сервиса | Сохранять отдельные маршруты и их источник, а также причину пропуска или ошибки |
| Доказательства | Текстовые поля `detail` и `evidence` заполняются не всеми модулями | Добавить структурированное наблюдение с методом, маршрутом, статусом и релевантным заголовком |
| Классификация | Находка имеет серьёзность, но отдельной уверенности и источника классификации нет | Хранить основание вывода, CVE/CWE и источник CVSS там, где они применимы |
| Сопоставление | Adrenaline сравнивает собственные снимки | Ввести стабильный идентификатор правила и отдельно хранить исходное название и привязку внешней находки |
| Конфиденциальность | HTTP-актив может содержать значения заголовков | Удалять значения cookie, токены и чувствительные параметры перед сохранением новых доказательств, экспортом и AI-анализом. Для старых снимков очищать данные при чтении в экспорт и AI |

### Порядок реализации

1. **Карточка и контракт находки.** Добавить необязательные поля в Rust и TypeScript с чтением старых
   снимков. Показывать наблюдение, обоснование уверенности, рекомендации и исходную классификацию в UI
   и HTML. Например, отсутствие CSP подтверждает отсутствие заголовка в конкретном ответе.
2. **Импорт Acunetix XML.** Реализовать офлайн-импорт в Rust. Хранить внешний результат с указанием
   источника, статуса запуска, карты и исходных привязок. Импорт должен игнорировать необработанные
   HTTP-запросы, тела ответов и секреты. Добавить лимит размера, отключить внешние сущности, проверить
   неполные и повреждённые отчёты. Для CI сделать обезличенный пример XML отдельно от оригинала.
3. **Инвентарь маршрутов и покрытие.** Импортировать OpenAPI и очищенные наблюдения. Различать
   объявленные, обнаруженные, проверенные и пропущенные маршруты. Применить имеющиеся проверки
   заголовков и cookie к уже наблюдаемым ответам. Показать числитель и знаменатель покрытия и причины пропусков.
4. **Сравнение на стенде.** Сопоставлять по маршруту и типу наблюдения. Сохранять неоднозначные
   совпадения для проверки человеком. В Acunetix запись об отсутствии CSP имеет `Affects=/`, хотя
   контрольная главная отдаёт CSP. Не переносить её на другой маршрут без доказательства.
5. **AI-оценка поверхности атаки.** По запросу разбирать очищенный снимок и сравнение с прошлым
   запуском. Показывать приоритеты, изменения и пробелы в покрытии со ссылками на сохранённые
   наблюдения. У модели только данные отчёта, а выводы модели помечаются отдельно.

Реализован первый проход по пунктам 1, 3 и 5. Карточка и HTML показывают структурированные
наблюдения, вкладка оценки принимает OpenAPI 3 JSON и наблюдаемые ответы, а Ollama может
сформировать заметки по обезличенным фактам. Импорт Acunetix XML исключён из этого обновления.
Сравнение с Acunetix остаётся ручным, с опорой на ожидаемые результаты стенда. Собственные снимки
Adrenaline сравниваются штатным механизмом. Классификация CVE/CWE/CVSS предусмотрена в контракте для
модулей, у которых есть источник классификации. Добавлен ограниченный обход HTML-ссылок в пределах исходного origin для явной HTTP(S)-цели.
Обход выполняется без браузера, форм и авторизации, а неизвестные маршруты из OpenAPI не запрашиваются.

### Критерии готовности

- Adrenaline указывает правильный маршрут для отсутствующих заголовков и не выдаёт эти находки на контрольной странице.
- Отчёт показывает число проверенных маршрутов, пропуски и расхождения. Публичный кеш синтетического
  публичного ответа не засчитывается как утечка.
- Карточка и отчёт читают старые снимки. AI, если включён, ссылается только на существующие наблюдения
  и явно помечает гипотезы.

Следующий пакет в локальной сборке добавил офлайн-аудит Cargo.lock и CycloneDX для crates.io
по OSV JSON, проверку явно приватных наблюдаемых ответов на политику общего кеширования и
оценку применимости повторной проверки заголовков для старых снимков. Обновление источников
OSV по расписанию и поддержка других экосистем остаются отдельными задачами.

## Следующая дорожная карта

План превращения Adrenaline в сканер уязвимостей — корреляция версий с бюллетенями, уровни воздействия модулей, пассивные проверки, аутентифицированный скан, SARIF, корпус качества — вынесен в [ROADMAP-VULN.ru.md](ROADMAP-VULN.ru.md). Этапы 1–5 реализованы в ветке `rust/m0-skeleton`.
