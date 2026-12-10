# Обновление Adrenaline — SARIF, CycloneDX, VEX и вебхук

Обновление в ветке `rust/m0-skeleton` отвечает на вопрос, как результаты Adrenaline попадают туда, где ими пользуются: в сканирование кода на GitHub, в IDE, в инвентарь компонентов и в чат команды. Это пятый этап [дорожной карты сканера уязвимостей](ROADMAP-VULN.ru.md).

Документ описывает изменения относительно `844bd84`. Предыдущее обновление описано в [ADRENALINE_UPDATE_authenticated-scan.ru.md](ADRENALINE_UPDATE_authenticated-scan.ru.md).

## SARIF 2.1.0

Любой снимок выгружается в SARIF: `adrenaline scan --sarif out.sarif`, `adrenaline export sarif scan.json`, кнопка SARIF на странице сохранённого скана, `GET /api/scans/{id}/export/sarif`.

| Поле SARIF | Откуда берётся |
| --- | --- |
| `rules[].id`, `results[].ruleId` | стабильный идентификатор правила, например `headers.csp.missing` |
| `level`, `security-severity` | серьёзность: critical и high → `error`, medium → `warning`, low и info → `note` |
| `rank` | основание вывода: предварительное 25, наблюдаемое 60, подтверждённое 100 |
| `locations[].physicalLocation.artifactLocation.uri` | URL веб-приложения или маршрута, `dns:хост` для имён, URN для прочих активов |
| `partialFingerprints` | стабильный идентификатор находки, тот же, что в истории и ручном разборе |
| `rules[].properties.tags` | `security`, имя модуля, `external/cwe/cwe-NNN` из классификации |
| `rules[].help` | рекомендация |

Доказательства в журнал не попадают: сообщение результата несёт название, наблюдение (метод, маршрут, статус) и описание. С базовым снимком (`--baseline`, `adrenaline diff --sarif`, `?against=`) каждый результат получает `baselineState`: новые — `new`, сохранившиеся — `unchanged`, устранённые — `absent`, не перепроверенные — `unchanged` со свойством `recheck: not_rechecked`, чтобы потребитель не счёл их исправленными.

Официальная схема SARIF 2.1.0 вложена в крейт, тест валидирует журнал по ней.

## CycloneDX 1.6 и VEX

Снимок выгружается как SBOM: `adrenaline scan --cyclonedx bom.json`, `adrenaline export cyclonedx scan.json`, кнопка CycloneDX на странице скана, `GET /api/scans/{id}/export/cyclonedx`.

- Технологии становятся компонентами. Тип следует категории отпечатка (`library`, `framework`, `platform`, `application`), версия берётся из ключа актива, PURL — из карты продуктов: `jQuery@3.4.1` → `pkg:npm/jquery@3.4.1`. Такой BOM принимается командой `adrenaline dependencies` как инвентарь, и круг замыкается: обнаруженные на цели версии проверяются тем же аудитом, что и lock-файлы.
- Веб-приложения становятся сервисами с маршрутами обхода в `endpoints` и признаком `authenticated`. Рёбра `uses` становятся зависимостями сервиса от компонентов.
- Каждая находка становится записью `vulnerabilities`: идентификатор бюллетеня для корреляции или идентификатор правила для остальных, источник (OSV или Adrenaline), рейтинг с вектором CVSS, оценкой и серьёзностью, CWE, описание, рекомендация, ссылка и `affects` на компонент, сервис или цель.
- Поле `analysis` — VEX-взгляд на ручной разбор. Сервер берёт сохранённый разбор по стабильному идентификатору находки: без разбора — `in_triage`, «просмотрено» — `exploitable`, «риск принят» — `exploitable` с `response: will_not_fix`, «ложное срабатывание» — `false_positive`. Заметка попадает в `detail`. CLI экспортирует снимок без базы, поэтому все записи там `in_triage`.

Серийный номер BOM детерминирован по цели и времени старта скана: повторный экспорт того же снимка даёт тот же `serialNumber`.

## Вебхук о новых находках

`adrenaline serve --webhook https://hooks.example.test/adrenaline --webhook-secret S`, или переменные `ADRENALINE_WEBHOOK_URL` и `ADRENALINE_WEBHOOK_SECRET`. После завершённого скана сервер сравнивает его с предыдущим завершённым сканом той же цели. Если есть новые находки, или это первый скан цели с находками, уходит один POST:

```json
{
  "event": "scan.finished",
  "tool": { "name": "Adrenaline", "version": "3.0.0-alpha.1" },
  "scan": { "id": 12, "target": "app.example.test", "status": "done", "completed": true, "authenticated": false, "...": "..." },
  "counts": { "assets": 40, "findings": 9, "critical": 0, "high": 1, "medium": 3, "low": 4, "info": 1 },
  "against": 11,
  "new_findings": [{ "id": "6f3a…", "rule": "tls.version.tls10", "module": "tls", "severity": "medium", "title": "TLS 1.0 accepted" }],
  "resolved": 2,
  "not_rechecked": 0
}
```

В теле нет доказательств, описаний, заголовков и рекомендаций: только идентификаторы и счётчики, как требует этап непрерывного режима. Заголовок `X-ADRENALINE-Event` называет событие, а при заданном секрете `X-ADRENALINE-Signature: sha256=…` несёт HMAC-SHA256 от сырого тела. Таймаут десять секунд, редиректы не следуют, повторов нет; неудача пишется в журнал сервера. URL принимается только http(s) без учётных данных. Страница настроек показывает, настроен ли вебхук.

## Границы обновления

- CVSS v4 передаётся в CycloneDX вектором без вычисленной оценки.
- CycloneDX не валидируется схемой в тестах: схема 1.6 ссылается на внешние словари. SARIF валидируется.
- Вебхук сообщает только о новых находках. Вернувшиеся и устранённые находки, расписание и сроки реакции остаются этапу 7.
- Сертификаты и порты в BOM не включены; в SARIF они участвуют как местоположения находок.

## Что проверено

- Локально прошли 81 тест Rust, среди них новые: валидация SARIF по официальной схеме, состояния относительно базы, компоненты, сервисы и VEX-анализ CycloneDX, приём BOM аудитом зависимостей, кодирование PURL для npm, Maven и Packagist, полезная нагрузка вебхука без доказательств, доставка подписанного POST на локальный приёмник, экспорт через API с применением разбора.
- Шесть тестов стенда на Node.js, включая новый сценарий: экспорт из `adrenaline scan`, соответствие правил и результатов, PURL jQuery в BOM, приём BOM командой `dependencies`, состояния относительно базы через `export --baseline` и `diff --sarif`, детерминированный серийный номер.
- `cargo fmt --check`, `cargo clippy -D warnings`, сборка и lint панели.

Инструкции — в [DEVELOPMENT.md](../DEVELOPMENT.md#sarif-cyclonedx-and-the-webhook).
