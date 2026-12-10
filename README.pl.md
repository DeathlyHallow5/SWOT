# Adrenaline

[English](README.md) · [Русский](README.ru.md)

Adrenaline to skaner powierzchni ataku i podatności witryn oraz API. CLI w Rust i wbudowany panel pokazują zasoby, problemy z konfiguracją z dowodami, znane podatności wykrytych wersji i zmiany między skanami, a wyniki eksportują się do SARIF i CycloneDX. Sprawdzaj własne zasoby lub cele, na których testowanie masz zgodę.

## Panel

![Widok główny z danymi demonstracyjnymi](docs/overview.png)

![Ustalenia z danymi demonstracyjnymi](docs/scan.png)

## Uruchomienie w Dockerze

Ustaw prywatny `ADRENALINE_TOKEN` w powłoce albo skopiuj `.env.example` do `.env` i wpisz go w tym pliku.

```sh
docker compose up --build -d
```

Otwórz <http://127.0.0.1:8484> i wpisz token w **Ustawieniach**. Historia jest zapisywana w wolumenie `adrenaline-data`. Zatrzymaj kontener poleceniem `docker compose down`.

## Uruchomienie gotowej wersji

Pobierz archiwum odpowiednie dla swojej platformy z [wydań GitHuba](https://github.com/DeathlyHallow5/adrenaline/releases), rozpakuj je i uruchom program w jego katalogu.

```sh
./adrenaline serve --db adrenaline.db
```

W systemie Windows użyj `adrenaline.exe`. Panel jest dostępny pod adresem <http://127.0.0.1:8484>. Nasłuchiwanie poza adresem lokalnym wymaga tokena.

## Skany i raporty

Panel pokazuje zdarzenia na żywo, graf zasobów, ustalenia z dowodami, historię skanów i porównania. Otwórz zapisany skan i wybierz **Pobierz raport HTML**. W przeglądarce wybierz drukowanie, a następnie zapisz pobrany raport jako PDF.

```sh
./adrenaline modules
./adrenaline scan example.test --out scan.json
./adrenaline diff old.json scan.json --fail-on high
```

Zastąp `example.test` celem, który masz zgodę testować. Adresy prywatne są domyślnie blokowane. Dla odizolowanego środowiska podaj jego adres HTTP z portem i użyj `--allow-private --skip ports`.

Skan zapisuje też akceptowane wersje TLS, preferowany zestaw szyfrów i `security.txt` każdej usługi HTTPS, a każde ustalenie ma stały identyfikator reguły.

Każdy zapisany skan eksportuje się jako SARIF 2.1.0 (`--sarif`, `adrenaline export sarif`) do skanowania kodu na GitHubie i w IDE oraz jako SBOM CycloneDX 1.6 z analizą VEX z Twojego przeglądu (`--cyclonedx`, `adrenaline export cyclonedx`). `adrenaline serve --webhook URL` zgłasza nowe ustalenia po każdym skanie, przekazując tylko identyfikatory i liczniki. Zobacz [DEVELOPMENT.md](DEVELOPMENT.md#sarif-cyclonedx-and-the-webhook).

Aby przeskanować URL jako zalogowany użytkownik, przekaż nagłówki żądania przez `--headers-file headers.txt` (jeden `Nazwa: wartość` w wierszu) lub `--header "Authorization: Bearer …"`, albo wypełnij pole **Nagłówki uwierzytelniania** w panelu. Są wysyłane tylko do origin tego adresu; migawki, baza i raporty zachowują wyłącznie nazwy nagłówków. Zobacz [DEVELOPMENT.md](DEVELOPMENT.md#authenticated-scanning).

Aby zgłaszać znane podatności wykrytych wersji technologii, przekaż lokalne rekordy OSV przez `--advisories ./osv/` do `adrenaline scan` lub `adrenaline serve`. `adrenaline advisories ./osv/` sprawdza pliki i wymienia objęte produkty. Takie ustalenia zawierają identyfikator biuletynu, CVE, CWE i CVSS i są oznaczone jako wstępne do czasu weryfikacji. Szczegóły w [DEVELOPMENT.md](DEVELOPMENT.md#advisory-correlation).

## Kompilacja ze źródeł

Potrzebujesz Node.js 24 i aktualnego stabilnego Rusta. Zbuduj panel przed kompilacją programu.

```sh
npm ci --prefix web
npm run build --prefix web
cargo build --locked --release -p adrenaline
cargo test --locked --workspace
```

## O projekcie

Adrenaline wyrósł ze [SWOT (Smart Website OSINT Tool) autorstwa VHJ5TmV0](https://github.com/VHJ5TmV0/SWOT): w 2025 roku projekt zaczynał jako jego fork. Od tego czasu został napisany od nowa w Rust, z własnym silnikiem, panelem i modelem danych, i rozwija się jako niezależny projekt; nazwa zachowuje pamięć o tym pochodzeniu. SWOT 2 w Pythonie jest dostępny w [historii repozytorium](https://github.com/DeathlyHallow5/adrenaline/tree/047839a). Adrenaline używa własnej bazy SQLite.

Licencja GPL-3.0-or-later. Inspiracją dla panelu był interfejs Attack Surface Intelligence autorstwa Vardagenkali.
