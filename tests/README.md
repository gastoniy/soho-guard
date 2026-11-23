# Testy

Testy pozwalają sprawdzić agenta, narzędzia i harness bez routerów, bez sieci i bez GitHuba.
Każda zależność zewnętrzna jest zastąpiona atrapą albo lokalnym odpowiednikiem, więc cały cykl
agenta, łącznie z naprawą, jej weryfikacją i publikacją w Git, działa na zwykłym komputerze
w ok. 2 minuty.

    pip install -r requirements-dev.txt
    python3 -m pytest tests -q

Zestaw liczy 499 funkcji testowych w 15 plikach (621 przypadków po parametryzacji) i jest
uruchamiany w CI przy każdym wypchnięciu zmian (`.github/workflows/ci.yml`).

## Zawartość

| Plik | Zakres | Funkcje |
|---|---|---|
| `test_agent.py` | pełny cykl agenta: odczyt, ocena, uzgadnianie, raport, stan, kody wyjścia | 44 |
| `test_static_eval.py` | klucze obiektów, reguły uniwersalne i lokalne, *drift*, pierwszeństwo polityk | 26 |
| `test_normalize.py` | niezależność modułów: normalizacja tylko na bibliotece standardowej, walidator niezależny od agenta | 4 |
| `test_policy.py` | poprawność polityki uniwersalnej, polityki lokalnej i baseline'u dynamicznego | 30 |
| `test_l2.py` | odczyt Zeeka, próbki tablicy połączeń (formaty RouterOS 6 i 7), detektor rozbieżności, detektory DNS | 33 |
| `test_l3.py` | odczyt ocen RITA, detektor beaconu i lista dozwolonych, klient OTX i potwierdzenie L3 | 25 |
| `test_selfcheck.py` | samokontrola czujników: obniża pokrycie, nigdy nie tworzy naruszenia | 11 |
| `test_mitigate.py` | plan akcji, naprawa i jej weryfikacja, propozycja zmiany | 44 |
| `test_publish.py` | publikacja, kolejka raportów, łańcuch skrótów, kwarantanna, blokady | 25 |
| `test_report.py` | kontrakt raportu i stanu: schemat, reguły semantyczne, prywatność | 36 |
| `test_onboard.py` | narzędzie inicjalizacji: profil systemu, adres WAN, migawka | 34 |
| `test_deploy.py` | skrypty węzła: wdrożenie wydania, import RITA, jednostki systemd | 12 |
| `test_rsc_secrets.py` | kontrola sekretów w skryptach `.rsc` | 4 |
| `test_scenarios.py` | manifesty scenariuszy i kontrakt wyroczni harnessu | 29 |
| `test_harness.py` | harness: przebieg, bramka, reset, kampanie, para scenariuszy, wyniki | 142 |

## Atrapy zamiast urządzeń i usług

| Zastępowany element | Atrapa | Gdzie |
|---|---|---|
| API RouterOS (odczyt) | `MockApi`: menu i wiersze w pamięci, błędy jak w RouterOS | `test_agent.py`, `test_onboard.py` |
| API RouterOS (zapis) | `Sim`, `SimMenu`: symulator zapisu z identyfikatorami `.id` | `test_mitigate.py` |
| GitHub | lokalne repozytorium *bare* i prawdziwy `git` | `test_publish.py`, `test_mitigate.py` |
| Zeek | logi w `fixtures/zeek/` (`conn.log`, `dns.log`, `capture_loss.log`) | `test_l2.py`, `test_selfcheck.py` |
| RITA (ClickHouse), OTX | `FakeRita`, `FakeTi`; domyślnie brak importu i brak wpisów TI | `test_l3.py`, `conftest.py` |
| Ansible, SSH, GitHub API, zegar | `FakeAnsible`, `FakeSsh`, `FakeGitHub`, `FakeClock` | `test_harness.py` |

`conftest.py` ustawia wspólne zachowanie domyślne: próbki tablicy połączeń bez 5-sekundowych
odstępów, brak połączeń z ClickHouse i OTX oraz łagodniejszą samokontrolę dla atrap bez ruchu tła.
Testy, które sprawdzają te mechanizmy, włączają je z powrotem.

Dane testowe zawierają tylko adresy laboratorium, adresy dokumentacyjne (RFC 5737)
i publiczne adresy usług (np. Quad9). Nie ma w nich danych rzeczywistej sieci ani sekretów.

## Czego testy nie sprawdzają

Atrapy odtwarzają zachowanie RouterOS, Zeeka i RITA tak, jak je zrozumiano, a nie samo zachowanie.
Część błędów ujawniła dopiero praca na rzeczywistych urządzeniach, np. pola zmienne w menu
RouterOS 7 albo nazwy plików przy imporcie RITA. Takie przypadki dopisano potem jako testy
regresyjne, np. `test_rita_import_dir_mode_paths_have_date`. Zachowanie w rzeczywistym środowisku
sprawdza harness testowy w laboratorium (rozdział 8 pracy dyplomowej).

## Udział AI

Testy zostały w większości wygenerowane z pomocą asystenta AI Claude Opus 5.5 Effort Hight (Anthropic) w trakcie
implementacji, żeby kod dało się sprawdzać bez sieci i routerów. Autor przejrzał i zweryfikował
przypadki testowe, ich asercje i atrapy pod kątem zgodności z wymaganiami i kontraktem z pracy
dyplomowej. Ta sama uwaga dotyczy danych w `fixtures/`.