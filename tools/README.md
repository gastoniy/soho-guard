# Narzędzia

Narzędzia wiersza poleceń używane przez CI, hooki `pre-commit`, harness i operatora.
Nie wymagają działającego agenta; zależności: `pip install -r requirements.txt`.

| Narzędzie | Do czego służy | Kto uruchamia |
|---|---|---|
| `validate_report.py` | niezależna walidacja raportów, stanu i łańcucha raportów | CI obu repozytoriów, operator |
| `policy_lint.py` | spójność polityki uniwersalnej, lokalnej i baseline'u dynamicznego | CI, `pre-commit` |
| `manifest_lint.py` | poprawność manifestów scenariuszy testowych | CI, harness |
| `oracle_eval.py` | referencyjna ocena manifestu wobec raportu i stanu | harness |
| `mikrotik_onboard.py` | inicjalizacja routera o nieznanym stanie (faza 0') | operator |
| `rsc_lint.py` | statyczna kontrola skryptów `.rsc` przed wgraniem na RouterOS | operator |
| `check_rsc_secrets.py` | blokada zatwierdzenia pliku `.rsc` z sekretami | CI, `pre-commit` |

Wszystkie narzędzia kończą się kodem 0 przy braku uwag i 1 przy naruszeniu; narzędzia walidujące
zwracają 2 przy błędzie użycia lub odczytu.

## validate_report.py — niezależny walidator kontraktu

Sprawdza dokumenty agenta na dwóch poziomach: strukturalnym (JSON Schema 2020-12, `schemas/`)
i semantycznym (reguły międzypolowe, których JSON Schema nie wyraża): ocenę routera wyliczoną
z naruszeń i pokrycia, pokrycie wyliczone ze statusów warstw, tor akcji dla każdego naruszenia,
prywatność (brak adresów LAN, wartości wrażliwe tylko jako skrót) oraz ciągłość łańcucha
raportów jednego routera.

    python3 tools/validate_report.py report <plik>... [--lan-prefix CIDR ...]
    python3 tools/validate_report.py state  <plik>...
    python3 tools/validate_report.py chain  <katalog-raportów-routera>

Walidator **nie importuje żadnego modułu agenta**, a agent nie korzysta z walidatora do wyznaczania
własnego wyniku. Reguły kontraktu są tu zaimplementowane drugi raz, niezależnie od agenta
(programowanie N-wersyjne): błąd w regule musiałby wystąpić w obu implementacjach naraz, żeby
niepoprawny raport przeszedł niezauważony. Niezależność pilnuje test
`tests/test_normalize.py::test_validator_independent_of_agent`.

Agent wywołuje walidację przed zapisem dokumentów i przed zmianą na routerze; potok
`validate.yml` w repozytorium instalacji powtarza ją przy każdym wypchnięciu zmian.

## policy_lint.py

    python3 tools/policy_lint.py policy/
    python3 tools/policy_lint.py --local   routers/*/local-policy.yml
    python3 tools/policy_lint.py --dynamic routers/*/dynamic-baseline.yml

Poza strukturą sprawdza zależności między plikami: unikalność identyfikatorów reguł, zgodność
prefiksu z warstwą polityki, obecność `trace.timeline` (każda reguła musi wskazywać kampanię,
z której wynika), zgodność polityki lokalnej z zasobami agenta oraz poprawność adresów resolverów.

## manifest_lint.py i oracle_eval.py

`manifest_lint.py scenariusz.yml...` sprawdza strukturę manifestu i reguły zależne od klasy
scenariusza (np. zgodność oczekiwanej oceny z pochodzeniem reguły). `oracle_eval.py` jest
referencją kontraktu wyroczni: pokazuje, że pola `expect` manifestu odwzorowują się jednoznacznie
na asercje wobec raportu i stanu. Harness korzysta z obu modułów i dokłada pomiar czasu
od chwili wprowadzenia zmiany oraz odczyt routera własnym kanałem.

## mikrotik_onboard.py

Inicjalizacja routera przed objęciem go nadzorem. Łączy się przez binarne API (RouterOS 6 i 7),
rozpoznaje profil systemu, wskazuje kandydata na interfejs WAN, ocenia konfigurację względem
polityki uniwersalnej i tworzy trzy artefakty do przeglądu przez administratora:

- `inventory.yml` — szkielet metadanych instalacji do uzupełnienia przez człowieka,
- `baseline-state.yml` — znormalizowana migawka konfiguracji (stan pożądany),
- `export.rsc` — eksport `/export hide-sensitive` do odtworzenia konfiguracji, bez sekretów.

    python3 tools/mikrotik_onboard.py --host <adres> --user <konto> --password <hasło> \
        --site-id lab --router-id r1 --out-dir routers --tls --ca-file <ca.pem> --policy-dir policy

Wynik jest kandydatem do zatwierdzenia, a nie wzorcem: zgodnie z założeniem wyjściowym router
może być skompromitowany już w chwili inicjalizacji. Hasło jest przekazywane w argumencie
wiersza poleceń, więc narzędzie należy uruchamiać na zaufanym hoście operatora.
Pełny eksport z sekretami, jeśli jest potrzebny, zostaje lokalnie i nigdy nie trafia do repozytorium.

## rsc_lint.py i check_rsc_secrets.py

`rsc_lint.py [--template] plik.rsc...` wykrywa błędy, które przerywają skrypt RouterOS w połowie
(np. polecenie sklejone z komentarzem, `add` w menu jednowierszowym, niezastąpione `CHANGE_ME`,
niezbalansowane cudzysłowy). `check_rsc_secrets.py` odrzuca pliki `.rsc` z niepustymi wartościami
haseł i kluczy oraz pliki `*.rendered.rsc`.

## Udział AI

`validate_report.py` został wygenerowany z pomocą Claude Code Opus 5.5 Efforts High (Anthropic) jako niezależna
implementacja reguł kontraktu. Autor przejrzał jego reguły pod kątem zgodności z kontraktem
z pracy dyplomowej i przetestował go: testy jednostkowe (`tests/test_report.py`) oraz walidacja
wszystkich raportów i łańcuchów z laboratorium. Plik ma oznaczenie `AI-ASSISTED` w nagłówku.