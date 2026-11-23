# Polityka uniwersalna

Reguły wspólne dla wszystkich instalacji. Wersją polityki jest tag tego repozytorium; instalacja
przypina ją w `site.yml`, a agent wstrzymuje automatyczne naprawy, gdy wdrożona wersja różni się
od przypiętej. Reguł uniwersalnych nie można wyłączyć dla pojedynczej instalacji; polityka lokalna
może je tylko zaostrzać.

| Plik | Faza | Reguły | Zakres |
|---|---|---|---|
| `static/services.yml` | statyczna | 9 | usługi, które służyły jako przekaźnik ruchu lub wektor wejścia (SOCKS, proxy, SMB, Telnet…) |
| `static/mgmt-exposure.yml` | statyczna | 5 | ekspozycja płaszczyzny zarządzania (Winbox, API-SSL, WWW, wykrywanie sąsiadów, SSH) |
| `static/accounts.yml` | statyczna | 1 | aktywne domyślne konto `admin` |
| `dynamic/behavioral.yml` | dynamiczna | 5 | rozbieżność L1–L2, beacon, DGA, nieoczekiwany resolver, wskaźnik TI |

## Format reguły

    - id: policy.services.socks.disabled
      title: "SOCKS proxy wyłączony"
      severity: critical
      ioc: false                      # luka konfiguracyjna (false) czy dowód kompromitacji (true)
      phase: static
      trace:                          # skąd reguła się wzięła
        cve: ["CVE-2018-14847"]
        attck: ["T1090"]
        timeline: "Coinhive 2018, …, TrickBot, Mikro Typo — SOCKS4 relay"
      check: { path: /ip/socks, assert: { enabled: "no" } }
      remediate: { set: { enabled: "no" } }   # opcjonalne; bez niego reguła jest tylko raportowana

- `ioc` wybiera tor reakcji: `true` daje alert i ocenę `compromise-suspected`, `false` naprawę
  (jeśli jest `remediate`) albo sam zapis w raporcie.
- `trace.timeline` jest wymagane: lint nie przepuści reguły, która nie wskazuje kampanii lub
  techniki, z której wynika. Źródła kampanii zebrano w rozdziale 2 pracy dyplomowej.
- Reguły dynamiczne zamiast `check` mają detektor i progi (`assert`); listy dozwolonych połączeń
  i resolverów należą do baseline'u dynamicznego instalacji, nie do polityki uniwersalnej.

Kontrola przed zatwierdzeniem zmiany (także w CI i w hooku `pre-commit`):

    python3 tools/policy_lint.py policy/

## Jak powstały reguły

1. **Analiza zagrożeń (autor).** Autor zebrał i przeanalizował kampanie, podatności i techniki
   ataków na routery MikroTik i inne urządzenia SOHO z lat 2012–2026 (rozdział 2 pracy).
2. **Szkic (autor).** Na tej podstawie autor przygotował listę reguł: co ma być sprawdzane,
   w której fazie, czy stan oznacza lukę, czy kompromitację, i czy istnieje bezpieczna naprawa.
3. **Uzupełnienie pól (AI).** Asystent AI Claude (Anthropic) uzupełnił pola reguł (ścieżki menu
   RouterOS, warunki `assert`, opisy `remediate`, identyfikatory CVE i ATT&CK w `trace`)
   na podstawie materiałów i poleceń autora.
4. **Weryfikacja (autor).** Autor ręcznie sprawdził każdą regułę: zgodność z materiałami źródłowymi,
   poprawność ścieżek i warunków na RouterOS 6 i 7, wybór toru reakcji. Reguły przechodzą lint
   polityki, testy (`tests/test_policy.py`, `tests/test_static_eval.py`) i scenariusze testowe
   w laboratorium (rozdział 8 pracy).

Pliki mają oznaczenie `AI-ASSISTED` w nagłówku.