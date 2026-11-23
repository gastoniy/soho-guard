# Harness scenariuszy testowych

Narzędzie do weryfikacji systemu w laboratorium (rozdział 8 pracy dyplomowej). **Nie jest częścią
systemu**: agent go nie używa, a instalacja produkcyjna go nie potrzebuje.

Harness wprowadza zmianę na routerze labu (playbook Ansible) albo generuje ruch, czeka na wynik agenta
i ocenia go wyłącznie na podstawie raportów opublikowanych w repozytorium instalacji oraz własnego
odczytu routera przez API. Nie importuje kodu agenta ani walidatora: błąd w logice agenta nie może
zostać powtórzony przez ocenę.

## Autorstwo

| Część | Autor |
|---|---|
| manifesty scenariuszy (`scenarios/`), playbooki (`playbooks/`), plany kampanii (`harness/campaigns/`) | autor pracy |
| kod uruchamiający (`harness/*.py`): bramka, synchronizacja z cyklem agenta, oracle, reset, zapis wyników | wygenerowany z pomocą Claude Code (Anthropic) według specyfikacji autora; sprawdzony przez autora |

Weryfikacja kodu: przegląd przez autora, przebiegi próbne
w laboratorium przed kampaniami. Pliki wygenerowane z pomocą AI mają nagłówek `AI-ASSISTED`.

## Uruchomienie

Polecenia (`run`, `pair`, `campaign`, `reset`, `gate`, `summary`) opisuje główny `README.md`.
Harness działa na osobnym hoście, nigdy na węźle monitorującym. Konfiguracja lokalna (`harness.yml`,
wzorzec `harness.example.yml`) i sekrety (Ansible Vault) leżą poza repozytorium, a wyniki trafiają
do `harness/results/` (ignorowany przez Git).

> **Uwaga:** harness zmienia konfigurację routerów i wykonuje ich pełny reset. Używać wyłącznie
> wobec routerów laboratoryjnych.

## Wersje

Wyniki w pracy pochodzą z kodu z tagu `v0.8.0-lab`; każdy wynik zapisuje zatwierdzenie harnessu
(`harness_commit`), z którego powstał.