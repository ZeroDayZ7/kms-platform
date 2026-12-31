# PQC Phase 2 — Key Material & IPC Security

**Data:** 2026-12-31  
**Zakres:** kontrolowane poprawki ochrony pamięci i granicy KMS–vHSM. Nie wdrażano PQC, nie zmieniano AES-256-GCM, Shamir, VKMS-v3, modelu Master Key ani architektury SPIRE.

## 1. Wykonane zmiany

- Bufory JSON HSM request/response są tworzone przez bounded writer, z limitem `MAX_HSM_FRAME_SIZE` 64 KiB egzekwowanym podczas serializacji. Błąd połączenia nie pozostawia już serializowanego requestu poza `Zeroizing`; `send_hsm_request_owned` czyści także wejściowy request.
- Listener vHSM korzysta z tego samego serializatora i limitu co klient. Odpowiedzi są czyszczone po serializacji, w tym plaintext, DEK, hasło, Shamir shares i treść odpowiedzi błędu. Nieoczekiwane odpowiedzi i błędne długości random bytes są czyszczone po stronie klienta.
- Listener odbiera zakończone task handles w pętli accept, ograniczając akumulowanie completed tasks do czasu shutdown.
- `SecretShare` ma redagowany `Debug`; `split_shares` nie robi już pośredniej kopii tekstowych udziałów w zwykłych `String`. Tymczasowy array Master Key przy rekonstrukcji oraz Root CA key-check jest chroniony `Zeroizing`. Bufor secure-random jest zeroizowany również przy błędzie generatora.
- Import bootstrapu chroni passphrase od chwili pobrania, szyfrowany input i deszyfrowany plaintext oraz deserializowane `connection_url`/password. Serializowany request body jest czyszczony w kontrolowanym buforze przed przekazaniem go do reqwest; reqwest otrzymuje własną kopię, której wyczyszczenia ten kod nie gwarantuje.
- Middleware HTTP nie zapisuje URI path ani nie ufa `x-request-id` dostarczonemu przez klienta; używa losowego ID serwera. Obecna implementacja nie czyta ani nie loguje body. Błędy startu KMS nie wypisują pełnego łańcucha błędów do stderr/tracing; DEBUG security log nie emituje URI.
- Poprawiono dostępność czystej funkcji limitującej ramkę w testach Windows, dzięki czemu `cargo check --workspace --all-targets` działa na hoście Windows.
- Root CA private key pozostaje w vHSM. Nie dodano eksportu do KMS.

## 2. Zmodyfikowane pliki

- `crates/kms-core/src/crypto/keys.rs`
- `crates/kms-core/src/crypto/sss.rs`
- `crates/kms-core/src/hsm/client.rs`
- `crates/kms-core/src/hsm/protocol.rs`
- `crates/kms-ceremony-cli/src/cli/import_bootstrap.rs`
- `crates/kms-service/src/handlers/crypto.rs`
- `crates/kms-service/src/main.rs`
- `crates/kms-service/src/server/middleware/logging.rs`
- `crates/kms-service/src/server/middleware/security.rs`
- `crates/spire-kms-upstream-authority/src/kms_client.rs`
- `crates/vhsm-daemon/src/crypto.rs`
- `crates/vhsm-daemon/src/handler.rs`
- `crates/vhsm-daemon/src/handler/master_key.rs`
- `crates/vhsm-daemon/src/listener.rs`
- `docs/audit/PQC_READINESS_AUDIT.md`
- `docs/audit/PQC_PHASE_2_IMPLEMENTATION.md`

## 3. Rozwiązane problemy i ograniczenia

- F-12 jest częściowo naprawiony: aktualny kod nie loguje body; dynamiczna ścieżka i request ID klienta przestały trafiać do logów. Brak testu przechwytującego rzeczywiste rekordy tracing.
- F-13/F-16/F-17 są częściowo naprawione. Bufory i pola własne objęte są RAII/zeroize/redakcją, ale serializacja i deserializacja tworzą kopie, a zeroize nie kontroluje kopii w zależnościach, rejestrach CPU, alokatorze, kernelu, swapie ani crash dumpach.
- F-14 naprawiony dla bieżącego wire format: request i response używają wspólnego limitu 64 KiB, serializacja jest ograniczana przed wzrostem ponad limit, długość jest sprawdzana przed alokacją payloadu, a partial I/O używa `read_exact`/`write_all`.
- F-15 ponownie zweryfikowany jako chroniony w aktualnym przepływie: odszyfrowane bytes i tekst połączenia są zeroizowane, również błędne UTF-8.
- Nie zmieniono wire format ani protokołu vHSM. Nadal nie ma jawnej wersji protokołu; jej dodanie wymaga zgodnej zmiany i testów obu stron.
- Nie wykonano zmian w DB, migracji ani formacie danych.

## 4. Nierozwiązane problemy bezpieczeństwa

### P0

- Granica IPC nadal opiera się o Linux `SO_PEERCRED` UID allowlist i uprawnienia filesystemu. Procesy o tym samym dozwolonym UID są nierozróżnialne; obecny dev compose uruchamia KMS i vHSM jako root. Każdy taki proces może wysyłać także lifecycle/authorization requests, omijając KMS application ACL i jego sekwencję audytową. Wymagana jest decyzja wdrożeniowa o odrębnych UID/GID i ewentualnym osobnym uwierzytelnieniu operatora. Nie zmieniono tego bez zgodnego projektu zaufania.
- Klient KMS nie sprawdza tożsamości serwera vHSM. Nie potwierdzono odporności na podszycie przez proces, który może modyfikować katalog socketu.
- Semantyka GenerateDataKey nadal różni się od udokumentowanego KEK flow: aktywna ścieżka generuje DEK po stronie KMS i opakowuje Master Key. Naprawa wymaga rozstrzygnięcia kontraktu KEK/DEK, poza Etapem 2.

### P1

- `docker-compose.yml` healthcheck testuje tylko, czy ścieżka jest socketem; stale socket może fałszywie wyglądać na zdrowy. Nie restartowano ani nie zmieniano Dockera.
- Timeouty są per operacja I/O; timeout klienta nie anuluje handlera, który już rozpoczął zmianę stanu. Nie ma jawnego protocol version ani reconnect/restart E2E testu.
- GID nie jest częścią walidacji peer credential; klient nie weryfikuje UID serwera.
- Rotacja KEK, pełny zakres rewrap oraz semantyka wersji KEK pozostają nierozstrzygnięte.
- Limit 64 KiB pozostaje ograniczeniem dla przyszłych dużych wire values/podpisów. Nie podniesiono go.
- F-05/F-06/F-07 pozostają PARTIALLY FIXED według raportu Etapu 1; realne SPIRE, legacy CA records i docelowy profil CSR nadal wymagają weryfikacji.

## 5. Nowe testy regresji

Dodano/rozszerzono testy:

- `secret_share_debug_output_redacts_value` — `SecretShare` nie ujawnia udziału w `Debug`.
- `framed_message_accepts_exact_limit_and_rejects_oversize` — granice ramki.
- `json_serialization_is_bounded_at_the_frame_limit` — dokładny limit i payload ponad limit podczas serializacji.
- `all_secret_response_payloads_are_scrubbed` — plaintext, DEK, random bytes, password, Shamir shares i treść błędu są czyszczone.
- `request_id_ignores_client_header` sprawdza, że złośliwy/kliencki request ID nie jest używany; pozostałe dotychczasowe testy redakcji nadal działają.

Brak nowych testów Unix socket E2E dla: złośliwego UID, niekompletnej/zerwanej ramki, timeoutu i reconnectu, restartu vHSM, równoległych połączeń i task reaping. Nie dodano protokołu wersjonowania, więc scenariusz „unknown protocol version” nie jest reprezentowalny przez obecny wire contract.

## 6. Rzeczywiste wyniki weryfikacji

Uruchomiono na hoście Windows `x86_64-pc-windows-msvc`:

- `cargo fmt --all -- --check` — PASS.
- `cargo check --workspace --all-targets` — PASS.
- `cargo clippy --workspace --all-targets --all-features -- -D warnings` — PASS.
- `cargo test -p kms-core --lib` — 29 passed.
- `cargo test -p vhsm-daemon --bin vhsm-daemon` — 23 passed.
- `cargo test -p kms-service --lib` — 88 passed.
- `cargo test -p kms-ceremony-cli` — 16 passed across lib/integration targets.
- Łącznie w powyższych, uruchomionych zestawach: **156 passed, 0 failed**.

Ograniczenia weryfikacji:

- Nie uruchomiono pełnego `cargo test --workspace`.
- Unix-only IPC ścieżki/testy są wyłączone na hoście Windows, więc powyższe zaliczenia nie dowodzą zachowania runtime Linux UDS.
- Próba `cargo check --target x86_64-unknown-linux-gnu --workspace --all-targets` zakończyła się **NOT RUN / BLOCKED** podczas budowania `ring`: brak cross-kompilatora `x86_64-linux-gnu-gcc`. Nie deklaruje się kompilacji ścieżki Linux jako zaliczonej.
- Nie użyto Docker, bazy danych ani danych produkcyjnych; nie uruchamiano/restartowano środowiska.

## 7. Ryzyka regresji

- `split_shares` zwraca `SecretShare` zamiast niechronionych tuple String; wszystkie wewnętrzne call sites zostały dostosowane i kompilują się.
- Zeroization of `MasterKeyShares` czyści również jego wektor/metadata; stosowana jest po serializacji response i nie zmienia wire payload przed wysłaniem.
- Limit serializatora obejmuje JSON bajty, nie tylko payload binarny; duże wejścia kończą się `InvalidFrame` bez zwiększania bufora ponad limit.
- Bootstrap HTTP musi przekazać request body do reqwest, które utrzymuje własną kopię; kod nie może zagwarantować jej wyzerowania po stronie biblioteki/transportu.
- Usunięto dynamiczne URI i klientowski request ID z logów, zmniejszając dostępne dane diagnostyczne; korelacja nadal działa przez UUID generowany przez serwer.

## 8. Zmiany protokołu IPC

Brak zmian formatu, nazw wariantów, pól, wersji albo semantyki protokołu. Wspólny limit 64 KiB został zachowany i zastosowany również podczas serializacji. Nie dodano retry dla operacji state-changing, aby uniknąć powtórzenia operacji o nieznanym wyniku.

## 9. Ochrona pamięci

`Zeroizing` i `ZeroizeOnDrop` zapewniają najlepszy dostępny cleanup owned Rust buffers przy normalnym drop/error return. Nie gwarantują pełnego zatarcia kopii wykonanych przez compiler, Serde, kryptograficzne dependencies, HTTP stack, socket/kernel, system swap, core dump, panic-abort ani crash. Zserializowany request bootstrapu zostaje skopiowany do reqwest body; brak kontroli nad lifetime kopii po przekazaniu bibliotece.

## 10. Zmiany DB

Brak. Nie zmieniono schematu, migracji, rekordów, kluczy ani danych.

## 11. Rekomendowany następny krok

Przed kolejnym etapem wdrożyć na nieprodukcyjnym Linuxie dedykowane UID/GID KMS/vHSM, weryfikację tożsamości serwera i rzeczywisty healthcheck Ping/Status; dodać Unix socket E2E testy lifecycle/timeout/reconnect i testy produkcyjnej wersji SPIRE. Następnie osobno zatwierdzić kontrakt GenerateDataKey/KEK i rotacji. To rekomendacja do przeglądu — nie rozpoczęto Etapu 3.
