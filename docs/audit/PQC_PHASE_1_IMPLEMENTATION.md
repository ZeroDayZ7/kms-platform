# PQC Phase 1 — Root CA i integracja SPIRE

**Data:** 2026-12-31  
**Zakres:** kontrolowana naprawa istniejącego ECDSA P-256 Root CA, wystawiania intermediate CA, walidacji metadanych i kontraktu odpowiedzi pluginu SPIRE. Nie wdrażano PQC.

## 1. Wykonane zmiany

- Inicjalizacja przekazuje do vHSM dokładny czas wygaśnięcia Root CA. Serial i expiry zapisuje KMS na podstawie certyfikatu DER, a certyfikat i metadane są sprawdzane przed zapisem.
- Po transakcyjnym zapisie CA KMS ładuje klucz do vHSM. Błąd ładowania jest raportowany; ponowienie inicjalizacji nie tworzy nowego klucza, bo rekord już istnieje. Startup odtwarza skonfigurowany `KMS_CA_TAG` przez `LoadRootCa` i nigdy nie generuje CA automatycznie.
- Reload/signing walidują rekord certyfikatu. Odczyt aktywnego CA wyklucza rekordy bez expiry. vHSM sprawdza, czy odszyfrowany klucz odpowiada certyfikatowi, oraz trzyma klucz prywatny po swojej stronie. Usunięto dodatkową kopię prywatnego skalara w ścieżce podpisywania.
- CSR jest parsowany jako kompletny PKCS#10, weryfikowany kryptograficznie i ograniczony do ECDSA P-256/SHA-256, jednego niepustego CN oraz opcjonalnych URI SAN `spiffe://`. Odrzucane są nieobsługiwane atrybuty, inne SAN-y i żądane rozszerzenia w tym Basic Constraints/Key Usage/EKU. KMS ustala CA Basic Constraints, Key Usage i parametry ważności; podpisany certyfikat zachowuje zaakceptowany subject/SPKI/SAN.
- Czas ważności intermediate jest przesyłany w sekundach, ograniczony do maksymalnie 365 dni i do czasu wygaśnięcia Root CA. SPIRE `preferred_ttl` nie jest zaokrąglany w górę.
- Aktywna odpowiedź UDS zwraca Root CA. Plugin publikuje issued CA jako `x509_ca_chain` i Root CA osobno jako `upstream_x509_roots`; oba certyfikaty są walidowane pod kątem DER, podpisu, ważności, CA constraints, Key Usage i zawierania okresu ważności certyfikatu potomnego w okresie Root CA.
- Nie dodano algorytmów PQC ani nowego formatu koperty. ECDSA P-256, VKMS-v3, AES-256-GCM, Shamir, Master Key i granica custody KMS/vHSM pozostają bez zamiany.

## 2. Zmodyfikowane pliki

Pliki już zmienione w working tree przed kontynuacją zadania pozostawiono i przeanalizowano. Poniższa lista obejmuje obecny diff repozytorium, nie tylko nowe edycje tej sesji.

- `Cargo.lock`
- `crates/kms-core/src/hsm/client.rs`
- `crates/kms-core/src/hsm/protocol.rs`
- `crates/kms-db/src/repositories.rs`
- `crates/kms-service/Cargo.toml`
- `crates/kms-service/config/services_acl.toml`
- `crates/kms-service/src/application/use_cases/crypto_authorization_tests.rs`
- `crates/kms-service/src/application/use_cases/init_root_ca.rs`
- `crates/kms-service/src/application/use_cases/load_root_ca.rs`
- `crates/kms-service/src/application/use_cases/register_master_key_activation.rs`
- `crates/kms-service/src/application/use_cases/rewrap_keys.rs`
- `crates/kms-service/src/application/use_cases/sign_intermediate_ca.rs`
- `crates/kms-service/src/domain/crypto.rs`
- `crates/kms-service/src/domain/keys/mod.rs`
- `crates/kms-service/src/domain/keys/repository.rs`
- `crates/kms-service/src/domain/keys/root_ca.rs` — nowy plik
- `crates/kms-service/src/grpc/upstream_authority.rs`
- `crates/kms-service/src/handlers/ca.rs`
- `crates/kms-service/src/hsm/client.rs`
- `crates/kms-service/src/infrastructure/crypto/kms_service.rs`
- `crates/kms-service/src/infrastructure/crypto/vhsm_client.rs`
- `crates/kms-service/src/infrastructure/postgres/root_ca.rs`
- `crates/kms-service/src/main.rs`
- `crates/kms-service/src/server/state.rs`
- `crates/spire-kms-upstream-authority/Cargo.toml`
- `crates/spire-kms-upstream-authority/src/config.rs`
- `crates/spire-kms-upstream-authority/src/grpc_server.rs`
- `crates/spire-kms-upstream-authority/src/kms_client.rs`
- `crates/vhsm-daemon/src/handler.rs`
- `crates/vhsm-daemon/src/handler/ca.rs`
- `docs/audit/PQC_READINESS_AUDIT.md`
- `docs/audit/PQC_PHASE_1_IMPLEMENTATION.md`

## 3. Rozwiązane ustalenia audytu

Statusy po fazie 1:

- **F-05 — PARTIALLY FIXED:** aktywna ścieżka zwraca Root CA i rozdziela go od issued CA w odpowiedzi SPIRE; walidacja certyfikatów jest fail-closed. Semantyka wdrożonego SPIRE nadal wymaga weryfikacji wersją produkcyjną.
- **F-06 — PARTIALLY FIXED:** podpis CSR, klucz, subject i dopuszczone SAN są sprawdzane; KMS odrzuca żądane uprawnienia/rozszerzenia CA i sam ustala profil CA.
- **F-07 — PARTIALLY FIXED:** certyfikat i zapisywane serial/expiry są spójne, reload waliduje rekord, a init/restart nie tworzy nowego Root CA automatycznie.
- **Spójność metadanych — PARTIALLY FIXED:** sprawdzane są zapisane pola wynikające z DER (algorytm, tag/subject, klucz publiczny, serial i expiry) oraz ważność i self-signature. Issuer, subject, not_before i fingerprint są pobierane/wyliczane z certyfikatu, a nie z niezależnej kolumny.
- **Prywatny klucz — poprawa w ramach tego zakresu:** klucz nie jest eksportowany do KMS; transportowany/persistowany pozostaje tylko zaszyfrowany envelope. Podpis odbywa się w vHSM.

Pełna macierz statusów, z zachowaniem pierwotnych ustaleń, znajduje się w `PQC_READINESS_AUDIT.md`.

## 4. Nowe testy

- vHSM: CSR z CN i SPIFFE URI SAN; porównanie subject i SPKI z CSR; sprawdzenie podpisu certyfikatu pod Root CA; Basic Constraints/Key Usage; ograniczenie TTL; negatywne CSR z uszkodzonym podpisem, CA Basic Constraints i niedozwolonym SAN.
- KMS: poprawny Root CA record oraz negatywne przypadki rozbieżnego serialu, expiry, klucza publicznego, tagu, algorytmu i uszkodzonej sygnatury.
- Inicjalizacja: load po persist, brak ponownego generowania po błędzie aktywacji, błędy/retry i brak wyścigu w rejestracji.
- SPIRE plugin: poprawne rozdzielenie intermediate i Root CA oraz odrzucenie niepoprawnego/nie-CA łańcucha.

Testy jednostkowe nie zastępują testu z uruchomionym SPIRE Server ani PostgreSQL.

## 5. Wyniki testów

Zaliczone:

- `cargo fmt --all -- --check`
- `cargo check --workspace --all-targets`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo test -p kms-service --lib` — 89 passed
- `cargo test -p vhsm-daemon --bin vhsm-daemon` — 23 passed
- `cargo test -p spire-kms-upstream-authority --bin spire-kms-upstream-authority` — 6 passed
- `cargo test -p kms-core --lib` — 20 passed
- `cargo test -p kms-db --lib` — 9 passed
- `cargo test -p kms-service --test audit_auth_test --test health_test --test p1_regressions` — 7 passed
- `git diff --check`

Łącznie powyższe uruchomione zestawy: **154 testy zaliczone**. Nie uruchamiano testu credential provisioning zapisującego do bazy ani pełnego `cargo test --workspace`; nie podłączano testów do `DATABASE_URL` i nie używano produkcyjnych danych. Nie restartowano Dockera.

## 6. Nierozwiązane problemy

- Nie potwierdzono interpretacji `x509_ca_chain`/`upstream_x509_roots` przez rzeczywiście wdrożony SPIRE Server/SDK ani konfiguracji istniejącego trust bundle. Wymagany test z wersją i konfiguracją docelową.
- Rekordy Root CA utworzone przed naprawą mogą zawierać serial/expiry niespójne z DER albo nie spełniać nowego profilu CN. Wymagają inventory i kontrolowanej decyzji o rotacji/reconciliation; nie zostały automatycznie poprawione.
- `root_cas.kek_id/kek_version` nadal trzeba uzgodnić z faktem, że envelope Root CA jest opakowany bezpośrednio przez Master Key. Root CA nie wchodzi obecnie do ogólnej partii rewrap. Nie usunięto ani nie zmieniono danych w tym zadaniu.
- Startup odtwarza tag wskazany przez `KMS_CA_TAG` (domyślnie `root`), nie wszystkie rekordy CA. Wdrożenie używające wielu tagów potrzebuje jawnej polityki/listy aktywnych CA.
- CSR CN jest ograniczony strukturalnie, lecz nie ma konfiguracji allowlisty dokładnej nazwy/trust-domain. SAN-y są ograniczone do składni SPIFFE, ale nie do skonfigurowanej domeny. Należy uzgodnić profil z operatorem SPIRE przed wdrożeniem.
- EKU nie jest kopiowane z CSR; obecny profil CA ustala Basic Constraints i Key Usage, a EKU pomija. Potwierdź, czy konsument certyfikatu wymaga konkretnego EKU.
- Pole ważności na wewnętrznym protokole KMS/vHSM i DTO pluginu zmieniło jednostkę z dni na sekundy. Wymagane jest skoordynowane wdrożenie zgodnych wersji KMS, vHSM i pluginu.
- Nie wykonano E2E init → persist w PostgreSQL → restart KMS/vHSM → SPIRE issuance ani testu realnego niedostępnego vHSM. Wymaga to dedykowanego, nieprodukcyjnego środowiska.
- Ustalenia niezwiązane z P0 CA/SPIRE (m.in. HTTP DEBUG body logging, pozostałe ścieżki zeroizacji/IPC, KEK lifecycle i semantyka GenerateDataKey) pozostają poza tym zakresem.

## 7. Ryzyka regresji

- Ścisła walidacja celowo odrzuci starszy lub błędnie zapisany Root CA zamiast go naprawiać. Przed rolloutem wykonaj tylko-odczytowy preflight rekordów i certyfikatów.
- Zmiana DTO sekund/dni wymaga zgodności wdrażanych komponentów. Nie mieszaj nowych i starych wersji KMS/vHSM/pluginu bez testu kompatybilności.
- Restrukcyjny profil CSR (pojedynczy CN, tylko SPIFFE URI SAN, brak pozostałych requested extensions) może odrzucić CSR inny niż testowany profil SPIRE.
- Jeśli Root CA kończy ważność przed żądanym intermediate TTL, certyfikat intermediate zostanie skrócony do expiry Root CA lub signing zostanie odrzucony.
- Po zapisaniu rekordu awaria ładowania do vHSM oznacza istniejący, niezaładowany CA; retry init nie wygeneruje drugiego klucza. Wymagany jest retry/reload istniejącego rekordu.

## 8. Wpływ na integrację SPIRE

Plugin odpowiada jednym elementem CA chain (wystawionym intermediate) i odrębnym zaufanym Root CA w `upstream_x509_roots`, zgodnie z komentarzami vendored proto. Przed odpowiedzią sprawdza bezpośrednią relację issuer/subject, podpis, CA usages i okres ważności. Preferowany TTL jest zachowywany jako sekundy i nie zaokrąglany w górę.

Jest to walidacja implementacji i lokalnego protokołu, nie potwierdzenie zachowania konkretnego SPIRE release. Produkcyjna trust konfiguracja, root rotation/subscription i rzeczywiste przyjęcie odpowiedzi wymagają E2E.

## 9. Potencjalne konsekwencje dla przyszłego ML-DSA

Nie wdrożono ML-DSA. Aktualna ścieżka certyfikacji pozostaje jawnie ECDSA P-256/SHA-256; waliduje OID/parametry tej rodziny i używa aktualnego DER buildera ECDSA. Przyszłe ML-DSA będzie wymagało osobnego profilu, poprawnego X.509 AlgorithmIdentifier/SPKI/signature encoding, obsługi przez parsery i weryfikatory oraz interoperacyjności SPIRE. Nie wolno rozszerzyć obecnego buildera przez podmianę etykiety algorytmu ani osłabić walidacji P-256.

## 10. Rekomendowany następny etap

1. Wykonać read-only inventory istniejących Root CA (DER, metadata, Master-Key envelope version) i przygotować zatwierdzony plan obsługi niezgodnych/legacy rekordów.
2. Potwierdzić zgodność SPIRE CSR profile oraz root trust semantics z dokładną wersją docelowego SPIRE Server/SDK; uruchomić izolowane E2E bez danych produkcyjnych.
3. Uzgodnić semantykę `kek_id/kek_version`, Master-Key envelope i rewrap Root CA przed możliwością wycofania starego Master Key.
4. Dopiero po przeglądzie tego etapu zaplanować osobno dalsze ustalenia audytu; nie rozpoczynać migracji ML-KEM/ML-DSA w tej fazie.

**Baza danych:** bez migracji schematu i bez modyfikacji danych. Zmieniono jedynie filtrowanie zapytania wybierającego aktywny CA: rekord bez `expires_at` nie jest już kwalifikowany do użycia.
