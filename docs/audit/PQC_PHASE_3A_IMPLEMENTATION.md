# PQC Phase 3A — Granica zaufania KMS ↔ vHSM

**Data:** 2026-12-31  
**Status:** implementacja wykonana; weryfikacja Linux/UDS oraz konfiguracji uruchomionych wolumenów pozostaje wymagana. Nie deklaruję pełnego zakończenia kryteriów bezpieczeństwa przed zaliczeniem Linux CI.  
**Zakres:** izolacja tożsamości kontenerów, kernelowa weryfikacja peer UID/GID, ograniczenie protokołu vHSM do ról KMS/operator, bez zmian w kryptografii, Root CA custody, Shamir ani formacie VKMS-v3.

## 1. Potwierdzone problemy

Bezpośredni przegląd kodu i checked-in konfiguracji potwierdził:

- vHSM przed zmianą sprawdzał Linux `SO_PEERCRED` tylko przez UID i używał globalnej allowlisty. Po przejściu tej jednej kontroli peer mógł wysłać dowolny wariant HSM request.
- Domyślna polityka vHSM akceptowała effective UID samego demona. Dev obrazy nie definiowały `USER`, a vHSM, KMS i ceremonia korzystały z tego samego obrazu. Zatem konfiguracja dev uruchamiała je jako root; release Dockerfile z kolei nadawał tym różnym rolom ten sam UID/GID `10001:10001`.
- `AuthorizeKeyringOperations`, keyring restore/ceremony, runtime crypto i CA requests były dostępne przez ten sam endpoint. W szczególności authorization była dozwolona przed unseal; kontrola `initialized` nie ograniczała jej do KMS.
- KMS IPC client nie sprawdzał peer credentials serwera przed zapisaniem requestu.
- KMS signing socket w `kms-infra` był przygotowywany jako world-writable; KMS listener zakładał, że jego katalog może chmodować proces KMS. To nie współgrało z uruchomieniem KMS jako dedykowanego nie-root UID.
- Wykonanie bezpośredniego Encrypt/Decrypt przez ceremonia CLI pozwalało ominąć KMS HTTP ACL/audit.

Historyczne ustalenia audit i Etapów 1/2 zachowano; poniższa ocena jest nową weryfikacją bieżącego kodu, nie zmianą ich opisów.

## 2. Model zagrożeń przed zmianą

Socket vHSM (`/run/vhsm/vhsm.sock`) stanowił granicę opartą o lokalny filesystem plus UID peer. Wszystkie procesy z dozwolonym UID i dostępem do współdzielonego wolumenu były jedną rolą. Proces ten mógł wywołać lifecycle/unseal/authorization, Encrypt/Decrypt/GenerateDataKey i operacje Root CA bez przejścia przez KMS use case ACL/audit. Komunikat IPC nie zawierał authenticated identity, ale serwer nie miał również odrębnego OS role dla tych kategorii.

Root host/administrator lub każdy proces działający pod tym samym UID co zaufany klient mógł podszyć się pod tę principal. Było to szczególnie dotkliwe dla UID 0 w dev i współdzielonego UID 10001 w release image.

## 3. Nowy model zaufania

| Principal         | UID:GID                                        | Dostęp do socketu vHSM                                                                                            | Dozwolone operacje                                                                                                                                                                                                        |
| ----------------- | ---------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| vHSM daemon       | `10003:10005` (GID socketu jako primary)       | Właściciel endpointu                                                                                              | Tworzy i odtwarza socket; nie jest klientem protokołu.                                                                                                                                                                    |
| KMS service       | `10001:10001`, dodatkowa grupa socketu `10005` | Connect do endpointu `0660`                                                                                       | Ping/Status, weryfikacja manifestu, authorization po istniejącym KMS ACL/audit flow, runtime crypto, Root CA init/load i intermediate CSR signing wymagane przez KMS use cases. Bez master-key ceremony/restore/rotation. |
| Ceremony operator | `10002:10002`, dodatkowa grupa socketu `10005` | Connect do endpointu `0660`                                                                                       | Ceremonia, restore/verify/commit/activation lifecycle i Status. Bez authorization, crypto i CA.                                                                                                                           |
| Pozostały UID/GID | Inny niż dokładne skonfigurowane pary          | Połączenie może być odrzucone przez mode/group; jeśli ma filesystem access, peer jest odrzucony przez role policy | Żadne.                                                                                                                                                                                                                    |

KMS pozostaje zaufaną principalą dla dozwolonych operacji runtime. vHSM nie ma dostępu do KMS DB ani sam nie weryfikuje każdej aplikacyjnej reguły ACL/audit; KMS HTTP use cases pozostają punktem kontroli tych reguł. Proces lub kod, któremu nadano dokładny UID/GID KMS, jest z definicji tą samą principalą kernelową i nadal może bezpośrednio wysłać dozwolone żądania KMS. Przejęcie KMS UID lub host root nie jest izolowane przez UDS peer credentials.

Operator może przygotować/przywrócić keyring, ale nie może wywołać `AuthorizeKeyringOperations`. Po aktywacji ceremonia CLI przesyła podpisany manifest przez już istniejący `/api/v1/ceremonies`; KMS sprawdza, że manifest odpowiada załadowanemu vHSM keyring, egzekwuje istniejący `MasterKeyActivate` ACL, zapisuje event audit, unieważnia cache i dopiero potem autoryzuje operacje vHSM. Błąd HSM pozostawia audit do idempotentnego retry. Root CA private key pozostaje wyłącznie w vHSM.

## 4. Zastosowane zabezpieczenia

- Dodano typed `PeerCredentials { pid, uid, gid }`, pobierane z Linux `SO_PEERCRED`, oraz dokładną politykę KMS/operator par UID/GID. Konfiguracja jest wymagana; brak, błędne ID i identyczne UID KMS/operator powodują odmowę startu.
- Listener vHSM odczytuje peer credentials zaraz po `accept` i przed spawn/read/deserialize; brak/mismatch kończy połączenie. Rola pochodzi wyłącznie z kernel credentials, nigdy z JSON.
- Klient sprawdza `SO_PEERCRED` UID+GID serwera zaraz po `connect`, przed pierwszym zapisem. Brak `VHSM_SERVER_UID/GID`, błąd API systemowego lub mismatch zwraca `PeerAuthentication` i nie wysyła requestu.
- Handler ma oddzielne allowlisty requestów KMS i operator. Nieznane/niedozwolone operacje zwracają 403 i czyszczą pola wrażliwe. `SignWithCaKey` (arbitrary TBS) i bezpośrednie `GenerateRootCaKey` nie są dozwolone żadnej roli.
- Socket directory vHSM musi być rzeczywistym katalogiem należącym do euid demona, ustawiany jest na `0711`; socket jest sprawdzany po bind i ustawiany na UID demona, skonfigurowany socket GID, mode `0660`. Directory nie jest writable dla peerów, którzy znają ścieżkę. Restart usuwa tylko stary socket (nie zwykły plik/symlink) i odtwarza politykę.
- Wspólny filesystem group `10005` służy wyłącznie do connect do socketu. Sama przynależność do tej grupy nie ustala roli: UID+primary GID muszą pasować do jednej z dwóch jawnych par.
- KMS signing socket `/run/kms` jest KMS-owned, `0710`, zamiast `0770/777`; SPIRE Server ma odrębny UID `10006`, dodatkową grupę KMS GID `10001`, a KMS allowlistuje go jawnie. Init volume ustawia owner/mode.
- `kms-cli` Encrypt/Decrypt przestał wołać raw vHSM. Korzysta z istniejącego podpisanego HTTP API KMS, stałego targetu `kms-cli`, istniejących audit use cases i dwóch wąskich reguł ACL Encrypt/Decrypt dla własnego targetu. Nie dodano szerszego dostępu do innych usług.
- `AuthorizeKeyringOperations` nie jest już wywoływane z ceremony UID: aktywacyjny HTTP use case KMS weryfikuje manifest, zapisuje audit przed authorization i obsługuje retry po błędzie vHSM. Nie dodano równoległego endpointu/systemu auth; używany jest istniejący endpoint, HMAC authentication i `MasterKeyActivate` ACL.
- Dla Windows brak rzeczywistego UDS backendu; listener pozostaje platformowo fail-closed/mock, a client zwraca `PlatformNotSupported`. Pozostałe Unixy bez zaimplementowanego credential backendu również odmawiają uruchomienia.

Dodatkowe mTLS nie zostało wprowadzone: lokalny AF_UNIX socket z ograniczonym katalogiem, odrębnymi OS identities i kernelowym uwierzytelnieniem obu końców ma właściwe mechanizmy dla tego boundary. Root host pozostaje administratorem zaufanym.

## 5. Zmiany IPC/API i kompatybilność

Nie zmieniono JSON HSM enum, pól, wersji ani ramkowania; nie dodano caller identity/capability do payloadu. Żądania spoza roli kończą się dotychczasowym typem `HsmResponse::Error` (403), więc to zmiana uprawnień semantycznych, nie formatu HSM wire. KMS/ceremony dostają wymagane zmienne expected server UID/GID.

Istniejący KMS HTTP endpoint `POST /api/v1/ceremonies` wymaga teraz pola `keyring_manifest` dla eventu aktywacji. Ceremony CLI wysyła manifest razem z HMAC-authenticated activation event; starszy klient bez pola nie wykona nowego flow authorization i musi zostać zaktualizowany. Manifest nie zawiera share material. Jest to celowa zmiana API HTTP, nie protokołu vHSM.

Zewnętrzni/niestandardowi klienci vHSM, które nie ustawiają expected peer identity lub nie mają skonfigurowanej pary KMS/operator, teraz fail-closed. `kms-cli` demo crypto przeniesiono na HTTP KMS z ACL/auditem. Nie wykonano zmian w formacie VKMS-v3.

## 6. Konfiguracja kontenerów

- Release i dev image definiują UID/GID KMS `10001`, operator `10002`, vHSM `10003`, dedykowaną grupę socketu `10005`.
- Dev Compose jawnie uruchamia KMS/operator/vHSM non-root. KMS i CLI dostają dodatkową grupę socketu; vHSM używa `10005` jako primary GID do bezpiecznego `chown` endpointu.
- Jednorazowy init service przygotowuje właściciela `/run/vhsm` i prawa `0711`; inne init service przygotowują nie-sekretne, rozdzielone cargo/target caches i dane ceremonia.
- `kms-infra/docker-compose.yml`: SPIRE Server działa jako `10006:10006`, zachowuje tylko grupę KMS do połączenia z KMS socketem. Init nie ustawia już `/run/kms` na `0777`; ustawia `10001:10001` i `0710`.
- Pliki Compose/Dockerfile zostały zmienione, lecz żaden obraz nie był budowany, kontener uruchamiany ani restartowany. Nie sprawdzono rzeczywistych owner/mode istniejących named volumes. Infra Compose/user identity wymaga walidacji w izolowanym Linux deployment.

## 7. Zmodyfikowane pliki

### Repozytorium kms-platform

- `.github/workflows/vhsm-uds-security.yml` — nowy Linux CI workflow.
- `Dockerfile`
- `Dockerfile.dev`
- `docker-compose.yml`
- `docker-compose.dev.yml`
- `crates/kms-core/src/hsm/client.rs`
- `crates/kms-core/src/hsm/peer.rs`
- `crates/kms-core/src/hsm/protocol.rs`
- `crates/kms-service/src/application/use_cases/register_master_key_activation.rs`
- `crates/kms-service/config/services_acl.toml`
- `crates/kms-service/src/config/acl.rs`
- `crates/kms-service/src/handlers/ceremonies.rs`
- `crates/kms-service/src/infrastructure/crypto/vhsm_client.rs`
- `crates/kms-service/src/infrastructure/crypto/kms_service.rs`
- `crates/kms-service/src/main.rs`
- `crates/kms-service/src/server/state.rs`
- `crates/kms-ceremony-cli/src/cli/ceremony.rs`
- `crates/kms-ceremony-cli/src/cli/crypto_ops.rs`
- `crates/vhsm-daemon/Cargo.toml`
- `crates/vhsm-daemon/src/handler.rs`
- `crates/vhsm-daemon/src/listener.rs`
- `Cargo.lock`
- `docs/audit/PQC_READINESS_AUDIT.md`
- `docs/audit/PQC_PHASE_3A_IMPLEMENTATION.md`

### Osobne repozytorium infra

- `C:\Users\Neo\Desktop\WWW\kms-infra\docker-compose.yml`

## 8. Testy i wyniki

Uruchomiono na Windows `x86_64-pc-windows-msvc`:

- `cargo fmt --all -- --check` — PASS.
- `cargo check --workspace --all-targets` — PASS.
- `cargo clippy --workspace --all-targets --all-features -- -D warnings` — PASS.
- `cargo test -p kms-core --lib hsm::peer::tests` — 4 passed.
- `cargo test -p kms-service --lib config::acl::tests` — 2 passed.
- `cargo test -p kms-service --lib application::use_cases::register_master_key_activation::tests` — 6 passed.
- `cargo test -p kms-ceremony-cli --lib cli::crypto_ops::tests` — 1 passed.
- `cargo test -p kms-ceremony-cli --lib cli::ceremony::generation_tests::activation_audit_request_carries_manifest_without_share_material` — 1 passed.
- `cargo test -p vhsm-daemon --bin vhsm-daemon handler::tests::ipc_roles_separate_runtime_crypto_from_lifecycle_and_authorization` — 1 passed.
- Łącznie w wybranych uruchomionych testach: **15 passed, 0 failed**.
- Parser PyYAML poprawnie sparsował platformowe `docker-compose.yml`, `docker-compose.dev.yml`, infra `docker-compose.yml` i nowy workflow CI.

Nie uruchomiono na tym hoście:

- Linux-only UDS tests `listener::security_tests` (real kernel `SO_PEERCRED`, UID/GID mismatch, KMS runtime Encrypt/Decrypt, operator denial, socket group/mode i re-creation). Są przygotowane w `vhsm-daemon` i przypięte workflow `.github/workflows/vhsm-uds-security.yml`; muszą przejść w Linux CI.
- Cross-target Linux check został **zablokowany** podczas kompilacji dependency `ring`: brak `x86_64-linux-gnu-gcc`. Nie jest to zaliczony Linux build. Środowisko to Windows i jedyny widoczny WSL distro to `docker-desktop`; nie uruchamiałem Docker ani nie wchodziłem do tej dystrybucji.
- Docker image build, Compose `config` przez Docker, runtime `stat` wolumenów, kontenerowy peer UID/GID i restart/reconnect.
- Pełnego `cargo test --workspace`; uruchomiono testy jednostkowe wyżej.
- E2E KMS HTTP → KMS UDS → vHSM z DB/auditem i prawdziwym unseal.

## 9. Nierozwiązane problemy i ryzyka

### Wymagane przed oznaczeniem etapu zweryfikowanym

1. Zaliczyć Linux CI, w tym listener integration tests. Windows nie kompiluje cfg Linux-only testów, więc `cargo check` na Windows nie jest dowodem poprawności `SO_PEERCRED` runtime.
2. W nieprodukcyjnym Linux Compose sprawdzić `id` effective KMS/operator/vHSM/SPIRE, `stat` `/run/vhsm` i obu socketów, wykonać legalny KMS Encrypt/Decrypt, odrzucenie operator crypto/authorize, restart vHSM i ponowne utworzenie socketu.
3. Potwierdzić, że istniejące zewnętrzne/named volumes można przygotować przez init service bez zmiany wolumenu działającego środowiska. Nie uruchamiano go w tej sesji.

### Granice modelu

- Proces uruchomiony z UID/GID KMS jest kernelowo tą samą principalą. Przejęcie KMS UID, kod execution w KMS albo host root nadal może wysłać dowolne żądanie dozwolone roli KMS, w tym żądania pomijające warstwę HTTP ACL/audit. `SO_PEERCRED` nie rozróżnia callsite ani procesów o dokładnie tej samej parze. Aby bronić się przed przejęciem samego KMS principal, potrzebny byłby osobny protokół delegated authorization/authorizer albo granica procesowa/LSM; nie dodawano nowego systemu w tej fazie.
- KMS ma IPC uprawnienia do Root CA init/load/intermediate CSR signing, wymagane przez istniejące audytowane use cases. Bez protokołu capability vHSM nie może sam udowodnić, że pojedyncze żądanie przeszło przez KMS ACL; ufamy dedykowanemu KMS UID.
- Host root może wejść do namespace, podrobić UID/GID, zmienić wolumeny lub odczytać pamięć; root host jest zaufanym administratorem.
- Credential kontroluje Linux UID i primary/effective GID, nie dowolny zestaw supplementary groups; grupa współdzielona jest używana tylko do filesystem connect.
- Serwer KMS signing UDS nadal używa allowlisty UID (niezależny socket KMS↔SPIRE); checked-in infra przypisuje SPIRE dedykowany UID. Nie jest to wspólny vHSM socket.
- Nie ma jeszcze serwerowego Ping healthcheck w Compose; istniejący healthcheck vHSM sprawdza obecność socket path, więc sam nie rozpoznaje stale socketu. To nie udostępnia operacji, ale jest ryzykiem gotowości/restartu.
- Nie-Linux Unix nie ma implementacji `getpeereid`; obecna aplikacja fail-closed. Windows nie zapewnia tej granicy przez ten transport.

## 10. Sekrety i DB

Nie zmieniono DB, migracji ani danych. Nie zapisano sekretów w plikach tymczasowych/argumentach przez nowe zmiany i nie eksportowano Root CA private key. CLI Encrypt/Decrypt nadal przyjmuje swój istniejący argument wejściowy; zmiana tego UX na stdin/prompt nie była częścią etapu. JSON request body przez reqwest tworzy kopię w bibliotece; nie deklaruje się możliwości jej wyzerowania.

## 11. Rekomendowany następny krok

Uruchomić workflow Linux UDS na PR i test izolowanego Compose bez istniejących danych; potwierdzić ownership/modes po świeżym init i po restarcie. Dopiero potem zatwierdzić rollout osobnych UID/GID i migrację istniejących wolumenów. Osobno ocenić, czy wymagane jest zagrożenie „KMS principal compromise”; jeśli tak, zaprojektować audytowany, ograniczony capability protocol albo procesową/LSM granicę zamiast twierdzić, że `SO_PEERCRED` egzekwuje application ACL. Nie rozpoczęto Etapu 3B.
