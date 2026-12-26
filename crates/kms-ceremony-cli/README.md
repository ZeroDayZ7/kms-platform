# KMS Ceremony CLI

Narzędzie CLI w Rust służące do przeprowadzania ceremonii kluczy oraz odblokowywania (unseal) usługi `vhsm-daemon` przy użyciu schematu Shamir's Secret Sharing (SSS).

---

## Główne Funkcje

- **Dwuetapowa ceremonia:** `interactive` i `rotate-master-key` generują wyłącznie wersję `Pending`; wszystkie zaszyfrowane udziały muszą zostać zapisane, odczytane, odszyfrowane i zweryfikowane przez vHSM. Aktywacja wymaga osobnego, jawnego `activate-master-key`.
- **Manifest keyringu:** `keyring.json` opisuje wymagane wersje i jest uwierzytelniany przez vHSM. `unseal` odtwarza wszystkie wersje wskazane manifestem, nigdy nie wybiera aktywnej wersji przez `max(version)` i nie aktywuje `Pending`.
- **Integralność plików:** Udziały są zapisywane atomowo, bez nadpisywania istniejących plików, z kontrolą sumy i odczytem zwrotnym przed weryfikacją ceremonii.
- **Zeroizacja:** Wszystkie klucze i sekrety w pamięci CLI są automatycznie czyszczone przy zwolnieniu pamięci (`Zeroize on Drop`).

---

## Komendy

### 1. Interaktywna Ceremonia Klucza (`interactive`)

Inicjalizuje `vhsm-daemon`, generuje Master Key w pamięci RAM daemona i zapisuje zaszyfrowane udziały dla Oficerów.

```bash
kms-ceremony-cli interactive --shares 5 --threshold 3 --output-dir ./out

```

Ta komenda kończy się ze statusem `Pending`; nie udostępnia nowego klucza operacjom kryptograficznym. Po sprawdzeniu zapisanych udziałów aktywację wykonuje się osobno:

```bash
kms-ceremony-cli activate-master-key --shares-dir ./out/shares
```

Rotacja działa analogicznie: `rotate-master-key` przygotowuje i weryfikuje nową wersję, a `activate-master-key` przeprowadza jawne zatwierdzenie. Stare wersje pozostają w manifeście i są wymagane do odszyfrowywania starszych danych.

**Uruchomienie w Dockerze:**

```bash
MSYS_NO_PATHCONV=1 docker compose --profile tools run --rm kms-ceremony-cli interactive --socket-path /run/vhsm/vhsm.sock

```

**Opcje:**

- `-s, --shares <N>`: Liczba wszystkich udziałów (domyślnie: `5`).
- `-t, --threshold <T>`: Próg udziałów wymagany do odblokowania (domyślnie: `3`).
- `-o, --output-dir <DIR>`: Katalog wyjściowy dla plików udziałów (domyślnie: `./out`).
- `--socket-path <PATH>`: Ścieżka do gniazda UNIX vHSM (domyślnie: `/run/vhsm/vhsm.sock`).

**Struktura plików wyjściowych:**

```text
out/
└── shares/
  ├── keyring.json
  ├── master_key_v1_share_1.json
  ├── master_key_v1_share_2.json
    └── ...

```

---

### 2. Odblokowanie vHSM (`unseal`)

Ładuje wersje wymienione w uwierzytelnionym `keyring.json`, prosi o hasła Oficerów, weryfikuje zgodność udziałów i wysyła kompletny keyring do `vhsm-daemon`. Manifest `Pending` nie odblokuje operacji KMS.

```bash
kms-ceremony-cli unseal --threshold 3 --shares-dir ./out/shares

```

**Opcje:**

- `-t, --threshold <T>`: Wymagany próg udziałów (domyślnie: `3`).
- `-d, --shares-dir <DIR>`: Katalog zawierający pliki `share_X.json`.
- `--socket-path <PATH>`: Ścieżka do gniazda UNIX vHSM (domyślnie: `/run/vhsm/vhsm.sock`).

---

### 3. Ręczne Inicjalizowanie Klucza (`init-master-key`)

Podanie udziałów bezpośrednio w formacie `INDEX:HEX` przez argumenty CLI:

```bash
kms-ceremony-cli init-master-key --threshold 3 "1:a3f5..." "2:b8c9..." "3:d1e2..."

```

---

## Struktura Pliku Udziału (`share_X.json`)

KONTENER ZASZYFROWANEGO UDZIAŁU OFICERA:

```json
{
  "index": 1,
  "threshold": 3,
  "total_shares": 5,
  "share_hex": "{\"nonce\":\"...\",\"ciphertext\":\"...\",\"kdf_salt\":\"...\"}",
  "share_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "created_at": "2026-08-20T16:00:00Z"
}
```
