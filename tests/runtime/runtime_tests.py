#!/usr/bin/env python3
"""Read-only health checks and low-volume, authenticated KMS API checks.

Secrets are requested with getpass and held only in this process. Request bodies,
responses, ciphertexts, and secrets are never printed or written to disk.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = [
    "docker",
    "compose",
    "-f",
    "docker-compose.yml",
    "-f",
    "docker-compose.dev.yml",
]
BASE_URL_DEFAULT = "http://127.0.0.1:8081"
API_ENCRYPT = "/api/v1/encrypt"
API_DECRYPT = "/api/v1/decrypt"


@dataclass
class HttpResult:
    status: int
    body: bytes


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


HTTP = urllib.request.build_opener(NoRedirect())


def report(label: str, passed: bool, detail: str = "") -> None:
    state = "PASS" if passed else "FAIL"
    suffix = f" — {detail}" if detail else ""
    print(f"[{state}] {label}{suffix}")


def note(label: str, detail: str = "") -> None:
    suffix = f" — {detail}" if detail else ""
    print(f"[INFO] {label}{suffix}")


def blocked(label: str, detail: str) -> int:
    print(f"[BLOCKED] {label} — {detail}")
    return 3


def safe_url(value: str) -> str:
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("Only loopback HTTP URLs are accepted; secrets must not be sent over an untrusted network")
    return value.rstrip("/")


def run_capture(args: list[str], timeout: int = 45) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
        check=False,
    )


def container_details(name: str) -> dict[str, Any] | None:
    result = run_capture(["docker", "inspect", name])
    if result.returncode != 0:
        return None
    try:
        return json.loads(result.stdout)[0]
    except (ValueError, IndexError, TypeError):
        return None


def container_running(name: str) -> tuple[bool, str]:
    details = container_details(name)
    if not details:
        return False, "container not found"
    state = details.get("State", {})
    running = bool(state.get("Running"))
    health = state.get("Health", {}).get("Status", "not configured")
    return running, f"running={str(running).lower()}, health={health}"


def compose_vhsm_status() -> tuple[int, str]:
    args = COMPOSE + [
        "--profile",
        "tools",
        "run",
        "--rm",
        "--no-deps",
        "kms-ceremony-cli",
        "cargo",
        "run",
        "-p",
        "kms-ceremony-cli",
        "--",
        "status",
        "--socket-path",
        "/run/vhsm/vhsm.sock",
        "--shares-dir",
        "./out/shares",
    ]
    result = run_capture(args, timeout=180)
    state_match = re.search(r"^STATE: ([A-Z_]+)$", result.stdout, re.MULTILINE)
    return result.returncode, state_match.group(1) if state_match else "STATUS_UNAVAILABLE"


def health(_: argparse.Namespace) -> int:
    base_url = safe_url(BASE_URL_DEFAULT)
    overall = True

    for name in ("kms_db", "vhsm_daemon", "kms_service_dev"):
        running, detail = container_running(name)
        report(f"Docker {name}", running, detail)
        overall &= running

    db = container_details("kms_db")
    db_healthy = bool(db and db.get("State", {}).get("Health", {}).get("Status") == "healthy")
    report("PostgreSQL Compose healthcheck", db_healthy, "pg_isready; schema/migrations are not verified here")
    overall &= db_healthy

    port_binding_ok = False
    port_addresses: list[str] = []
    service = container_details("kms_service_dev")
    if service:
        bindings = service.get("NetworkSettings", {}).get("Ports", {}).get("8080/tcp", []) or []
        port_addresses = [
            binding.get("HostIp", "?")
            for binding in bindings
            if binding.get("HostPort") == "8081"
        ]
        port_binding_ok = bool(port_addresses) and "127.0.0.1" in port_addresses and all(
            address in {"127.0.0.1", "::1"} for address in port_addresses
        )
    actual_bindings = ",".join(port_addresses) if port_addresses else "8081 binding missing"
    report("KMS port loopback binding", port_binding_ok, f"{actual_bindings}:8081 → container 8080")
    overall &= port_binding_ok

    try:
        result = http_request("GET", base_url + "/health", None, timeout=5)
        payload = json.loads(result.body)
        health_ok = result.status == 200 and payload.get("status") == "ok" and payload.get("database") == "ok"
        report("HTTP /health", health_ok, f"HTTP {result.status}; DB={payload.get('database')}, Redis={payload.get('redis')}")
        # `kms` is currently hard-coded by the endpoint and is not treated as an HSM readiness signal.
        note("/health kms field", f"reports {payload.get('kms')!r}; current handler does not query vHSM")
        overall &= health_ok
    except Exception as error:  # noqa: BLE001 - display sanitized failure only
        report("HTTP /health", False, type(error).__name__)
        overall = False

    try:
        result = http_request("GET", base_url + "/status", None, timeout=5)
        payload = json.loads(result.body)
        status_ok = result.status == 200 and payload.get("status") == "READY"
        report("HTTP /status", status_ok, f"HTTP {result.status}; endpoint reports {payload.get('status')!r} (static handler, not dependency readiness)")
        overall &= status_ok
    except Exception as error:  # noqa: BLE001 - display sanitized failure only
        report("HTTP /status", False, type(error).__name__)
        overall = False

    for container, path, label in (
        ("vhsm_daemon", "/run/vhsm/vhsm.sock", "vHSM socket file"),
        ("kms_service_dev", "/run/vhsm/vhsm.sock", "KMS-mounted vHSM socket file"),
        ("kms_service_dev", "/run/kms/kms.sock", "KMS UDS file"),
    ):
        check = run_capture(["docker", "exec", container, "test", "-S", path])
        ok = check.returncode == 0
        report(label, ok, path)
        overall &= ok

    status_code, vhsm_state = compose_vhsm_status()
    vhsm_ready = status_code == 0 and vhsm_state == "READY"
    report("vHSM protocol + signed manifest + authorization", vhsm_ready, vhsm_state)
    overall &= vhsm_ready

    print("[INFO] A successful container/socket/HTTP health check alone does not prove HTTP→KMS→vHSM crypto readiness.")
    return 0 if overall else 1


def http_request(
    method: str,
    url: str,
    body: bytes | None,
    *,
    service_id: str | None = None,
    signing_secret: bytearray | None = None,
    signed_as: str | None = None,
    invalid_signature: bool = False,
    timeout: int = 20,
) -> HttpResult:
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if service_id is not None and signing_secret is not None:
        timestamp = str(int(time.time()))
        nonce = str(uuid.uuid4())
        body_hash = hashlib.sha256(body or b"").hexdigest()
        canonical = f"{method}:{urllib.parse.urlparse(url).path}:{timestamp}:{nonce}:{body_hash}"
        signature = hmac.new(bytes(signing_secret), canonical.encode(), hashlib.sha256).hexdigest()
        if invalid_signature:
            signature = "00" * 32
        headers.update(
            {
                "X-Service-ID": signed_as or service_id,
                "X-Timestamp": timestamp,
                "X-Nonce": nonce,
                "X-Signature": signature,
            }
        )

    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with HTTP.open(request, timeout=timeout) as response:
            return HttpResult(response.status, response.read(12 * 1024 * 1024))
    except urllib.error.HTTPError as error:
        # Consume but never print an error body: it may contain data from the request.
        return HttpResult(error.code, error.read(12 * 1024 * 1024))


def json_body(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def secure_identity(prompt_label: str, default_id: str) -> tuple[str, bytearray]:
    service_id = input(f"{prompt_label} service ID [{default_id}]: ").strip() or default_id
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", service_id):
        raise ValueError("Service ID contains unsupported characters")
    secret = getpass.getpass(f"{prompt_label} HMAC secret (input hidden): ")
    if not secret:
        raise ValueError("HMAC secret must not be empty")
    return service_id, bytearray(secret.encode("utf-8"))


def debug_http_logging_enabled() -> bool:
    details = container_details("kms_service_dev")
    if not details:
        return True
    env = details.get("Config", {}).get("Env", [])
    rust_log = next((entry.partition("=")[2] for entry in env if entry.startswith("RUST_LOG=")), "")
    return bool(re.search(r"(?:^|[, ])(?:trace|debug)(?:$|[, ,])|=\s*(?:trace|debug)(?:$|,)", rust_log, re.IGNORECASE))


def refuse_if_debug_body_logging() -> bool:
    if debug_http_logging_enabled():
        print("[BLOCKED] KMS HTTP debug logging is enabled. Its middleware records request JSON bodies; no crypto/auth test request was sent to avoid logging plaintext.")
        print("[INFO] Run these tests only after the KMS process uses a non-debug HTTP request logger; this harness will not restart or reconfigure Compose.")
        return True
    return False


def encrypt_round_trip(base_url: str, caller: str, secret: bytearray, target: str, data: bytes) -> bool:
    encrypted_response = http_request(
        "POST",
        base_url + API_ENCRYPT,
        json_body({"target_service": target, "plaintext": base64.b64encode(data).decode("ascii")}),
        service_id=caller,
        signing_secret=secret,
    )
    if encrypted_response.status != 200:
        return False
    try:
        encrypted = json.loads(encrypted_response.body)
        ciphertext = encrypted["ciphertext"]
        version = encrypted["master_key_version"]
        if not isinstance(ciphertext, str) or not isinstance(version, int):
            return False
    except (ValueError, KeyError, TypeError):
        return False

    decrypted_response = http_request(
        "POST",
        base_url + API_DECRYPT,
        json_body({"target_service": target, "ciphertext": ciphertext, "master_key_version": version}),
        service_id=caller,
        signing_secret=secret,
    )
    if decrypted_response.status != 200:
        return False
    try:
        decrypted = json.loads(decrypted_response.body)
        return base64.b64decode(decrypted["plaintext"], validate=True) == data
    except (ValueError, KeyError, TypeError):
        return False


def audit_event_count_since(start_epoch: int, caller: str, target: str, status: str) -> int | None:
    # IDs are syntax-restricted before interpolation; secret material is never included.
    if (
        not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", caller)
        or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", target)
        or status not in {"SUCCESS", "ACCESS_DENIED"}
    ):
        return None
    query = (
        "SELECT COUNT(*) FROM audit_logs "
        f"WHERE created_at >= to_timestamp({int(start_epoch)}) "
        f"AND caller_service = '{caller}' AND target_service = '{target}' "
        f"AND action IN ('EncryptData','DecryptData') AND status = '{status}';"
    )
    shell = (
        'PGPASSWORD="$(cat /run/secrets/db_root_pass)" '
        'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" '
        f'-v ON_ERROR_STOP=1 -Atc "{query}"'
    )
    result = run_capture(["docker", "exec", "kms_db", "sh", "-lc", shell])
    if result.returncode != 0:
        return None
    try:
        return int(result.stdout.strip())
    except ValueError:
        return None


def verify_audit_since(start_epoch: int, caller: str, target: str) -> bool:
    count = audit_event_count_since(start_epoch, caller, target, "SUCCESS")
    return count is not None and count >= 2


def crypto_roundtrip(args: argparse.Namespace) -> int:
    base_url = safe_url(args.base_url)
    if refuse_if_debug_body_logging():
        return 3
    caller, secret = secure_identity("Authorized", "citizen-docs-service")
    target = input("Authorized target service [docs-driver-license]: ").strip() or "docs-driver-license"
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", target):
        secret[:] = b"\x00" * len(secret)
        raise ValueError("Target service contains unsupported characters")

    tests = [
        ("empty", b""),
        ("short-text", b"runtime crypto test"),
        ("utf8-polish", "Zażółć gęślą jaźń — łódź".encode("utf-8")),
        ("special-characters", b"!@#$%^&*()[]{}<>/?\\\"'"),
        ("json-payload", json_body({"test": True, "utf8": "ąćęłńóśźż", "array": [1, 2, 3]})),
        ("long-text", b"KMS runtime roundtrip. " * 4096),
        ("larger-payload-256k", b"R" * (256 * 1024)),
    ]
    start_epoch = int(time.time())
    all_ok = True
    try:
        for label, data in tests:
            passed = encrypt_round_trip(base_url, caller, secret, target, data)
            report(label, passed, "round trip; payload not displayed")
            all_ok &= passed
        for index in range(5):
            passed = encrypt_round_trip(base_url, caller, secret, target, f"repeat-{index}".encode())
            report(f"repeat-{index + 1}", passed, "independent round trip")
            all_ok &= passed
        audit_ok = verify_audit_since(start_epoch, caller, target)
        report("Audit chain attribution", audit_ok, "successful encrypt/decrypt events attributed to caller and target")
        all_ok &= audit_ok
    finally:
        secret[:] = b"\x00" * len(secret)
    return 0 if all_ok else 1


def authorization(args: argparse.Namespace) -> int:
    base_url = safe_url(args.base_url)
    if refuse_if_debug_body_logging():
        return 3
    allowed_id, allowed_secret = secure_identity("Allowed", "citizen-docs-service")
    denied_id, denied_secret = secure_identity("Authenticated but denied", "messaging-service")
    if hmac.compare_digest(allowed_secret, denied_secret):
        allowed_secret[:] = b"\x00" * len(allowed_secret)
        denied_secret[:] = b"\x00" * len(denied_secret)
        print("[BLOCKED] Supplied caller secrets are identical; caller-spoof rejection cannot be validated safely.")
        return 3

    target = input("Allowed target service [docs-driver-license]: ").strip() or "docs-driver-license"
    start_epoch = int(time.time())
    sample = b"authorization test payload"
    all_ok = True
    try:
        encrypted_result = http_request(
            "POST", base_url + API_ENCRYPT,
            json_body({"target_service": target, "plaintext": base64.b64encode(sample).decode("ascii")}),
            service_id=allowed_id, signing_secret=allowed_secret,
        )
        allowed_encrypt = encrypted_result.status == 200
        report("Authorized caller encrypt", allowed_encrypt, f"HTTP {encrypted_result.status}")
        all_ok &= allowed_encrypt

        ciphertext: str | None = None
        version: int | None = None
        if allowed_encrypt:
            try:
                encrypted = json.loads(encrypted_result.body)
                ciphertext, version = encrypted["ciphertext"], encrypted["master_key_version"]
            except (ValueError, KeyError, TypeError):
                all_ok = False

        if ciphertext is not None and version is not None:
            decrypted_result = http_request(
                "POST", base_url + API_DECRYPT,
                json_body({"target_service": target, "ciphertext": ciphertext, "master_key_version": version}),
                service_id=allowed_id, signing_secret=allowed_secret,
            )
            allowed_decrypt = decrypted_result.status == 200
            report("Authorized caller decrypt", allowed_decrypt, f"HTTP {decrypted_result.status}")
            all_ok &= allowed_decrypt

        denied_body = json_body({"target_service": target, "plaintext": base64.b64encode(sample).decode("ascii")})
        denied_result = http_request("POST", base_url + API_ENCRYPT, denied_body, service_id=denied_id, signing_secret=denied_secret)
        denied = denied_result.status == 403
        report("Authenticated caller without grant", denied, f"HTTP {denied_result.status}; expected 403")
        all_ok &= denied
        denied_audit_count = audit_event_count_since(start_epoch, denied_id, target, "ACCESS_DENIED")
        denied_audit_ok = denied_audit_count is not None and denied_audit_count >= 1
        report("Denied-operation audit", denied_audit_ok, "ACL denial attributed to denied caller and requested target")
        all_ok &= denied_audit_ok

        unknown_target = http_request(
            "POST", base_url + API_ENCRYPT,
            json_body({"target_service": "runtime-unconfigured-target", "plaintext": base64.b64encode(sample).decode("ascii")}),
            service_id=allowed_id, signing_secret=allowed_secret,
        )
        target_denied = unknown_target.status == 403
        report("Unconfigured target", target_denied, f"HTTP {unknown_target.status}; expected 403")
        all_ok &= target_denied

        spoof = http_request(
            "POST", base_url + API_ENCRYPT, denied_body,
            service_id=allowed_id, signing_secret=allowed_secret, signed_as=denied_id,
        )
        spoof_denied = spoof.status == 401
        report("Caller-ID spoof with other identity header", spoof_denied, f"HTTP {spoof.status}; expected 401")
        all_ok &= spoof_denied

        unauthenticated = http_request("POST", base_url + API_ENCRYPT, denied_body)
        unauth_denied = unauthenticated.status == 401
        report("Missing authentication", unauth_denied, f"HTTP {unauthenticated.status}; expected 401")
        all_ok &= unauth_denied

        invalid_signature = http_request(
            "POST", base_url + API_ENCRYPT, denied_body,
            service_id=allowed_id, signing_secret=allowed_secret, invalid_signature=True,
        )
        bad_signature_denied = invalid_signature.status == 401
        report("Invalid HMAC signature", bad_signature_denied, f"HTTP {invalid_signature.status}; expected 401")
        all_ok &= bad_signature_denied

        audit_ok = verify_audit_since(start_epoch, allowed_id, target)
        report("Audit caller/target attribution", audit_ok, "successful crypto operations attributed to allowed caller and target")
        all_ok &= audit_ok
    finally:
        allowed_secret[:] = b"\x00" * len(allowed_secret)
        denied_secret[:] = b"\x00" * len(denied_secret)
    return 0 if all_ok else 1


def invalid_input(args: argparse.Namespace) -> int:
    base_url = safe_url(args.base_url)
    if refuse_if_debug_body_logging():
        return 3
    caller, secret = secure_identity("Authorized", "citizen-docs-service")
    target = input("Authorized target service [docs-driver-license]: ").strip() or "docs-driver-license"
    setup = http_request(
        "POST",
        base_url + API_ENCRYPT,
        json_body({"target_service": target, "plaintext": base64.b64encode(b"runtime invalid-version probe").decode("ascii")}),
        service_id=caller,
        signing_secret=secret,
    )
    if setup.status != 200:
        secret[:] = b"\x00" * len(secret)
        report("Valid ciphertext setup for version check", False, f"HTTP {setup.status}")
        return 1
    try:
        valid_ciphertext = json.loads(setup.body)
        valid_ciphertext_b64 = valid_ciphertext["ciphertext"]
        valid_version = valid_ciphertext["master_key_version"]
        if not isinstance(valid_ciphertext_b64, str) or not isinstance(valid_version, int):
            raise ValueError("unexpected Encrypt response")
    except (ValueError, KeyError, TypeError):
        secret[:] = b"\x00" * len(secret)
        report("Valid ciphertext setup for version check", False, "unexpected Encrypt response")
        return 1

    unsupported_version = valid_version + 1 if valid_version < 2_147_483_647 else valid_version - 1
    tests: list[tuple[str, bytes, int]] = [
        ("invalid-json", b"{not-json", 400),
        ("missing-required-fields", b"{}", 422),
        ("invalid-base64", json_body({"target_service": target, "plaintext": "%%%"}), 400),
        ("malformed-ciphertext", json_body({"target_service": target, "ciphertext": base64.b64encode(b"not-an-envelope").decode("ascii"), "master_key_version": valid_version}), 422),
        ("unsupported-master-version", json_body({"target_service": target, "ciphertext": valid_ciphertext_b64, "master_key_version": unsupported_version}), 422),
    ]
    all_ok = True
    try:
        for label, body, expected in tests:
            result = http_request("POST", base_url + (API_ENCRYPT if label in {"invalid-json", "missing-required-fields", "invalid-base64"} else API_DECRYPT), body, service_id=caller, signing_secret=secret)
            accepted = result.status in expected if isinstance(expected, tuple) else result.status == expected
            expected_text = "/".join(map(str, expected)) if isinstance(expected, tuple) else str(expected)
            report(label, accepted, f"HTTP {result.status}; expected {expected_text}")
            all_ok &= accepted
    finally:
        secret[:] = b"\x00" * len(secret)
    return 0 if all_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Safe KMS runtime checks; secrets are prompted without echo.")
    parser.add_argument("mode", choices=("health", "crypto", "authorization", "invalid-input"))
    parser.add_argument("--base-url", default=BASE_URL_DEFAULT)
    args = parser.parse_args()
    try:
        if shutil.which("docker") is None:
            print("[BLOCKED] Docker CLI is unavailable; runtime diagnostics require Docker Compose.")
            return 3
        compose = subprocess.run(
            ["docker", "compose", "version"],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
        if compose.returncode != 0:
            print("[BLOCKED] Docker Compose v2 is unavailable; no runtime test was run.")
            return 3
        if args.mode == "health":
            return health(args)
        if args.mode == "crypto":
            return crypto_roundtrip(args)
        if args.mode == "authorization":
            return authorization(args)
        return invalid_input(args)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"[FAIL] Runtime test could not complete ({type(error).__name__}).")
        return 1


if __name__ == "__main__":
    sys.exit(main())
