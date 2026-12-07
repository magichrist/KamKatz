"""Code-only tests for deterministic secret redaction (no documentation files)."""

from __future__ import annotations

import pytest

from kamkatz.evidence import MAX_INPUT_CHARS, REDACTED, RedactionError, Redactor

CANARY = "canary-SUPER-SECRET-42"


def test_canary_in_text_is_replaced_without_mutating_input() -> None:
    original = f"login failed for {CANARY}"
    redactor = Redactor([CANARY])
    result = redactor.redact_text(original)
    assert result == f"login failed for {REDACTED}"
    assert original == f"login failed for {CANARY}"
    assert CANARY not in result


def test_userinfo_url_masks_user_and_password_and_keeps_host() -> None:
    text = f"rtsp://admin:hunter2@192.0.2.10:554/stream1?token={CANARY}"
    redactor = Redactor([CANARY])
    result = redactor.redact_url(text)
    assert "admin" not in result
    assert "hunter2" not in result
    assert "192.0.2.10:554/stream1" in result
    assert f"token={REDACTED}" in result
    assert CANARY not in result


def test_bare_userinfo_url_is_masked_too() -> None:
    result = Redactor().redact_text("http://admin@192.0.2.10/")
    assert "admin@" not in result
    assert f"http://{REDACTED}@192.0.2.10/" == result


@pytest.mark.parametrize(
    "header",
    [
        "Authorization: Basic YWRtaW46aHVudGVyMg==",
        "authorization: Bearer abcdef123456",
        "Proxy-Authorization: Digest username=admin, nonce=xyz",
        "WWW-Authenticate: Digest realm=camera",
        "WS-Security: UsernameToken PasswordDigest=abcd",
    ],
)
def test_authorization_headers_are_masked(header: str) -> None:
    result = Redactor().redact_text(f"GET / HTTP/1.1\n{header}\nHost: 192.0.2.10")
    assert header not in result
    assert f": {REDACTED}" in result
    assert "Host: 192.0.2.10" in result


def test_ws_security_xml_password_and_nonce_are_masked() -> None:
    xml = (
        "<wsse:UsernameToken><wsse:Username>admin</wsse:Username>"
        f"<wsse:Password Type='...'>{CANARY}</wsse:Password>"
        "<wsse:Nonce>abc123</wsse:Nonce></wsse:UsernameToken>"
    )
    result = Redactor([CANARY]).redact_text(xml)
    assert CANARY not in result
    assert "abc123" not in result
    assert "<wsse:Username>admin</wsse:Username>" in result
    assert f"<wsse:Password Type='...'>{REDACTED}</wsse:Password>" in result


@pytest.mark.parametrize("param", ["password", "token", "api_key", "secret", "auth", "key"])
def test_sensitive_query_parameters_are_masked(param: str) -> None:
    url = f"http://192.0.2.10/?lang=en&{param}={CANARY}&next=/home"
    result = Redactor([CANARY]).redact_url(url)
    assert CANARY not in result
    assert f"{param}={REDACTED}" in result
    assert "lang=en" in result
    assert "next=/home" in result


def test_mapping_redaction_masks_sensitive_keys_and_nested_canaries() -> None:
    payload = {
        "password": CANARY,
        "username": "admin",
        "nested": {"api_token": CANARY, "url": f"http://u:p@192.0.2.10/?token={CANARY}"},
        "items": [CANARY, {"secret": CANARY, "plain": "ok"}],
    }
    redactor = Redactor([CANARY])
    result = redactor.redact_mapping(payload)
    assert result is not payload
    assert result["password"] == REDACTED
    assert result["nested"]["api_token"] == REDACTED
    assert result["nested"]["url"] == f"http://{REDACTED}@192.0.2.10/?token={REDACTED}"
    assert result["items"][0] == REDACTED
    assert result["items"][1]["secret"] == REDACTED
    assert result["items"][1]["plain"] == "ok"
    assert result["username"] == "admin"
    assert payload["password"] == CANARY


def test_generic_redact_keeps_numeric_and_null_values() -> None:
    result = Redactor().redact({"ok": True, "count": 3, "missing": None, "ratio": 0.5})
    assert result == {"ok": True, "count": 3, "missing": None, "ratio": 0.5}


def test_url_encoded_canary_is_masked() -> None:
    result = Redactor([CANARY]).redact_text("note=canary%2DSUPER%2DSECRET%2D42")
    assert "canary%2DSUPER" not in result
    assert REDACTED in result


def test_redaction_is_deterministic_and_marker_is_stable() -> None:
    assert REDACTED == "[REDACTED]"
    first = Redactor([CANARY, "short"])
    second = Redactor(["short", CANARY])
    value = f"{CANARY} short"
    assert first.redact_text(value) == second.redact_text(value) == f"{REDACTED} {REDACTED}"


def test_oversized_input_and_mapping_fail_closed() -> None:
    redactor = Redactor([CANARY])
    with pytest.raises(RedactionError):
        redactor.redact_text("x" * (MAX_INPUT_CHARS + 1))
    with pytest.raises(RedactionError):
        redactor.redact_mapping({str(i): i for i in range(1_001)})


def test_blank_and_oversized_secrets_are_ignored() -> None:
    redactor = Redactor(["   ", "x" * 513])
    assert redactor.secrets == ()


def test_non_string_inputs_are_rejected() -> None:
    redactor = Redactor()
    with pytest.raises(TypeError):
        redactor.redact_text(12)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        redactor.add_secret(12)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Redactor(CANARY)  # type: ignore[arg-type]
