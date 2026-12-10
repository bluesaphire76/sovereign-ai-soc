import json
import time

import pytest

from ai_data_control_policy import redact_text, redact_value
from ai_provider_redaction import RedactionOptions
from ai_provider_redaction import redact_text as redact_provider_text


SECRET = "hunter2-Xy9"

RAW_ALERT = {
    "rule": {"id": "5710", "description": "sshd: attempt to login"},
    "data": {"password": SECRET, "smtpPassword": SECRET, "access_token": SECRET, "attempts": 3},
    "full_log": f"login failed password={SECRET} from client",
}


@pytest.mark.parametrize(
    "raw",
    [
        RAW_ALERT,
        json.dumps(RAW_ALERT),
        [RAW_ALERT],
        # A JSON text inside another one, as Wazuh stores some events.
        json.dumps({"message": json.dumps(RAW_ALERT)}),
        f"not json: {json.dumps(RAW_ALERT)}",
    ],
)
def test_allowed_raw_telemetry_keeps_the_event_but_not_its_secrets(raw):
    result = redact_value({"raw_alert": raw}, external_sensitive=True, allow_raw_telemetry=True)
    text = json.dumps(result.transformed_value)

    assert "attempt to login" in text
    assert SECRET not in text
    assert result.applied is True


def test_raw_telemetry_stays_out_when_it_is_not_allowed():
    result = redact_value({"raw_alert": RAW_ALERT}, external_sensitive=True)

    assert result.transformed_value == {"raw_alert": "[REDACTED_RAW_TELEMETRY]"}


def test_allowed_personal_data_is_still_searched_for_secrets():
    result = redact_value(
        {"user": {"name": "ana@example.com", "password": SECRET}},
        external_sensitive=True,
        allow_personal_data=True,
    )

    assert result.transformed_value["user"]["name"] == "ana@example.com"
    assert SECRET not in str(result.transformed_value)


@pytest.mark.parametrize(
    "text",
    [
        f'{{"password": "{SECRET}"}}',
        f"{{'password': '{SECRET}'}}",
        f'{{\\"password\\": \\"{SECRET}\\", \\"level\\": 3}}',
        f'"user_password" : "{SECRET} with spaces"',
        f"password={SECRET}",
        f"Authorization: Bearer {SECRET}",
        f'"authorization": "Basic {SECRET}"',
        f"api_key: {SECRET}",
    ],
)
def test_secrets_in_text_are_found_with_and_without_quotes(text):
    assert SECRET not in redact_text(text, external_sensitive=False).transformed_value
    assert SECRET not in redact_provider_text(text, RedactionOptions()).value


def test_only_the_secret_is_removed_from_json_text():
    text = '{"password": "x1", "level": 3, "max_tokens": 500, "note": "password policy ok"}'
    redacted = redact_text(text, external_sensitive=False).transformed_value

    assert '"level": 3, "max_tokens": 500, "note": "password policy ok"' in redacted
    assert "x1" not in redacted


def test_long_values_are_handled_quickly():
    started = time.monotonic()
    redact_text('password": "' + "a\\" * 20_000, external_sensitive=True)
    redact_text("password" * 20_000, external_sensitive=True)

    assert time.monotonic() - started < 5
