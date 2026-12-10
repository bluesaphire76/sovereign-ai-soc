import time

import pytest

import detection_matching
from detection_control_validation import validate_detection_control_payload
from detection_matching import (
    alert_from_record,
    entry_matches,
    matcher_problems,
    regex_paused,
    regex_problem,
)


ALERT = {
    "agent": {"id": "001", "ip": "10.20.30.44", "name": "DESKTOP-01"},
    "rule": {
        "id": "5501",
        "level": 3,
        "firedtimes": 7,
        "description": "PAM: Login session opened.",
        "groups": ["pam", "syslog", "authentication_success"],
        "mitre": {"id": ["T1078"]},
    },
    "decoder": {"name": "pam"},
    "data": {"dstuser": "root", "win": {"system": {"eventID": "10006", "channel": "Application"}}},
    "location": "/var/log/auth.log",
    "full_log": "Dec 10 host sudo: admin : PWD=/home/admin ; USER=root ; COMMAND=/usr/bin/systemctl status nginx",
    "@timestamp": "2026-12-10T09:55:01.000Z",
    "id": "1796894284.99999",
    "_wazuh_doc_id": "doc-77777",
}


def entry(matcher_kind="JSON", matcher_value='{"rule_id": "5501"}', scope="global", **extra):
    return {
        "name": "Entry",
        "type": "NOISE_SUPPRESSION",
        "scope": scope,
        "matcher_kind": matcher_kind,
        "matcher_value": matcher_value,
        "reason": "Known activity.",
        "owner": "SOC",
        "metadata": {},
        **extra,
    }


def matches(**kwargs):
    return entry_matches(alert_from_record(ALERT), entry(**kwargs))


@pytest.mark.parametrize(
    "criteria",
    [
        '{"rule_id": "5501"}',
        '{"rule_id": 5501, "host": "desktop-01"}',
        '{"rule": {"id": "5501"}}',
        '{"rule_group": "pam,sudo", "level_max": 3, "host": "DESKTOP-01"}',
        '{"rule_id": ["5402", "5501"]}',
        '{"host": "desktop-*", "user": "root"}',
        '{"host": "*", "rule_id": "5501"}',
        '{"event_id": "10006"}',
        '{"win.system.channel": "application"}',
        '{"command": "/usr/bin/systemctl status*"}',
        '{"mitre": "T1078"}',
    ],
)
def test_json_criteria_compare_whole_fields(criteria):
    assert matches(matcher_value=criteria)


@pytest.mark.parametrize(
    "criteria",
    [
        '{"rule_id": "550"}',
        '{"rule_id": "5501", "host": "DESKTOP-02"}',
        '{"rule_id": "5501", "level_max": 2}',
        '{"rule_id": "5501", "level_min": 4}',
        '{"rule_id": "5501", "unknown_field": "x"}',
        '{"rule_id": ""}',
        # Nothing here singles out an alert.
        '{"level_max": 15}',
        '{"host": "*"}',
        '{"host": ["*"]}',
        '{"host": "**", "level_max": 15}',
        "{}",
        "[]",
        "not json",
    ],
)
def test_unclear_or_different_criteria_do_not_match(criteria):
    assert not matches(matcher_value=criteria)


def test_text_matchers_ignore_ids_and_times():
    assert matches(matcher_kind="CONTAINS", matcher_value="systemctl STATUS")
    assert matches(matcher_kind="EXACT", matcher_value="pam: login session opened.")
    assert matches(matcher_kind="REGEX", matcher_value=r"^/var/log/auth\.log$")

    # "99999" is only in the alert id, "77777" in the document id, "09:55" in the time.
    for value in ("99999", "77777", "09:55:01"):
        assert not matches(matcher_kind="CONTAINS", matcher_value=value)

    assert not matches(matcher_kind="EXACT", matcher_value="systemctl")
    assert not matches(matcher_kind="CONTAINS", matcher_value="pa")


@pytest.mark.parametrize("pattern", ["", ".*", "a*", "(a+)+$", "(", "x|"])
def test_unsafe_regular_expressions_never_match(pattern):
    assert not matches(matcher_kind="REGEX", matcher_value=pattern)


@pytest.mark.parametrize("pattern", ["(a+)+$", "((a+))+$", "([a-z]+x?)*!", "(a{2,})+", "(a*b){2,}", r"(\w+\s?)+$"])
def test_a_repeated_repetition_is_refused(pattern):
    assert "already repeats" in regex_problem(pattern)


@pytest.mark.parametrize(
    "pattern",
    [r"(\d{1,3}\.){3}\d{1,3}", "(a+)b+", r"\(a+\)+", "[(a+)]+x", "(foo|bar)+", "failed (password|publickey).*ssh2"],
)
def test_ordinary_regular_expressions_are_accepted(pattern):
    assert regex_problem(pattern) is None


def test_a_slow_regular_expression_is_stopped_and_left_out(monkeypatch):
    monkeypatch.setattr(detection_matching, "_paused_regexes", {})
    slow = entry(scope="global", matcher_kind="REGEX", matcher_value="(a|aa)+$")
    alert = {"rule": {"id": "1", "description": "a" * 3999 + "#"}}
    assert regex_problem(slow["matcher_value"]) is None

    started = time.perf_counter()
    assert not entry_matches(alert, slow)
    assert regex_paused(slow)
    # Left out: even an alert that it would match quickly is handled as usual.
    for _ in range(200):
        assert not entry_matches({"rule": {"description": "aa"}}, slow)
    assert time.perf_counter() - started < 3

    for pattern in detection_matching._paused_regexes:
        detection_matching._paused_regexes[pattern] = 0.0
    assert not regex_paused(slow)
    assert entry_matches({"rule": {"description": "aa"}}, slow)


def test_long_input_does_not_slow_down_the_checks():
    started = time.perf_counter()

    assert "longer than" in regex_problem("x(" + "\\(" * 60_000 + ")")
    for pattern in ("x(" + "\\(" * 240 + ")", "(" * 240 + "a" + ")" * 240, "{" * 500):
        regex_problem(pattern)
    command = {"rule": {"id": "1"}, "full_log": "COMMAND=x " * 6_500 + "\n."}
    assert not entry_matches(command, entry(scope="global", matcher_value='{"command": "*a*a*a*a*a*a*b"}'))
    many = {"rule": {"id": "1"}, "agent": {"name": "a" * 60_000}}
    assert not entry_matches(many, entry(scope="global", matcher_value='{"host": "*a*a*a*a*a*a*b"}'))

    assert time.perf_counter() - started < 3


@pytest.mark.parametrize(
    ("wanted", "found", "expected"),
    [
        ("srv-*", "srv-01", True),
        ("*-01", "srv-01", True),
        ("s*v*1", "srv-01", True),
        ("srv-*", "SRV-", True),
        ("a*a", "a", False),
        ("ab*bc", "abc", False),
        ("*b*a*", "ab", False),
        ("s*x*1", "srv-01", False),
        ("a.c*", "abcd", False),
        ("a*c", "a\nc", True),
    ],
)
def test_an_asterisk_stands_for_any_text(wanted, found, expected):
    assert detection_matching._value_matches(wanted, found) is expected


@pytest.mark.parametrize(
    "scope",
    [
        "global",
        "host:desktop-01",
        "DESKTOP-01",
        "srv-9, desktop-01",
        "wazuh",
        "10.20.30.0/24",
        "subnet:10.20.0.0/16",
        "rule:5501",
        "user:root",
        "/var/log/auth.log",
    ],
)
def test_scope_includes_the_alert(scope):
    assert matches(scope=scope)


@pytest.mark.parametrize(
    "scope",
    ["host:desktop", "DESKTOP", "srv-9", "suricata", "172.16.0.0/12", "user:admin", "host:*", "specific_host"],
)
def test_scope_excludes_the_alert(scope):
    assert not matches(scope=scope)


def test_placeholder_scope_takes_the_target_from_the_criteria():
    assert matches(scope="specific_host", matcher_value='{"host": "DESKTOP-01", "rule_id": "5501"}')
    assert not matches(scope="specific_host", matcher_value='{"host": "*", "rule_id": "5501"}')
    assert not matches(scope="specific_host", matcher_kind="CONTAINS", matcher_value="session opened")


def test_yaml_criteria():
    assert matches(matcher_kind="YAML", matcher_value="rule_id: 5501\nhost: DESKTOP-01\n")
    assert not matches(matcher_kind="YAML", matcher_value="rule_id: 5502\n")


def test_stored_columns_fill_a_missing_payload():
    record = alert_from_record(None, agent="DESKTOP-01", rule_id="5501", level=3)

    assert entry_matches(record, entry(scope="host:DESKTOP-01"))


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"scope": "specific_host"}, "needs a host"),
        ({"matcher_value": '{"host": "*"}'}, "cover every alert"),
        ({"matcher_value": '{"level_max": 5}'}, "every alert"),
        ({"matcher_kind": "CONTAINS", "matcher_value": "ab"}, "at least 3 characters"),
        ({"matcher_kind": "REGEX", "matcher_value": "a*"}, "every alert"),
        ({"matcher_kind": "REGEX", "matcher_value": "(a+)+"}, "block the worker"),
    ],
)
def test_authors_learn_what_the_worker_would_ignore(changes, message):
    result = validate_detection_control_payload(entry(**changes))

    assert not result.valid
    assert any(message in text for text in result.messages)


def test_unknown_field_is_a_warning():
    errors, warnings = matcher_problems(entry(matcher_value='{"rule_id": "5501", "severity": "low"}'))

    assert errors == []
    assert "severity" in warnings[0]
