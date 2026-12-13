"""Match one alert against a managed noise suppression or exception.

The worker uses this module to decide and Detection Control uses it to preview,
so the preview shows what the worker would do.

A match keeps an alert from opening an incident. Whenever an entry is unclear
(unknown field, malformed matcher, placeholder scope without a target) it does
not match, and the alert is handled as usual.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import time
from typing import Any, Iterable, Mapping

import regex


logger = logging.getLogger(__name__)

UNRESTRICTED_SCOPES = {"", "*", "all", "any", "environment", "global", "tenant"}
# These words say that the match criteria name the target.
PLACEHOLDER_SCOPES = {
    "specific_host": "host",
    "specific-host": "host",
    "specific_user": "user",
    "specific-user": "user",
}
ANY_VALUE = {"*", ".*", "^.*$", "all", "any"}

MIN_CONTAINS_LENGTH = 3
MAX_VALUE_LENGTH = 4000

# Some expressions take minutes on a single log line and no check finds them all.
# One that runs out of time does not match and is left out for a while, so that
# it cannot keep the worker or a preview busy.
MAX_REGEX_LENGTH = 500
REGEX_SECONDS_PER_ALERT = 0.25
SLOW_REGEX_PAUSE_SECONDS = 300

_paused_regexes: dict[str, float] = {}

# Ids and times change with every alert and would match short numbers by chance.
IGNORED_TOP_LEVEL_KEYS = {
    "@timestamp",
    "_wazuh_doc_id",
    "_wazuh_index",
    "id",
    "input",
    "manager",
    "timestamp",
}
IGNORED_RULE_KEYS = {"firedtimes", "mail"}

_FIELD_PATHS: dict[str, tuple[str, ...]] = {
    "host": ("agent.name", "data.win.system.computer"),
    "agent_id": ("agent.id",),
    "ip": ("agent.ip",),
    "rule_id": ("rule.id",),
    "rule_description": ("rule.description",),
    "rule_group": ("rule.groups",),
    "level": ("rule.level",),
    "decoder": ("decoder.name",),
    "location": ("location",),
    "program": (
        "predecoder.program_name",
        "data.win.eventdata.image",
        "data.win.eventdata.processName",
    ),
    "user": (
        "data.srcuser",
        "data.dstuser",
        "data.win.eventdata.user",
        "data.win.eventdata.targetUserName",
        "data.win.eventdata.subjectUserName",
    ),
    "src_ip": ("data.srcip", "data.src_ip", "data.win.eventdata.ipAddress"),
    "dest_ip": ("data.dstip", "data.dest_ip"),
    "path": ("syscheck.path", "data.syscheck.path"),
    "command": ("data.command", "data.win.eventdata.commandLine"),
    "event_id": ("data.win.system.eventID",),
    "mitre": ("rule.mitre.id",),
    "source_event_id": ("_wazuh_doc_id",),
    "source": ("_source_system",),
}

_FIELD_ALIASES = {
    "agent": "host",
    "agent_name": "host",
    "computer": "host",
    "endpoint": "host",
    "hostname": "host",
    "agent_ip": "ip",
    "rule": "rule_id",
    "description": "rule_description",
    "group": "rule_group",
    "groups": "rule_group",
    "rule_groups": "rule_group",
    "process": "program",
    "program_name": "program",
    "username": "user",
    "source_ip": "src_ip",
    "srcip": "src_ip",
    "destination_ip": "dest_ip",
    "dstip": "dest_ip",
    "file": "path",
    "mitre_id": "mitre",
    "source_system": "source",
}

_LEVEL_LIMITS = {
    "level_max": "max",
    "max_level": "max",
    "level_min": "min",
    "min_level": "min",
}

_SCOPE_FIELDS = ("host", "ip", "agent_id", "source", "rule_id", "rule_group", "decoder", "location", "user")


def _text(value: Any) -> str:
    return str(value if value is not None else "").strip()


def _fold(value: Any) -> str:
    return _text(value).lower()


def _lookup(data: Any, path: str) -> Any:
    current = data

    for key in path.split("."):
        if not isinstance(current, Mapping):
            return None
        current = current.get(key)

    return current


def _scalars(value: Any) -> list[str]:
    if isinstance(value, Mapping):
        return [item for child in value.values() for item in _scalars(child)]
    if isinstance(value, (list, tuple, set)):
        return [item for child in value for item in _scalars(child)]

    text = _text(value)
    return [text] if text else []


def _canonical_field(name: Any) -> str:
    folded = _fold(name).replace("-", "_")
    return _FIELD_ALIASES.get(folded, folded)


def _field_values(alert: Mapping[str, Any], name: str) -> list[str]:
    field = _canonical_field(name)

    if field in _FIELD_PATHS:
        values = [item for path in _FIELD_PATHS[field] for item in _scalars(_lookup(alert, path))]

        if field == "command":
            last_line = _text(alert.get("full_log")).rpartition("\n")[2]
            match = re.search(r"\bCOMMAND=", last_line)
            if match:
                values.extend(_scalars(last_line[match.end():]))

        return values

    # Any other name is a path in the alert, such as data.win.system.channel.
    direct = _scalars(_lookup(alert, _text(name)))
    return direct or _scalars(_lookup(alert, f"data.{_text(name)}"))


def field_values(alert: Mapping[str, Any], name: str) -> list[str]:
    """The values of a field (src_ip, ip, host...) as the matcher reads them."""
    return _field_values(alert, name)


def _is_any(value: Any) -> bool:
    folded = _fold(value)
    return bool(folded) and (folded in ANY_VALUE or not folded.strip("*"))


def _wildcard_matches(wanted: str, found: str) -> bool:
    """An asterisk stands for any text. Each part is searched once, in order."""
    first, *middle, last = wanted.split("*")
    position, end = len(first), len(found) - len(last)

    if position > end or not found.startswith(first) or not found.endswith(last):
        return False

    for part in middle:
        index = found.find(part, position, end)
        if index < 0:
            return False
        position = index + len(part)

    return True


def _value_matches(expected: str, actual: str) -> bool:
    wanted, found = _fold(expected), _fold(actual)

    return _wildcard_matches(wanted, found) if "*" in wanted else wanted == found


def _expected_values(value: Any) -> list[str]:
    """A list, or a text with commas, means "any of these"."""
    if isinstance(value, (list, tuple, set)):
        return [item for child in value for item in _expected_values(child)]
    if isinstance(value, bool):
        return [_fold(value)]

    return [part for part in (_text(item) for item in _text(value).split(",")) if part]


def _field_matches(alert: Mapping[str, Any], name: str, expected: Any) -> bool:
    values = _expected_values(expected)
    actual = _field_values(alert, name)

    return any(_value_matches(wanted, found) for wanted in values for found in actual)


def _level_within(alert: Mapping[str, Any], limit: Any, kind: str) -> bool:
    try:
        level, bound = int(_lookup(alert, "rule.level")), int(limit)
    except (TypeError, ValueError):
        return False

    return level <= bound if kind == "max" else level >= bound


def _flatten_criteria(criteria: Mapping[str, Any], prefix: str = "") -> list[tuple[str, Any]]:
    flat: list[tuple[str, Any]] = []

    for key, value in criteria.items():
        name = f"{prefix}{key}"
        if isinstance(value, Mapping):
            flat.extend(_flatten_criteria(value, f"{name}."))
        else:
            flat.append((name, value))

    return flat


def _criteria_match(alert: Mapping[str, Any], criteria: Any) -> bool:
    if isinstance(criteria, str):
        return _contains(alert, criteria)

    if isinstance(criteria, (list, tuple)):
        texts = [_text(item) for item in criteria]
        return bool(texts) and all(_contains(alert, item) for item in texts)

    if not isinstance(criteria, Mapping):
        return False

    narrowed = False

    for name, expected in _flatten_criteria(criteria):
        level_limit = _LEVEL_LIMITS.get(_fold(name))

        if level_limit:
            if not _level_within(alert, expected, level_limit):
                return False
            continue

        if any(_is_any(value) for value in _expected_values(expected)):
            continue

        # An empty value is unclear, so it does not match either.
        if not _field_matches(alert, name, expected):
            return False

        narrowed = True

    # A level limit or "any" alone would cover every alert.
    return narrowed


def _searchable_values(alert: Mapping[str, Any]) -> Iterable[str]:
    for key, value in alert.items():
        if key in IGNORED_TOP_LEVEL_KEYS or str(key).startswith("_"):
            continue
        if key == "rule" and isinstance(value, Mapping):
            value = {name: item for name, item in value.items() if name not in IGNORED_RULE_KEYS}
        for item in _scalars(value):
            yield item[:MAX_VALUE_LENGTH]


def _contains(alert: Mapping[str, Any], matcher: str) -> bool:
    wanted = _fold(matcher)

    if len(wanted) < MIN_CONTAINS_LENGTH or _is_any(wanted):
        return False

    return any(wanted in value.lower() for value in _searchable_values(alert))


def _repeats_a_repetition(pattern: str) -> bool:
    """True for "(a+)+" and similar: a repeated group with a repetition inside."""
    groups = [False]  # for every open group, whether it contains a repetition
    closed = False  # the previous character closed a group with a repetition
    in_class = False
    index = 0

    while index < len(pattern):
        char = pattern[index]
        braces = pattern[index:].partition("}")[0] if char == "{" else ""
        repeats = not in_class and (char in "+*" or "," in braces)

        if repeats and closed:
            return True

        closed = False

        if char == "\\":
            index += 1
        elif in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
        elif char in "+*" or braces.endswith(","):
            groups[-1] = True
        elif char == "(":
            groups.append(False)
        elif char == ")" and len(groups) > 1:
            closed = groups.pop()
            groups[-1] = groups[-1] or closed

        index += 1

    return False


def regex_problem(pattern: str) -> str | None:
    """Why the worker refuses a regular expression, or None when it is usable."""
    if len(pattern) > MAX_REGEX_LENGTH:
        return f"Regex matcher is longer than {MAX_REGEX_LENGTH} characters."
    if _repeats_a_repetition(pattern):
        return "Regex matcher repeats a group that already repeats, which can block the worker."

    try:
        if regex.compile(pattern, flags=regex.IGNORECASE).search("", timeout=REGEX_SECONDS_PER_ALERT):
            return "Regex matcher also matches empty text, so it would match every alert."
    except regex.error as exc:
        return f"Regex matcher does not compile: {exc}"
    except TimeoutError:
        return "Regex matcher is too slow."

    return None


def regex_paused(entry: Mapping[str, Any]) -> bool:
    """True while an expression is left out because it ran out of time."""
    return (
        _text(entry.get("matcher_kind")).upper() == "REGEX"
        and _paused_regexes.get(_text(entry.get("matcher_value")), 0.0) > time.monotonic()
    )


def _pause_regex(pattern: str) -> None:
    now = time.monotonic()

    for known, until in list(_paused_regexes.items()):
        if until <= now:
            _paused_regexes.pop(known, None)

    _paused_regexes[pattern] = now + SLOW_REGEX_PAUSE_SECONDS
    logger.warning("detection_regex_too_slow", extra={"matcher_length": len(pattern)})


def _regex_matches(alert: Mapping[str, Any], pattern: str) -> bool:
    if regex_problem(pattern):
        return False

    compiled = regex.compile(pattern, flags=regex.IGNORECASE)
    deadline = time.monotonic() + REGEX_SECONDS_PER_ALERT

    try:
        for value in _searchable_values(alert):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            if compiled.search(value, timeout=remaining):
                return True
    except TimeoutError:
        _pause_regex(pattern)

    return False


def _structured_criteria(kind: str, matcher: str, metadata: Mapping[str, Any]) -> Any:
    try:
        if kind == "YAML":
            import yaml  # type: ignore

            parsed = yaml.safe_load(matcher)
        else:
            parsed = json.loads(matcher)
    except Exception:
        parsed = None

    if parsed not in (None, "", [], {}):
        return parsed

    content = metadata.get("content_json")
    content = content if isinstance(content, Mapping) else metadata
    return content.get("match") or content.get("criteria")


def _matcher_matches(alert: Mapping[str, Any], entry: Mapping[str, Any]) -> bool:
    kind = _text(entry.get("matcher_kind") or "CONTAINS").upper()
    matcher = _text(entry.get("matcher_value"))
    metadata = entry.get("metadata") if isinstance(entry.get("metadata"), Mapping) else {}

    if kind in {"JSON", "YAML"}:
        return _criteria_match(alert, _structured_criteria(kind, matcher, metadata))

    if not matcher or _is_any(matcher):
        return False

    if kind == "EXACT":
        return any(_fold(matcher) == value.lower() for value in _searchable_values(alert))

    if kind == "REGEX":
        return not regex_paused(entry) and _regex_matches(alert, matcher)

    if kind == "CONTAINS":
        return _contains(alert, matcher)

    return False


def _criteria_name_target(entry: Mapping[str, Any], target: str) -> bool:
    kind = _text(entry.get("matcher_kind")).upper()

    if kind not in {"JSON", "YAML"}:
        return False

    metadata = entry.get("metadata") if isinstance(entry.get("metadata"), Mapping) else {}
    criteria = _structured_criteria(kind, _text(entry.get("matcher_value")), metadata)

    if not isinstance(criteria, Mapping):
        return False

    return any(
        (_canonical_field(name) == target or (target == "host" and _fold(name) == "agent.name"))
        and _expected_values(value)
        and not any(_is_any(item) for item in _expected_values(value))
        for name, value in _flatten_criteria(criteria)
    )


def _ip_in_network(alert: Mapping[str, Any], token: str) -> bool | None:
    try:
        network = ipaddress.ip_network(token, strict=False)
    except ValueError:
        return None

    for value in [*_field_values(alert, "ip"), *_field_values(alert, "src_ip")]:
        try:
            if ipaddress.ip_address(value) in network:
                return True
        except ValueError:
            continue

    return False


def _scope_token_matches(alert: Mapping[str, Any], token: str) -> bool:
    if "/" in token:
        in_network = _ip_in_network(alert, token.split(":", 1)[-1] if token.count(":") == 1 else token)
        if in_network is not None:
            return in_network

    prefix, separator, value = token.partition(":")

    if separator and prefix and value:
        return not _is_any(value) and _field_matches(alert, prefix, value)

    return not _is_any(token) and any(_field_matches(alert, field, token) for field in _SCOPE_FIELDS)


def scope_matches(alert: Mapping[str, Any], entry: Mapping[str, Any]) -> bool:
    scope = _fold(entry.get("scope"))

    if scope in UNRESTRICTED_SCOPES:
        return True
    if scope in PLACEHOLDER_SCOPES:
        return _criteria_name_target(entry, PLACEHOLDER_SCOPES[scope])

    # A host name never contains a space, but a user or a location can: try the
    # whole text before its parts.
    if _scope_token_matches(alert, scope):
        return True

    tokens = [token for token in re.split(r"[\s,;]+", scope) if len(token) >= 2]
    return any(_scope_token_matches(alert, token) for token in tokens)


def entry_matches(alert: Mapping[str, Any], entry: Mapping[str, Any]) -> bool:
    """True when both the scope and the matcher of the entry fit the alert."""
    return scope_matches(alert, entry) and _matcher_matches(alert, entry)


def matcher_problems(entry: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    """Errors and warnings an author needs before the worker uses the entry."""
    errors: list[str] = []
    warnings: list[str] = []
    kind = _text(entry.get("matcher_kind")).upper()
    matcher = _text(entry.get("matcher_value"))
    scope = _fold(entry.get("scope"))
    metadata = entry.get("metadata") if isinstance(entry.get("metadata"), Mapping) else {}

    if kind == "CONTAINS" and matcher and len(matcher) < MIN_CONTAINS_LENGTH:
        errors.append(f"A CONTAINS matcher needs at least {MIN_CONTAINS_LENGTH} characters.")

    target = PLACEHOLDER_SCOPES.get(scope)

    if target and not _criteria_name_target(entry, target):
        errors.append(f"Scope {scope} needs a {target} in the JSON match criteria, or the name in the scope.")

    if kind in {"JSON", "YAML"}:
        criteria = _structured_criteria(kind, matcher, metadata)

        if isinstance(criteria, Mapping):
            fields = _flatten_criteria(criteria)
            limits = [name for name, _ in fields if _fold(name) in _LEVEL_LIMITS]
            named = [(name, value) for name, value in fields if _fold(name) not in _LEVEL_LIMITS]

            if fields and all(any(_is_any(item) for item in _expected_values(value)) for _, value in named):
                errors.append("The match criteria cover every alert: name at least one host, rule, user or field.")

            unknown = [
                name
                for name, _ in named
                if "." not in name and _canonical_field(name) not in _FIELD_PATHS
            ]

            if unknown:
                warnings.append(
                    "Not a known match field, so it is read as a field of the Wazuh alert: "
                    f"{', '.join(sorted(unknown))}."
                )
            if limits and not named:
                errors.append("A level limit alone covers every alert of that level.")

    return list(dict.fromkeys(errors)), warnings


def alert_from_record(
    payload: Mapping[str, Any] | None,
    *,
    source: str | None = "wazuh",
    agent: str | None = None,
    rule_id: str | None = None,
    rule_description: str | None = None,
    level: Any = None,
) -> dict[str, Any]:
    """The alert as the matcher reads it; stored columns fill what the payload lacks."""
    alert = dict(payload) if isinstance(payload, Mapping) else {}
    agent_data = dict(alert["agent"]) if isinstance(alert.get("agent"), Mapping) else {}
    rule_data = dict(alert["rule"]) if isinstance(alert.get("rule"), Mapping) else {}

    if agent and not agent_data.get("name"):
        agent_data["name"] = agent

    for key, value in (("id", rule_id), ("description", rule_description), ("level", level)):
        if value not in (None, "") and rule_data.get(key) in (None, ""):
            rule_data[key] = value

    alert["agent"] = agent_data
    alert["rule"] = rule_data
    alert["_source_system"] = source or "wazuh"
    return alert
