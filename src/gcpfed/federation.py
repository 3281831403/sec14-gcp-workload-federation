"""GCP workload identity federation: mapping, conditions and impersonation."""

from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit

ERROR = "invalid workload provider"
STAGES = ("parse", "map", "condition", "exchange", "impersonate")
OPERATORS = ("StartsWith", "EndsWith", "Contains", "In")
MAX_AUDIENCES = 10
MAX_MAPPINGS = 8
MAX_VALUES = 4
MAX_LIFETIME = 3600
MIN_LIFETIME = 300
SUBJECT_KEY = "google.subject"

# A provider name follows lowercase domain-name rules: one or more labels made
# of lowercase letters, digits and hyphens, separated by dots, with no leading
# or trailing hyphen/dot and no uppercase characters.
NAME = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?))*$"
)
SA = re.compile(r"^[a-z0-9][a-z0-9-]{0,28}[a-z0-9]@[a-z0-9-]{1,30}\.iam\.gserviceaccount\.com$")
KEY = re.compile(r"^[a-z][a-z0-9_.]{0,31}$")
CLAIM = re.compile(r"^assertion\.([A-Za-z0-9_]+)(?:\[(\d+)\])?$")
AUDIENCE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://[^\s]+$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii() or not 1 <= len(value) <= limit:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _issuer(value):
    """Require a secure URL with neither a query string nor a fragment."""
    text = _text(value, 200)
    if "?" in text or "#" in text or any(char.isspace() for char in text):
        _fail()
    parts = urlsplit(text)
    if parts.scheme != "https" or not parts.netloc:
        _fail()
    return text


def _audience(value):
    text = _text(value, 200)
    if AUDIENCE.match(text) is None:
        _fail()
    return text


def profile():
    """Report provider vocabulary and token budgets."""
    return {
        "stages": list(STAGES),
        "operators": list(OPERATORS),
        "max_audiences": MAX_AUDIENCES,
        "max_mappings": MAX_MAPPINGS,
        "lifetime": [MIN_LIFETIME, MAX_LIFETIME],
    }


def _condition(raw):
    if raw is None:
        return None
    _mapping(raw, ("claim", "operator", "values"))
    if raw["operator"] not in OPERATORS:
        _fail()
    claim = _text(raw["claim"], 128)
    if CLAIM.match(claim) is None:
        _fail()
    values = [_text(item, 128) for item in _items(raw["values"], 1, MAX_VALUES)]
    return {"claim": claim, "operator": raw["operator"], "values": values}


def compile_provider(document):
    """Validate one workload identity provider configuration."""
    if not isinstance(document, dict) or set(document) != {"provider"}:
        _fail()
    required = ("name", "issuer_uri", "allowed_audiences", "attribute_mapping", "max_lifetime", "service_account")
    if not isinstance(document["provider"], dict):
        _fail()
    present = set(document["provider"])
    if not set(required) <= present <= set(required) | {"attribute_condition"}:
        _fail()
    raw = document["provider"]
    name = _text(raw["name"], 64)
    if NAME.match(name) is None:
        _fail()
    issuer = _issuer(raw["issuer_uri"])
    audiences = [
        _audience(item)
        for item in _items(raw["allowed_audiences"], 1, MAX_AUDIENCES)
    ]
    mappings = raw["attribute_mapping"]
    if not isinstance(mappings, dict) or not 1 <= len(mappings) <= MAX_MAPPINGS:
        _fail()
    if SUBJECT_KEY not in mappings:
        _fail()
    clean = {}
    for key, value in mappings.items():
        if not isinstance(key, str) or KEY.match(key) is None:
            _fail()
        text = _text(value, 128)
        if CLAIM.match(text) is None:
            _fail()
        clean[key] = text
    service_account = _text(raw["service_account"], 128)
    if SA.match(service_account) is None:
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "name": name,
        "issuer": issuer,
        "audiences": audiences,
        "mapping": clean,
        "condition": _condition(raw.get("attribute_condition")),
        "max_lifetime": _int(raw["max_lifetime"], MIN_LIFETIME, MAX_LIFETIME),
        "service_account": service_account,
    }


def _resolve(claim, source):
    """Resolve an ``assertion.<claim>[<index>]`` path against the claims."""
    match = CLAIM.match(claim)
    if match is None:
        _fail()
    name, index = match.group(1), match.group(2)
    if name not in source:
        _fail()
    value = source[name]
    if index is not None:
        if not isinstance(value, list):
            _fail()
        offset = int(index)
        if offset >= len(value):
            _fail()
        value = value[offset]
    return value


def map_attributes(provider, token):
    """Validate token claims and evaluate the declared attribute mapping."""
    if provider.get("state") != "parsed":
        return provider
    _mapping(token, ("claims", "now"))
    claims = token["claims"]
    if not isinstance(claims, dict):
        _fail()
    now = _int(token["now"], 0, 10 ** 12)
    issuer = claims.get("iss")
    if not isinstance(issuer, str) or issuer != provider["issuer"]:
        _fail()
    audience = claims.get("aud")
    if not isinstance(audience, str) or audience not in provider["audiences"]:
        _fail()
    iat = _int(claims.get("iat"), 0, 10 ** 12)
    exp = _int(claims.get("exp"), 0, 10 ** 12)
    if exp <= iat or exp - iat > provider["max_lifetime"]:
        _fail()
    if now < iat - 60 or now >= exp:
        _fail()
    attributes = {}
    for key, claim in provider["mapping"].items():
        value = _resolve(claim, claims)
        if not isinstance(value, str) or not value.isascii() or not 1 <= len(value) <= 127:
            _fail()
        attributes[key] = value
    return {
        "state": "mapped",
        "stage": "map",
        "stages": list(STAGES[:2]),
        "provider": provider["name"],
        "issuer": provider["issuer"],
        "audience": audience,
        "subject": attributes[SUBJECT_KEY],
        "attributes": attributes,
        "condition": provider["condition"],
        "max_lifetime": provider["max_lifetime"],
        "service_account": provider["service_account"],
        "iat": iat,
        "exp": exp,
        "now": now,
    }


def _condition_holds(condition, claims):
    if condition is None:
        return True
    try:
        value = _resolve(condition["claim"], claims)
    except (ValueError, TypeError):
        return False
    values = condition["values"]
    operator = condition["operator"]
    if operator == "In":
        if isinstance(value, list):
            return any(
                isinstance(item, str) and item in values for item in value
            )
        return isinstance(value, str) and value in values
    if not isinstance(value, str):
        return False
    if operator == "StartsWith":
        return any(value.startswith(item) for item in values)
    if operator == "EndsWith":
        return any(value.endswith(item) for item in values)
    return any(item in value for item in values)


def evaluate_condition(mapped, token):
    """Gate the exchange on the provider attribute condition."""
    if mapped.get("state") != "mapped":
        return mapped
    claims = token["claims"]
    if not _condition_holds(mapped["condition"], claims):
        return {
            "state": "skipped",
            "stage": "condition",
            "stages": list(STAGES[:3]),
            "allowed": False,
            "reason": "condition",
        }
    state = dict(mapped)
    state["state"] = "conditioned"
    state["stage"] = "condition"
    state["stages"] = list(STAGES[:3])
    state["allowed"] = True
    return state


def exchange(conditioned):
    """Issue a federated token for the mapped subject."""
    if conditioned.get("state") != "conditioned":
        return conditioned
    lifetime = min(conditioned["max_lifetime"], MAX_LIFETIME)
    expires_at = conditioned["now"] + lifetime
    digest = hashlib.sha256(f"{conditioned['subject']}:{conditioned['audience']}:{expires_at}".encode("utf-8")).hexdigest()[:24]
    return {
        "state": "exchanged",
        "stage": "exchange",
        "stages": list(STAGES[:4]),
        "allowed": True,
        "token": "fed_" + digest,
        "subject": conditioned["subject"],
        "attributes": dict(conditioned["attributes"]),
        "audience": conditioned["audience"],
        "service_account": conditioned["service_account"],
        "expires_at": expires_at,
    }


def impersonate(federated, request):
    """Exchange a federated token for a service account access token."""
    if federated.get("state") != "exchanged":
        return federated
    _mapping(request, ("service_account", "lifetime"))
    account = _text(request["service_account"], 128)
    if account != federated["service_account"]:
        _fail()
    lifetime = _int(request["lifetime"], MIN_LIFETIME, MAX_LIFETIME)
    # The impersonated token inherits the federated token's expiry, so it can
    # never outlive the exchange it was derived from.
    expires_at = federated["expires_at"]
    digest = hashlib.sha256(f"{account}:{federated['token']}:{lifetime}".encode("utf-8")).hexdigest()[:24]
    return {
        "state": "impersonated",
        "stage": "impersonate",
        "stages": list(STAGES),
        "allowed": True,
        "access_token": "ya29_" + digest,
        "service_account": account,
        "subject": federated["subject"],
        "expires_at": expires_at,
        "lifetime": lifetime,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def run_federation(document, token, request):
    """Drive parse, map, condition, exchange and impersonate."""
    try:
        provider = compile_provider(document)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_provider")
    try:
        mapped = map_attributes(provider, token)
    except (ValueError, TypeError):
        return _rejected("map", "malformed_token")
    if mapped["state"] != "mapped":
        return mapped
    try:
        conditioned = evaluate_condition(mapped, token)
    except (ValueError, TypeError):
        return _rejected("condition", "malformed_condition")
    if conditioned["state"] != "conditioned":
        return conditioned
    federated = exchange(conditioned)
    try:
        return impersonate(federated, request)
    except (ValueError, TypeError):
        return _rejected("impersonate", "malformed_impersonation")
