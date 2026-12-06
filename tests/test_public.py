"""Public acceptance tests for GCP workload identity federation."""

from __future__ import annotations

import pytest

from gcpfed import (
    STAGES,
    compile_provider,
    evaluate_condition,
    exchange,
    impersonate,
    map_attributes,
    profile,
    run_federation,
)

ISSUER = "https://token.corp.example"
AUD = "https://sts.googleapis.com"
SA = "federator@proj-1.iam.gserviceaccount.com"


def provider(**over):
    raw = {
        "name": "corp-pool",
        "issuer_uri": ISSUER,
        "allowed_audiences": [AUD],
        "attribute_mapping": {"google.subject": "assertion.sub", "google.email": "assertion.email"},
        "attribute_condition": {"claim": "assertion.email", "operator": "EndsWith", "values": ["@corp.example"]},
        "max_lifetime": 3600,
        "service_account": SA,
    }
    raw.update(over)
    return {"provider": raw}


def token(**over):
    claims = {
        "iss": ISSUER,
        "aud": AUD,
        "sub": "user-1",
        "email": "alice@corp.example",
        "iat": 1000,
        "exp": 1600,
        "groups": ["core", "sre"],
    }
    claims.update(over)
    return {"claims": claims, "now": 1100}


def mapped(document=None, tok=None):
    return map_attributes(compile_provider(document or provider()), token() if tok is None else tok)


def conditioned(document=None, tok=None):
    return evaluate_condition(mapped(document, tok), token() if tok is None else tok)


def test_provider_shape_and_budgets():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["operators"] == ["StartsWith", "EndsWith", "Contains", "In"]
    assert front["max_audiences"] == 10 and front["lifetime"] == [300, 3600]
    assert compile_provider(provider())["state"] == "parsed"

    with pytest.raises(ValueError):
        compile_provider(provider(issuer_uri="http://token.corp.example"))
    with pytest.raises(ValueError):
        compile_provider(provider(issuer_uri=ISSUER + "?x=1"))
    with pytest.raises(ValueError):
        compile_provider(provider(allowed_audiences=["a://x"] * 11))
    with pytest.raises(ValueError):
        compile_provider(provider(attribute_mapping={"google.email": "assertion.email"}))
    with pytest.raises(ValueError):
        compile_provider(provider(attribute_mapping={"google.subject": "subject"}))
    with pytest.raises(ValueError):
        compile_provider(provider(attribute_mapping={"Google.Subject": "assertion.sub"}))
    with pytest.raises(ValueError):
        compile_provider(provider(max_lifetime=299))
    with pytest.raises(ValueError):
        compile_provider(provider(service_account="federator@example.com"))


def test_token_checks_bound_issuer_audience_and_time():
    out = mapped()
    assert out["state"] == "mapped" and out["stages"] == ["parse", "map"]
    assert out["subject"] == "user-1" and out["attributes"]["google.email"] == "alice@corp.example"

    with pytest.raises(ValueError):
        mapped(tok=token(iss=ISSUER + "/other"))
    with pytest.raises(ValueError):
        mapped(tok=token(aud="other"))
    with pytest.raises(ValueError):
        mapped(tok=token(exp=999))
    with pytest.raises(ValueError):
        mapped(tok=token(exp=4700))
    with pytest.raises(ValueError):
        mapped(tok=token(exp=1100))
    with pytest.raises(ValueError):
        mapped(tok=token(iat=1200, exp=1800))


def test_condition_operators_and_claim_paths():
    started = provider(attribute_condition={"claim": "assertion.email", "operator": "StartsWith", "values": ["alice@"]})
    assert evaluate_condition(mapped(started), token())["state"] == "conditioned"

    suffix = provider(attribute_condition={"claim": "assertion.email", "operator": "EndsWith", "values": ["@other.example"]})
    skipped = evaluate_condition(mapped(suffix), token())
    assert skipped["state"] == "skipped" and skipped["allowed"] is False

    member = provider(attribute_condition={"claim": "assertion.groups[0]", "operator": "In", "values": ["core", "sre"]})
    assert evaluate_condition(mapped(member), token())["state"] == "conditioned"

    substring = provider(attribute_condition={"claim": "assertion.email", "operator": "Contains", "values": ["corp"]})
    assert evaluate_condition(mapped(substring), token())["state"] == "conditioned"


def test_exchange_and_impersonation_are_bound():
    out = exchange(conditioned())
    assert out["state"] == "exchanged" and out["stages"] == list(STAGES[:4])
    assert out["token"].startswith("fed_") and out["expires_at"] == 4700
    assert exchange(conditioned()) == out

    granted = impersonate(out, {"service_account": SA, "lifetime": 600})
    assert granted["state"] == "impersonated" and granted["stages"] == list(STAGES)
    assert granted["access_token"].startswith("ya29_") and granted["service_account"] == SA

    with pytest.raises(ValueError):
        impersonate(out, {"service_account": "other@proj-1.iam.gserviceaccount.com", "lifetime": 600})
    with pytest.raises(ValueError):
        impersonate(out, {"service_account": SA, "lifetime": 299})
    with pytest.raises(ValueError):
        impersonate(out, {"service_account": SA, "lifetime": 3601})


def test_pipeline_reports_stage_and_is_repeatable():
    request = {"service_account": SA, "lifetime": 600}
    first = run_federation(provider(), token(), request)
    assert first["state"] == "impersonated" and first["stages"] == list(STAGES)
    assert run_federation(provider(), token(), request) == first

    boundary = run_federation(provider(), token(exp=4600), request)
    assert boundary["state"] == "impersonated" and boundary["expires_at"] == 4700

    assert run_federation(provider(attribute_mapping={}), token(), request)["stage"] == "parse"
    assert run_federation(provider(), token(iss="https://evil.example"), request)["stage"] == "map"
    assert run_federation(provider(), token(email="bob@other.example"), request)["state"] == "skipped"
    assert run_federation(provider(), token(), {"service_account": "x", "lifetime": 600})["stage"] == "impersonate"