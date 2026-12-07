import pytest

from mcp_ibm_mq import masking
from mcp_ibm_mq.identity import Entitlements, Identity, parse_scopes


@pytest.mark.parametrize("text,kind", [
    ("card 4111111111111111", "card"),
    ("card 4111-1111-1111-1111", "card"),
    ("amex 378282246310005", "card"),
    ("ssn 123-45-6789", "ssn"),
    ("iban DE89370400440532013000", "iban"),
    ("mail jane@example.org", "email"),
])
def test_detects(text, kind):
    _, counts = masking.mask(text)
    assert counts.get(kind) == 1


@pytest.mark.parametrize("text", [
    "order 1234567812345678",          # fails Luhn
    "tracking 1Z999AA10123456784",     # not a card or IBAN
    "phone 602-555-0187",
    "date 2026-12-15",
])
def test_leaves_business_numbers(text):
    assert masking.mask(text) == (text, {})


def test_json_fields_any_depth_case_insensitive():
    text, counts = masking.mask('{"a": {"DateOfBirth": "1980-01-01", "list": [{"dateofbirth": "x"}]}}',
                                frozenset({"dateofbirth"}))
    assert "1980" not in text and counts == {"field": 2}


def test_unmask_scope_is_never_default():
    assert "mq.unmask" not in Identity.from_env({}).scopes
    assert "mq.unmask" in parse_scopes("mq.read mq.unmask")
    who = Identity(agent_id="a", user_id="u", scopes=parse_scopes("mq.read mq.unmask"))
    assert Entitlements().can_unmask(who)
    assert not Entitlements.from_dict({"users": {"u": {"scopes": ["mq.read"]}}}).can_unmask(who)


def test_mode_is_validated():
    with pytest.raises(ValueError):
        masking.mode_from("partial")
