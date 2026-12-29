import pytest
from pydantic import ValidationError

from intrpt.models import Hypothesis, Triage


def test_hypothesis_id_becomes_a_safe_name():
    assert Hypothesis(id="donation_inflation", description="d", hypothesis="h").kb_classes == []
    with pytest.raises(ValidationError):
        Hypothesis(id="../evil", description="d", hypothesis="h")


def test_triage_values():
    assert Triage("real_bug") is Triage.REAL_BUG
