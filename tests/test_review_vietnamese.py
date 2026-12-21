"""Defensive interpretation of synthetic saved settings, independent of model availability."""
import pytest

from ai_core.providers.vietnamese import explanation_seed, usable_explanation
from processing.advertisement_review import review_rating, validate_declarations
from tests.test_advertisement_review import evidence, feature, prediction
from tests.test_assessment_storage import create_saved, snapshot
from application.wifi_evidence.library import AssessmentLibrary
from application.wifi_evidence.storage import AssessmentStorage


def ready(**kwargs):
    kwargs.setdefault("pmf", (True, False))
    data = evidence(**kwargs)
    data["assessment_context"] = {"evidence_quality": "EVIDENCE_READY"}
    data["advertised_security"][0]["features"].update(
        privacy=feature(True), group_cipher=feature([{"name": "CCMP-128"}]))
    return data


@pytest.mark.parametrize("settings,expected", [
    ({}, "NO_FINDINGS"),
    ({"admin_transport": "HTTPS", "security_update_pending": False, "wps_pin_enabled": False}, "NO_FINDINGS"),
    ({"admin_transport": "HTTP"}, "LOW"),
    ({"security_update_pending": True}, "MEDIUM"),
    ({"wps_pin_enabled": True, "admin_transport": "HTTP"}, "MEDIUM"),
])
def test_model_suggestion_cannot_override_project_rules(settings, expected):
    ev = ready()
    for output in (None, prediction()):
        review = review_rating(ev, output, declarations=settings)
        assert review.risk == expected and len(review.declared) == len(settings)
        assert not review.missing
        assert review_rating(ready(wpa=1), output, declarations=settings).risk == "MEDIUM"


def test_ambiguity_and_missing_data():
    ev = ready()
    ev["conflicting_evidence"] = [{"field": "features.pmf_required"}]
    assert review_rating(ready(pmf=(None, None))).risk == "INSUFFICIENT_EVIDENCE"
    assert review_rating(ready(pmf=(False, False))).risk == "MEDIUM"
    for data in (ev, ready(akm=("SAE",), pmf=(None, None)), ready(akm=("unknown",)), ready(cipher="unknown"), {}):
        review = review_rating(data)
        assert review.risk == "INSUFFICIENT_EVIDENCE" and review.missing
    for extra in ({"missing": ["channel"]}, {"target_observed": False}, {"status": "PARTIAL_EVIDENCE"}):
        assert review_rating(ready(), quality=extra).risk == "INSUFFICIENT_EVIDENCE"
    assert review_rating(ready(akm=("SAE",), pmf=(True, False))).risk == "MEDIUM"


@pytest.mark.parametrize("values", [{"password": "test"}, {"admin_transport": "other"},
                                   {"wps_pin_enabled": 1}, {"security_update_pending": "true"}, []])
def test_only_closed_choices(values):
    with pytest.raises(ValueError):
        validate_declarations(values)


def test_private_settings_do_not_modify_the_source_or_other_records(tmp_path):
    store = AssessmentStorage(tmp_path / "config/preferences.json", default=tmp_path / "saved",
                              legacy=tmp_path / "old")
    library = AssessmentLibrary(store)
    a, b = store.default / "one", store.default / "two"
    create_saved(a)
    create_saved(b)
    before = snapshot(a)
    values = {"admin_transport": "HTTP"}
    library.set_declarations(a, values)
    assert AssessmentLibrary(store).assessment(a)["declarations"] == values
    assert not library.assessment(b)["declarations"]
    assert library.set_declarations(a, {})["rating_review"].risk == "INSUFFICIENT_EVIDENCE"
    assert snapshot(a) == before


def test_vietnamese_explanation_checks_terms_and_added_claims():
    data = ready()
    data["assessment_id"] = "private-identifier"
    seed = explanation_seed(review_rating(data))
    assert "private-identifier" not in seed
    assert usable_explanation(seed, seed)
    for bad in ("mật khẩu", "an toàn", "123", "WPA3", "tắt"):
        assert not usable_explanation(seed, seed.replace("duy trì", bad))
