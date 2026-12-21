"""Data coverage is independent of severity and of optional AI text."""
from copy import deepcopy
import json

import pytest

from application.wifi_evidence.library import AssessmentLibrary
from application.wifi_evidence.storage import AssessmentStorage
from processing.advertisement_review import review_rating
from tests.test_assessment_storage import create_saved, snapshot
from tests.test_review_vietnamese import ready, feature


def test_full_coverage_does_not_imply_any_severity():
    for record, expected, headline, count in [
        (ready(), "NO_FINDINGS", "Chưa phát hiện rủi ro", 8),
        (ready(pmf=(True, True)), "NO_FINDINGS", "Chưa phát hiện rủi ro", 8),
        (ready(pmf=(False, False)), "MEDIUM", "Trung bình", 8),
        (ready(wpa=1), "MEDIUM", "Trung bình", 7),
    ]:
        review = review_rating(record)
        assert review.risk == expected and review.headline == headline
        assert review.coverage.count == review.coverage.total == count
        assert review.coverage.gaps == []


def test_aggregate_variants_once_and_do_not_fill_missing_fields_from_another():
    record = ready()
    variant = record["advertised_security"][0]
    variant["observation_count"] = 200
    variant["features"]["wps_advertisement"] = feature(True)
    other = deepcopy(variant)
    other["evidence_id"] = "other"
    other["observation_count"] = 99
    record["advertised_security"].append(other)
    review = review_rating(record, quality={"advertisement_count": 299})
    assert review.guidance == ("WPS",)
    assert review.coverage.count == 8 and "299" in review.coverage.checks[0].detail
    assert review_rating(record, declarations={"wps_pin_enabled": False}).guidance == ()
    other["features"]["group_cipher"] = feature(None)
    partial = review_rating(record)
    assert partial.coverage.count == 7 and partial.risk == "INSUFFICIENT_EVIDENCE"
    assert "mã hóa nhóm" in " ".join(partial.missing)


@pytest.mark.parametrize("quality,fragment", [
    ({"advertisement_count": 13}, "không khớp"),
    ({"variant_count": 3}, "không khớp"),
    ({"missing": ["beacon_interval_tu"]}, "chu kỳ bản tin"),
    ({"missing": ["Untruncated, well-formed target frames"]}, "bị cắt"),
    ({"missing": ["Unrecognized suite in pairwise_ciphers"]}, "mã hóa riêng"),
    ({"status": "PARTIAL_EVIDENCE"}, "khác nhau"),
])
def test_describe_incomplete_or_inconsistent_records(quality, fragment):
    record = ready()
    record["advertised_security"][0]["observation_count"] = 12
    review = review_rating(record, quality=quality)
    assert review.risk == "INSUFFICIENT_EVIDENCE" and review.coverage.count < review.coverage.total
    assert fragment in " ".join(review.missing)


def test_conflict_identifies_the_field():
    record = ready()
    record["conflicting_evidence"] = [{"field": "features.pmf_required"}]
    review = review_rating(record)
    assert review.headline == "Dữ liệu mâu thuẫn"
    assert "yêu cầu PMF" in " ".join(review.missing)
    assert not review.guidance


def test_connection_is_never_substituted_for_missing_advertisements():
    link = {"bssid_verified": True, "stability": "held_during_sample", "pmf": False}
    record = {"connected": {"connected_security": link}}
    review = review_rating(record)
    assert review.coverage.connected_only and review.coverage.held_during_sample
    assert review.coverage.link_fields == ("PMF",)
    assert review.coverage.count == 0 and review.risk == "INSUFFICIENT_EVIDENCE"
    assert review.headline == "Chỉ có dữ liệu kết nối" and len(review.missing) == 1
    link["bssid_verified"] = False
    assert review_rating(record).headline == "Thiếu bản tin nguồn"
    assert not review_rating(record).coverage.link_fields


def test_recover_missing_quality_in_memory_without_rewriting_legacy_data(tmp_path):
    store = AssessmentStorage(tmp_path / "cfg/settings.json", default=tmp_path / "saved", legacy=tmp_path / "old")
    folder = store.default / "record"
    create_saved(folder)
    for name, key in (("manifest.json", None), ("full_evidence.json", "extensions"),
                      ("compact_evidence.json", "assessment_context")):
        path = folder / name
        data = json.loads(path.read_text())
        (data[key] if key else data).pop("evidence_quality", None)
        path.write_text(json.dumps(data))
    before = snapshot(folder)
    result = AssessmentLibrary(store).assessment(folder)
    assert result["quality"]["status"] == "PARTIAL_EVIDENCE"
    assert "chu kỳ bản tin" in " ".join(result["rating_review"].missing)
    assert before == snapshot(folder)
