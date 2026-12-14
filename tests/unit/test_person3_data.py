import csv
import json
from pathlib import Path
from shared.models import Category, DomainRecord

ROOT = Path(__file__).parents[2]


def test_classification_has_200_unique_safe_records_and_six_groups():
    records = [
        DomainRecord.model_validate(row)
        for row in json.loads(
            (ROOT / "data/classification.json").read_text(encoding="utf-8")
        )
    ]
    assert len(records) >= 200
    assert len({row.domain for row in records}) == len(records)
    assert {row.category for row in records} == set(Category)
    assert all(
        row.domain.endswith(".test")
        for row in records
        if row.category == Category.AGE_INAPPROPRIATE
    )
    assert all(row.source for row in records)


def test_testset_has_public_50_and_20_education_controls():
    with (ROOT / "data/test_domains.csv").open(encoding="utf-8", newline="") as stream:
        records = list(csv.DictReader(stream))
    assert len(records) == 60
    assert len({row["domain"] for row in records}) == 60
    public = [row for row in records if row["in_test50"] == "true"]
    assert len(public) == 50 and all(row["public_domain"] == "true" for row in public)
    assert sum(row["education_control"] == "true" for row in public) == 20
    assert all(
        row["expected_block"] == "false"
        for row in public
        if row["education_control"] == "true"
    )
