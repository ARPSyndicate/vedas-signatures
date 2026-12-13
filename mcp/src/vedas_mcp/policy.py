import re
from typing import Annotated, Any, Literal, Self

import yaml
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StringConstraints, model_validator

from .config import CVEID, Severity
from .errors import DomainError
from .snapshots import sha, yaml_document
from .storage import dump

SafePath = Literal["/", "/version", "/health", "/status"]
Method = Literal["GET", "HEAD"]
FixtureID = Annotated[str, StringConstraints(strict=True, pattern=r"^[a-z0-9][a-z0-9-]{0,47}$")]
Label = Annotated[
    str, StringConstraints(strict=True, pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._+-]{1,79}$")
]
Word = Annotated[
    str, StringConstraints(strict=True, pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._:+/-]{2,79}$")
]
Explanation = Annotated[
    str, StringConstraints(strict=True, pattern=r"^[A-Za-z0-9][A-Za-z0-9 ,.!?()'_+/-]{7,499}$")
]
Reference = Annotated[
    str,
    StringConstraints(strict=True, pattern=r"^(CVE-[0-9]{4}-[0-9]{4,10}|[A-Z][A-Z0-9-]{2,63})$"),
]
FixtureIDs = Annotated[list[FixtureID], Field(min_length=1, max_length=4)]
FixtureSelection = Annotated[list[FixtureID], Field(min_length=2, max_length=8)]
Status = Annotated[StrictInt, Field(ge=200, le=599)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class DetectionSpec(StrictModel):
    title: Label
    author: Label
    explanation: Explanation
    path: SafePath
    method: Method = "GET"
    expected_status: Status = 200
    match_part: Literal["body", "header"] = "body"
    literal: Word
    severity: Severity = "info"
    cve_id: CVEID | None = None
    references: Annotated[list[Reference], Field(max_length=8)] = Field(default_factory=list)
    positive_fixtures: FixtureIDs
    negative_fixtures: FixtureIDs

    @model_validator(mode="after")
    def check_semantics(self) -> Self:
        ids = self.positive_fixtures + self.negative_fixtures
        if len(set(ids)) != len(ids):
            raise ValueError("fixture IDs must be unique and disjoint")
        if self.method == "HEAD" and self.match_part == "body":
            raise ValueError("HEAD supports headers only")
        if "://" in self.literal:
            raise ValueError("URL literals are outside the detection subset")
        return self


class DetectionChanges(StrictModel):
    title: Label | None = None
    author: Label | None = None
    explanation: Explanation | None = None
    path: SafePath | None = None
    method: Method | None = None
    expected_status: Status | None = None
    match_part: Literal["body", "header"] | None = None
    literal: Word | None = None
    severity: Severity | None = None
    cve_id: CVEID | None = None
    references: Annotated[list[Reference], Field(max_length=8)] | None = None
    positive_fixtures: FixtureIDs | None = None
    negative_fixtures: FixtureIDs | None = None


FixtureText = Annotated[
    str, StringConstraints(strict=True, max_length=4096, pattern=r"^[ -~\r\n\t]*$")
]


class Fixture(StrictModel):
    fixture_id: FixtureID
    method: Method = "GET"
    path: SafePath
    status: Status
    body: FixtureText = ""
    headers: FixtureText = ""

    @model_validator(mode="after")
    def synthetic_only(self) -> Self:
        if self.method == "HEAD" and self.body:
            raise ValueError("HEAD fixtures have no body")
        for line in self.headers.splitlines():
            key, separator, _ = line.partition(":")
            if not separator or not re.fullmatch(
                r"(x-synthetic-[a-z0-9-]+|content-type)", key.lower()
            ):
                raise ValueError("only synthetic and content-type headers are supported")
        return self


def document(spec: DetectionSpec) -> dict[str, Any]:
    identifier = "local-exposure-" + sha(dump(spec.model_dump()).encode())[:24]
    info = {
        "name": spec.title,
        "author": spec.author,
        "severity": spec.severity,
        "description": "Potential exposure indicator. " + spec.explanation,
        "tags": "potential-exposure",
    }
    return {
        "id": identifier,
        "info": info,
        "http": [
            {
                "method": spec.method,
                "path": ["{{BaseURL}}" + spec.path],
                "redirects": False,
                "matchers-condition": "and",
                "matchers": [
                    {"type": "status", "status": [spec.expected_status]},
                    {"type": "word", "part": spec.match_part, "words": [spec.literal]},
                ],
            }
        ],
    }


def render(spec: DetectionSpec) -> bytes:
    return yaml.safe_dump(document(spec), sort_keys=False, allow_unicode=False).encode()


def lint(content: bytes) -> dict[str, Any]:
    try:
        parsed = yaml_document(content)
    except (yaml.YAMLError, ValueError, OverflowError, TypeError, RecursionError):
        return {"outcome": "failed", "diagnostics": ["YAML is malformed or outside parser bounds"]}
    valid = isinstance(parsed.get("id"), str) and isinstance(parsed.get("info"), dict)
    return {
        "outcome": "passed" if valid else "failed",
        "diagnostics": [] if valid else ["YAML requires a string ID and info mapping"],
    }


def safety(content: bytes, spec: DetectionSpec) -> dict[str, Any]:
    # Exact canonical bytes prohibit additional blocks, type coercion and unknown YAML constructs.
    if content != render(spec):
        return {
            "outcome": "denied",
            "reasons": ["Artifact differs from the constrained detection specification"],
        }
    return {
        "outcome": "passed",
        "reasons": [
            "One GET or HEAD request to an allowlisted relative path",
            "Redirects disabled; status and literal matchers are both required",
        ],
    }


def run_fixtures(
    spec: DetectionSpec,
    fixtures: list[tuple[Fixture, str]],
) -> dict[str, Any]:
    def matches(status: int, text: str) -> bool:
        return status == spec.expected_status and spec.literal in text

    results = []
    has_text_negative = False
    for item, digest in fixtures:
        if (item.method, item.path) != (spec.method, spec.path):
            raise DomainError(
                "fixture_scope", "Every fixture must exercise the draft method and relative path"
            )
        positive = item.fixture_id in spec.positive_fixtures
        text = item.body if spec.match_part == "body" else item.headers
        matched = matches(item.status, text)
        has_text_negative |= (
            not positive and item.status == spec.expected_status and spec.literal not in text
        )
        results.append(
            {
                "fixture_id": item.fixture_id,
                "sha256": digest,
                "expected_match": positive,
                "matched": matched,
            }
        )
    wrong_status = 201 if spec.expected_status == 200 else 200
    controls = {
        "wrong_status_with_literal_rejected": not matches(wrong_status, spec.literal),
        "matching_status_without_literal_rejected": not matches(spec.expected_status, ""),
    }
    passed = (
        has_text_negative
        and all(controls.values())
        and all(item["expected_match"] == item["matched"] for item in results)
    )
    return {
        "outcome": "passed" if passed else "failed",
        "fixtures": results,
        "controls": controls,
        "has_matching_status_negative_fixture": has_text_negative,
        "limitation": "Synthetic response matching covers status and literal semantics only. It does not measure production detection.",
    }
