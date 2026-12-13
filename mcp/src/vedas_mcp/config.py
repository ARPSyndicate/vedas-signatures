import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, StrictInt, StringConstraints

Source = Literal["vedas", "official"]
Kind = Literal["nuclei", "suricata"]
Severity = Literal["info", "low", "medium", "high", "critical", "unknown"]
Revision = Annotated[str, StringConstraints(strict=True, pattern=r"^[a-f0-9]{40}$")]
Digest = Annotated[str, StringConstraints(strict=True, pattern=r"^[a-f0-9]{64}$")]
DraftID = Annotated[str, StringConstraints(strict=True, pattern=r"^[a-f0-9]{32}$")]
CVEID = Annotated[
    str,
    StringConstraints(strict=True, to_upper=True, pattern=r"^[Cc][Vv][Ee]-[0-9]{4}-[0-9]{4,10}$"),
]
Query = Annotated[str, StringConstraints(strict=True, min_length=1, max_length=128)]
Cursor = Annotated[str, StringConstraints(strict=True, pattern=r"^[a-f0-9]{24}\.[0-9]{1,7}$")]
Limit = Annotated[StrictInt, Field(ge=1, le=100)]
Version = Annotated[StrictInt, Field(ge=1, le=1000)]

SOURCE_INFO: dict[Source, tuple[str, str, tuple[str, ...]]] = {
    "vedas": ("https://github.com/ARPSyndicate/vedas-signatures", "MIT", ("LICENSE", "NOTICE")),
    "official": ("https://github.com/projectdiscovery/nuclei-templates", "MIT", ("LICENSE.md",)),
}


@dataclass(frozen=True)
class LocalSource:
    root: Path
    revisions: frozenset[str]


@dataclass(frozen=True)
class Settings:
    data: Path
    sources: dict[Source, LocalSource]
    nvd_enabled: bool = False

    @classmethod
    def load(cls) -> "Settings":
        data = Path(os.environ.get("VEDAS_DATA", "data")).absolute()
        sources: dict[Source, LocalSource] = {}
        for name in ("vedas", "official"):
            prefix = f"VEDAS_{name.upper()}"
            root = os.environ.get(f"{prefix}_ROOT")
            pins = os.environ.get(f"{prefix}_REVISIONS", "").split(",")
            if not root and pins == [""]:
                continue
            if (
                not root
                or not Path(root).is_absolute()
                or not 1 <= len(pins) <= 8
                or any(not re.fullmatch("[a-f0-9]{40}", pin) for pin in pins)
            ):
                raise ValueError(f"{prefix} needs an absolute root and 1–8 full commit SHAs")
            sources[name] = LocalSource(Path(root), frozenset(pins))
        nvd = os.environ.get("VEDAS_NVD_ENABLED", "0")
        if nvd not in {"0", "1"}:
            raise ValueError("VEDAS_NVD_ENABLED must be 0 or 1")
        return cls(data, sources, nvd == "1")
