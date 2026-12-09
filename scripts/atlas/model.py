"""Pydantic data model for atlas entries."""

from __future__ import annotations

import datetime as dt
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, StringConstraints, model_validator

Lang = Literal["splunk", "elastic", "kql", "cql"]
LANGS: tuple[Lang, ...] = ("splunk", "elastic", "kql", "cql")
LogSourceName = Literal["sysmon", "windows-security", "crowdstrike", "defender"]
AttackId = Annotated[str, StringConstraints(pattern=r"^T\d{4}(\.\d{3})?$")]
Slug = Annotated[str, StringConstraints(pattern=r"^[a-z0-9]+(-[a-z0-9]+)*$")]
SelectionValue = str | int | list[str | int]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SigmaLogsource(_Strict):
    category: str | None = None
    product: str
    service: str | None = None


class Filter(_Strict):
    logsource: SigmaLogsource
    targets: list[str] = []
    selection: dict[str, SelectionValue] = Field(min_length=1)
    overrides: dict[Lang, str] = {}
    unsupported: dict[Lang, str] = {}


class Trigger(_Strict):
    type: Literal["sigma", "elastic", "splunk-escu", "crowdstrike", "defender"]
    rule_id: str | None = None
    name: str | None = None
    title: str | None = None
    url: str | None = None

    @model_validator(mode="after")
    def _required_key(self) -> "Trigger":
        if self.type in ("sigma", "elastic", "splunk-escu") and not self.rule_id:
            raise ValueError(f"trigger of type {self.type} requires rule_id")
        if self.type in ("crowdstrike", "defender") and not self.name:
            raise ValueError(f"trigger of type {self.type} requires name")
        return self


class SampleEvent(_Strict):
    source: LogSourceName
    event_id: int | None = None
    provenance: Literal["lab", "sanitized-field"]
    data: str


class CrowdStrikeIOAExclusion(_Strict):
    image_filename_regex: str
    command_line_regex: str
    note: str


class DefenderSuppression(_Strict):
    conditions: dict[str, str]
    note: str


class VendorSuppression(_Strict):
    crowdstrike: CrowdStrikeIOAExclusion | None = None
    defender: DefenderSuppression | None = None


class Verification(_Strict):
    by: str
    product_version: str
    date: Annotated[str, StringConstraints(pattern=r"^\d{4}-\d{2}$")]


class Behavior(_Strict):
    id: Slug
    title: str
    description: str
    looks_like: list[AttackId] = []
    seen_in: list[LogSourceName] = []
    triggers: list[Trigger] = Field(min_length=1)
    sample_events: list[SampleEvent] = []
    filters: list[Filter] = Field(min_length=1)
    vendor_suppression: VendorSuppression | None = None
    abuse_note: str
    verified: list[Verification] = []
    lab_reproduced: bool = False


class Identifiers(_Strict):
    signers: list[str] = []
    paths: list[str] = []
    hashes: list[str] = []


class Entry(_Strict):
    id: Slug
    name: str
    vendor: str
    category: Literal[
        "oem-utility", "endpoint-mgmt", "monitoring", "security-agent", "remote-access",
        "dev-tool", "collaboration", "browser", "virtualization", "backup", "other",
    ]
    platforms: list[Literal["windows", "linux"]] = Field(min_length=1)
    description: str
    references: list[HttpUrl] = []
    identifiers: Identifiers = Identifiers()
    behaviors: list[Behavior] = Field(min_length=1)
    created: dt.date
    modified: dt.date


def entry_json_schema() -> dict[str, Any]:
    return Entry.model_json_schema()
