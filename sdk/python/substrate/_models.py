"""Shapes of the JSON objects the API returns as plain dicts."""

from __future__ import annotations

from typing import Any, List, TypedDict


class Template(TypedDict, total=False):
    id: str
    name: str
    image: str
    mem_mib: int
    vcpus: int
    warm_cmd: str
    created_at: str


class LifecycleEvent(TypedDict, total=False):
    id: str
    ts: str
    type: str
    sandbox_id: str
    data: Any


class UsageRow(TypedDict, total=False):
    group: str
    running_seconds: float
    cpu_seconds: float
    mem_peak_kb: int
    rx_bytes: int
    tx_bytes: int


class InvoiceLine(TypedDict, total=False):
    unit: str
    quantity: float
    unit_nano_cents: int
    amount_nano_cents: int
    amount_cents: int


class Invoice(TypedDict, total=False):
    org_id: str
    plan_id: str
    currency: str
    period_start: str
    period_end: str
    lines: List[InvoiceLine]
    subtotal_cents: int
    credit_cents: int
    total_cents: int


class ExecInfo(TypedDict, total=False):
    id: str
    sandbox_id: str
    argv: List[str]
    state: str
    exit_code: int
    created_at: str
    finished_at: str


class Port(TypedDict, total=False):
    port: int
    url: str
    public: bool
    token: str


class Snapshot(TypedDict, total=False):
    id: str
    kind: str
    lineage: str


class DirEntry(TypedDict):
    name: str
    size: int
    dir: bool


class Listing(List[DirEntry]):
    """Directory entries, sorted by name.

    `total` is how many entries the directory has. `truncated` is True when
    this listing does not hold all of them.
    """

    def __init__(self, entries: List[DirEntry], truncated: bool, total: int):
        super().__init__(entries)
        self.truncated = truncated
        self.total = total
