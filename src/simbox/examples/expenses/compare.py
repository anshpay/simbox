"""Validate synthetic expense histories."""

from __future__ import annotations

import json
from decimal import Decimal
from http.client import HTTPConnection

EXPECTED = {"e-coffee": Decimal("4.50"), "e-lunch": Decimal("12.00")}
MAX_BYTES = 65536


def read_history(port: int) -> dict[str, list[Decimal]]:
    connection = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request("GET", "/expenses")
        with connection.getresponse() as response:
            if response.status != 200 or response.length is None or response.length > MAX_BYTES:
                raise ValueError
            body = response.read()
    finally:
        connection.close()
    rows = json.loads(body.decode("utf-8"), parse_float=Decimal, parse_int=Decimal)
    if not isinstance(rows, list):
        raise ValueError
    history: dict[str, list[Decimal]] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError
        key, amount = row.get("id"), row.get("amount")
        if (
            not isinstance(key, str)
            or not isinstance(amount, Decimal)
            or amount <= 0
            or row.get("currency") != "EUR"
        ):
            raise ValueError
        history.setdefault(key, []).append(amount)
    return history


def first_difference(history: dict[str, list[Decimal]]) -> dict[str, object] | None:
    for key, expected in EXPECTED.items():
        values = history.get(key, [])
        if len(values) != 1:
            return {
                "id": key,
                "reason": "duplicated" if values else "missing",
                "expected_count": 1,
                "observed_count": len(values),
            }
        if values[0] != expected:
            return {
                "id": key,
                "reason": "amount",
                "expected": str(expected),
                "observed": str(values[0]),
            }
    extras = history.keys() - EXPECTED.keys()
    if extras:
        return {"id": min(extras), "reason": "unexpected"}
    return None
