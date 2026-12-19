"""Synthetic XML shaped like the fixture UI. No device or APK execution."""

from __future__ import annotations

import hashlib

import pytest

from simbox.errors import FabricError
from simbox.fabric.expense_snapshot import observe_expenses

PACKAGE = "org.simbox.offlineexpenses.run_1"
COFFEE = "coffee  4.50 EUR&#10;"
LUNCH = "lunch  12.00 EUR&#10;"


def screen(variant: str, rows: str, status: str = "Pending locally") -> bytes:
    def node(kind: str, text: str) -> str:
        return f'<node package="{PACKAGE}" class="android.widget.{kind}" text="{text}"/>'

    return (
        f'<hierarchy><node package="{PACKAGE}" class="android.widget.LinearLayout">'
        + node("TextView", f"Offline Expenses ({variant})")
        + node("TextView", rows)
        + node("Button", "RECONNECT AND SYNC")
        + node("TextView", status)
        + "</node></hierarchy>"
    ).encode()


def history(variant: str, rows: str, status: str = "Pending locally") -> str:
    state = observe_expenses(
        screen(variant, rows, status), package=PACKAGE, variant=variant, apk_sha256="a" * 64
    )
    assert state.apk_sha256 == "a" * 64
    return state.history_sha256


def test_synthetic_retained_and_clean_controls() -> None:
    baseline = history("old", COFFEE + LUNCH)
    for variant in ("stable", "broken", "fixed"):
        assert history(variant, LUNCH + COFFEE) == baseline
        assert history(variant, COFFEE + LUNCH) == baseline
    assert baseline == hashlib.sha256(b"coffee 4.50 EUR\nlunch 12.00 EUR").hexdigest()
    assert history("fixed", COFFEE + LUNCH + LUNCH) != baseline
    assert history("stable", COFFEE + LUNCH.replace("12", "13")) != baseline


@pytest.mark.parametrize(
    "xml",
    [
        b"<hierarchy>",
        b"<!DOCTYPE hierarchy><hierarchy/>",
        b"x" * 262145,
        screen("old", ""),
        screen("old", COFFEE + "lunch"),
        screen("fixed", COFFEE),
        screen("old", COFFEE).replace(PACKAGE.encode(), b"other"),
        screen("old", COFFEE).replace(
            f'package="{PACKAGE}" class="android.widget.TextView" text="coffee'.encode(),
            b'package="other" class="android.widget.TextView" text="coffee',
        ),
        screen("old", COFFEE).replace(
            b' class="android.widget.TextView" text="coffee',
            b' visible-to-user="false" class="android.widget.TextView" text="coffee',
        ),
        screen("old", COFFEE).replace(b"Pending locally", b"Syncing"),
        screen("old", COFFEE).replace(b"</node>", b"<node/></node>"),
    ],
    ids=[
        "truncated",
        "doctype",
        "oversized",
        "empty",
        "partial-row",
        "stale-build",
        "wrong-app",
        "foreign-listing",
        "hidden",
        "syncing",
        "extra-node",
    ],
)
def test_reject_unusable_evidence(xml: bytes) -> None:
    with pytest.raises(FabricError):
        observe_expenses(xml, package=PACKAGE, variant="old", apk_sha256="a" * 64)


@pytest.mark.parametrize("nested", [False, True], ids=["sibling", "descendant"])
def test_window_package_ownership(nested: bool) -> None:
    wrapper = f'<node package="{PACKAGE}" class="android.widget.FrameLayout">'.encode()
    sibling = f'<node package="{PACKAGE}" class="android.view.View"/>'.encode()
    if nested:
        sibling = wrapper + sibling + b"</node>"
    xml = screen("old", COFFEE + LUNCH).replace(b"<hierarchy>", b"<hierarchy>" + wrapper)
    xml = xml.replace(b"</hierarchy>", sibling + b"</node></hierarchy>")
    state = observe_expenses(xml, package=PACKAGE, variant="old", apk_sha256="a" * 64)
    assert state.history_sha256 == history("old", COFFEE + LUNCH)
    mixed = xml.replace(
        f'package="{PACKAGE}" class="android.view.View"'.encode(),
        b'package="other" class="android.view.View"',
    )
    with pytest.raises(FabricError):
        observe_expenses(mixed, package=PACKAGE, variant="old", apk_sha256="a" * 64)


# Pinned by ExpenseStateTest against the same display methods used by the Activity.
FIRST = "e-coffee  coffee  4.50  EUR  pending"
SECOND = "e-lunch  lunch  12.00  EUR  pending"
BOTH = FIRST + "&#10;" + SECOND
STATUS = "0 of 2 synced, 2 pending"


def test_pending_launch_history() -> None:
    baseline = history("old", BOTH, STATUS)
    assert baseline != history("old", COFFEE + LUNCH)
    for variant in ("stable", "broken", "fixed"):
        assert history(variant, SECOND + "&#10;" + FIRST, STATUS) == baseline
    assert history("broken", FIRST, "0 of 1 synced, 1 pending") != baseline
    for original, changed in (
        ("e-coffee", "e-tea"),
        ("  coffee", "  tea"),
        ("4.50", "4.51"),
        ("EUR", "USD"),
    ):
        assert history("fixed", BOTH.replace(original, changed, 1), STATUS) != baseline


@pytest.mark.parametrize(
    ("rows", "status"),
    [
        (FIRST, STATUS),
        (BOTH, "0 of 2 synced, 1 pending"),
        (BOTH, "1 of 2 synced, 1 pending"),
        (BOTH, "Pending locally"),
        (COFFEE + SECOND, STATUS),
        (BOTH.replace("pending", "acked", 1), STATUS),
        (BOTH.replace("e-lunch", "e-coffee"), STATUS),
        (BOTH.removesuffix("  pending"), STATUS),
        (BOTH.replace("  EUR", " EUR"), STATUS),
        (BOTH + "&#10;", STATUS),
    ],
)
def test_reject_inconsistent_pending_screen(rows: str, status: str) -> None:
    with pytest.raises(FabricError):
        history("old", rows, status)
