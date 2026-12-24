"""Turbo performance layer: freeze/thaw, Mach-O cache, host tuning, pools, automation, and dev."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from simbox.turbo.api import *
else:
    from simbox.core.lazy import lazy_api

    __getattr__, __dir__ = lazy_api(__name__)
