"""Compatibility import surface for simbox.native, the Linux-native zero-VM Simulator backend."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from simbox.native.api import *
else:
    from simbox.core.lazy import lazy_api

    __getattr__, __dir__ = lazy_api("simbox.native")
