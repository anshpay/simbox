"""Linux-native zero-VM Apple 27.2 Simulator backend powered by x86sim."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from simbox.native.api import *
else:
    from simbox.core.lazy import lazy_api

    __getattr__, __dir__ = lazy_api(__name__)
