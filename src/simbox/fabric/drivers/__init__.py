"""Pluggable backend drivers for the Simbox Execution Fabric."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from simbox.fabric.drivers.api import *
else:
    from simbox.core.lazy import lazy_api

    __getattr__, __dir__ = lazy_api(__name__)
