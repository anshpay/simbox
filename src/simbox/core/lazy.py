"""Load a package's public names on first use, so each command imports only what it needs."""

from __future__ import annotations

import sys
from collections.abc import Callable
from importlib import import_module


def lazy_api(package: str) -> tuple[Callable[[str], object], Callable[[], list[str]]]:
    """Return ``__getattr__`` and ``__dir__`` that read ``<package>.api`` when first needed."""

    def names() -> list[str]:
        found = vars(import_module(f"{package}.api"))
        return sorted(name for name in found if name[0] != "_" and name != "annotations")

    def load(name: str) -> object:
        if name == "__all__":
            return names()
        if not name.startswith("_"):
            # Loading api.py also loads the submodules, which land on the package itself.
            for place in (import_module(f"{package}.api"), sys.modules[package]):
                if name in vars(place):
                    return vars(place)[name]
        raise AttributeError(f"module {package!r} has no attribute {name!r}")

    return load, names
