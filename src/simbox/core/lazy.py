"""Load a package's public names on first use, so each command imports only what it needs."""

from __future__ import annotations

import sys
from collections.abc import Callable
from importlib import import_module


def lazy_api(package: str) -> tuple[Callable[[str], object], Callable[[], list[str]]]:
    """Return ``__getattr__`` and ``__dir__`` that read ``<package>.api`` when first needed."""

    def api() -> dict[str, object]:
        try:
            return vars(import_module(f"{package}.api"))
        except AttributeError as exc:  # else Python reports a missing name, or skips ``__all__``
            raise ImportError(f"{package} could not be loaded: {exc}") from exc

    def names() -> list[str]:
        return sorted(name for name in api() if name[0] != "_" and name != "annotations")

    def load(name: str) -> object:
        if name == "__all__":
            return names()
        if not name.startswith("_"):
            # Loading api.py also loads the submodules, which land on the package itself.
            for place in (api(), vars(sys.modules[package])):
                if name in place:
                    return place[name]
        raise AttributeError(f"module {package!r} has no attribute {name!r}")

    def listing() -> list[str]:
        found = names()  # first: this loads the package
        return sorted({*found, *(n for n in vars(sys.modules[package]) if n[0] != "_")})

    return load, listing
