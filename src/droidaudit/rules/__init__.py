"""Rule package. Every module in here is imported automatically."""
import importlib
import pkgutil

from .base import REGISTRY, Rule, register

for _mod in pkgutil.iter_modules(__path__):
    importlib.import_module(f"{__name__}.{_mod.name}")


def all_rules() -> list[Rule]:
    return [cls() for cls in REGISTRY]


__all__ = ["Rule", "register", "all_rules"]