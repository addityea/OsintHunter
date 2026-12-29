from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..engine import Context


class Skip(Exception):
    """The module cannot run (a required key is missing, the input does not apply, etc.)."""


class Module:
    name: str = ""
    title: str = ""
    description: str = ""
    inputs: tuple[str, ...] = ()
    # required keys; if any is missing the module is marked as skipped
    keys: tuple[str, ...] = ()
    # keys that improve the result but are not required
    optional_keys: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()
    timeout: float = 60
    # Enricher: runs on every new matching entity, even when it is not pivoted on.
    auto: bool = False
    # Deep search: never runs in the normal investigation or in pivoting; only launched on request.
    deep: bool = False

    def applies(self, entity: dict) -> bool:
        return entity["type"] in self.inputs

    async def run(self, ctx: Context) -> None:
        raise NotImplementedError

    def meta(self) -> dict:
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputs": list(self.inputs),
            "keys": list(self.keys),
            "optional_keys": list(self.optional_keys),
            "sources": list(self.sources),
            "deep": self.deep,
        }


REGISTRY: dict[str, Module] = {}


def register(cls):
    inst = cls()
    REGISTRY[inst.name] = inst
    return cls
