"""Minimal plugin contract and deterministic registry for scanner modules."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class PluginContext:
    target_url: str
    hostname: str
    authorized: bool
    options: dict[str, Any] = field(default_factory=dict)


class BasePlugin(ABC):
    name = "base"
    description = "Base scanner plugin"
    active = False

    @abstractmethod
    async def run(self, context: PluginContext) -> list[dict[str, Any]]:
        """Return normalized findings; plugins must respect the supplied scope."""


class PluginRegistry:
    def __init__(self) -> None:
        self._plugins: dict[str, BasePlugin] = {}

    def register(self, plugin: BasePlugin) -> None:
        name = str(plugin.name).strip().lower()
        if not name or name == "base":
            raise ValueError("Plugin must define a unique non-empty name")
        if name in self._plugins:
            raise ValueError(f"Plugin already registered: {name}")
        self._plugins[name] = plugin

    def names(self) -> list[str]:
        return sorted(self._plugins)

    async def run(self, context: PluginContext, selected: list[str] | None = None) -> dict[str, Any]:
        if not context.authorized:
            raise PermissionError("Scanner plugins require explicit authorization")
        names = selected if selected is not None else self.names()
        unknown = sorted(set(names) - self._plugins.keys())
        if unknown:
            raise ValueError("Unknown scanner plugin(s): " + ", ".join(unknown))
        results: dict[str, Any] = {}
        for name in names:
            plugin = self._plugins[name]
            if not plugin.active:
                results[name] = {"status": "disabled", "findings": []}
                continue
            try:
                findings = await plugin.run(context)
                results[name] = {"status": "completed", "findings": findings}
            except Exception as exc:
                results[name] = {"status": "error", "error_type": type(exc).__name__, "findings": []}
        return results
