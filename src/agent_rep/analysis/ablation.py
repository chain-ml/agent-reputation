"""Helpers for leave-one-out scanner and layer ablation studies."""

from __future__ import annotations

from collections.abc import Callable

from agent_rep.models import RiskLayer, ScanResult


def filter_excluding_scanner(scans: list[ScanResult], scanner_name: str) -> list[ScanResult]:
    """Return all scans except those produced by the named scanner."""
    return [scan for scan in scans if scan.scanner_name != scanner_name]


def filter_including_layers(scans: list[ScanResult], layers: set[RiskLayer]) -> list[ScanResult]:
    """Return scans limited to the specified risk layers."""
    return [scan for scan in scans if scan.risk_layer in layers]


def run_leave_one_scanner_out(
    dataset: dict[str, list[ScanResult]],
    evaluator: Callable[[dict[str, list[ScanResult]]], float],
) -> dict[str, float]:
    """Evaluate a dataset while excluding each scanner in turn."""
    scanners = sorted({scan.scanner_name for scans in dataset.values() for scan in scans})
    results: dict[str, float] = {}
    for scanner_name in scanners:
        filtered = {
            skill_id: filter_excluding_scanner(scans, scanner_name)
            for skill_id, scans in dataset.items()
        }
        results[scanner_name] = evaluator(filtered)
    return results


def run_layer_combinations(
    dataset: dict[str, list[ScanResult]],
    layer_sets: list[set[RiskLayer]],
    evaluator: Callable[[dict[str, list[ScanResult]]], float],
) -> dict[str, float]:
    """Evaluate a dataset across named layer combinations."""
    results: dict[str, float] = {}
    for layers in layer_sets:
        name = "+".join(sorted(layer.value for layer in layers))
        filtered = {
            skill_id: filter_including_layers(scans, layers)
            for skill_id, scans in dataset.items()
        }
        results[name] = evaluator(filtered)
    return results
