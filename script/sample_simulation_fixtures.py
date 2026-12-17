"""Sample pinned mal-simulator 3.3.1 TTC summaries and viability frequencies.

Uses the venv's mal-toolbox and the mal-simulator checkout on sys.path.
Does not install packages.
"""

import json
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "upstream" / "mal-simulator"))

import maltoolbox
from maltoolbox.attackgraph.attackgraph import AttackGraph
from maltoolbox.attackgraph.factories import create_attack_graph
from maltoolbox.language.languagegraph import LanguageGraph
from maltoolbox.model import Model
from malsim.mal_simulator.graph_processing import calculate_viability
from malsim.mal_simulator.ttc_utils import (
    TTCDist,
    get_impossible_attack_steps,
    get_pre_enabled_defenses,
)

for key in ("attackgraph_file", "langspec_file", "langgraph_file"):
    maltoolbox.log_configs.pop(key, None)

maltoolbox.log_configs["model_file"] = ""

SAMPLE_N = 5000
GRAPH_N = 10_000
OUT = ROOT / "test/fixtures/upstream/mal-simulator"


def quantile(values, level: float) -> float:
    ordered = np.sort(values)
    index = int(np.ceil(level * len(ordered))) - 1
    return float(ordered[index])


def summaries(graph: AttackGraph) -> dict:
    rows = {}
    for node in graph.nodes.values():
        if node.type not in ("or", "and"):
            continue
        try:
            dist = TTCDist.from_node(node)
            expected = float(dist.expected_value)
        except Exception as exc:  # upstream rejects some forms
            rows[node.name] = {"status": "error", "message": str(exc)}
            continue
        if subtraction(getattr(node, "ttc", None)):
            rows[node.name] = {"status": "rejected", "upstream_mean": expected}
            continue
        rng = np.random.default_rng(1)
        draws = np.array([dist.sample_value(rng) for _ in range(SAMPLE_N)])
        rows[node.name] = {
            "status": "ok",
            "expected": expected,
            "n": SAMPLE_N,
            "mean": float(draws.mean()),
            "q25": quantile(draws, 0.25),
            "q50": quantile(draws, 0.5),
            "q75": quantile(draws, 0.75),
            "q90": quantile(draws, 0.9),
            "draws": [float(value) for value in draws],
        }
    return rows


def subtraction(value) -> bool:
    if isinstance(value, dict):
        if value.get("type") == "subtraction":
            return True
        return any(subtraction(item) for item in value.values())
    if isinstance(value, list):
        return any(subtraction(item) for item in value)
    return False


def frequencies(graph: AttackGraph) -> dict:
    names = sorted(node.full_name for node in graph.nodes.values())
    impossible = {name: 0 for name in names}
    enabled = {name: 0 for name in names}
    viable = {name: 0 for name in names}
    for seed in range(GRAPH_N):
        rng = np.random.default_rng(seed)
        blocked = get_impossible_attack_steps(graph.attack_steps, rng)
        defenses = get_pre_enabled_defenses(graph.defense_steps, True, rng)
        viability = calculate_viability(graph, defenses, blocked)
        for node in blocked:
            impossible[node.full_name] += 1
        for node in defenses:
            enabled[node.full_name] += 1
        for node, flag in viability.items():
            if flag:
                viable[node.full_name] += 1
    return {
        "n": GRAPH_N,
        "impossible": {name: count / GRAPH_N for name, count in impossible.items()},
        "enabled": {name: count / GRAPH_N for name, count in enabled.items()},
        "viable": {name: count / GRAPH_N for name, count in viable.items()},
    }


def main() -> None:
    started = time.perf_counter()
    OUT.mkdir(parents=True, exist_ok=True)
    lang = ROOT / "upstream/mal-simulator/tests/testdata/langs/weird_ttc_lang.mal"
    target = OUT / "weird_ttc_lang.mal"
    target.write_bytes(lang.read_bytes())
    language = LanguageGraph.from_mal_spec(str(target))
    model = Model("Test model", language)
    model.add_asset("Asset", "TheAsset")
    graph = AttackGraph(lang_graph=language, model=model)
    (OUT / "weird_ttc_summaries.json").write_text(json.dumps(summaries(graph), indent=2) + "\n")

    core = create_attack_graph(
        str(ROOT / "test/fixtures/upstream/coreLang/main.mal"),
        str(ROOT / "test/fixtures/upstream/mal-toolbox/simple_example_model.yml"),
    )
    (OUT / "simple_example_frequencies.json").write_text(
        json.dumps(frequencies(core), indent=2) + "\n"
    )
    elapsed = time.perf_counter() - started
    print(f"wrote {OUT} in {elapsed:.1f}s")


if __name__ == "__main__":
    main()
