"""Regenerate the checked-in attack graphs and viability name lists.

Uses the venv's mal-toolbox and the mal-simulator checkout on sys.path.
Does not install packages. Does not sample defenses.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "upstream" / "mal-simulator"))

import maltoolbox
from maltoolbox.attackgraph.factories import create_attack_graph
from malsim.mal_simulator.graph_processing import calculate_viability
from malsim.mal_simulator.ttc_utils import get_pre_enabled_defenses

for key in ("attackgraph_file", "langspec_file", "langgraph_file"):
    maltoolbox.log_configs.pop(key, None)

maltoolbox.log_configs["model_file"] = ""


def write_viable(graph, path: Path) -> None:
    defenses = [node for node in graph.nodes.values() if node.type == "defense"]
    enabled = get_pre_enabled_defenses(defenses, sample=False)
    viability = calculate_viability(graph, enabled, set())
    names = sorted(node.full_name for node, viable in viability.items() if viable)
    path.write_text("\n".join(names) + "\n")


def write_graph(model: Path, lang: Path, graph_path: Path, viable_path: Path) -> None:
    graph = create_attack_graph(str(lang), str(model))
    graph.save_to_file(str(graph_path))
    write_viable(graph, viable_path)


def main() -> None:
    lang = ROOT / "test/fixtures/upstream/coreLang/main.mal"
    toolbox = ROOT / "test/fixtures/upstream/mal-toolbox"
    jobs = [
        (
            toolbox / "simple_example_model.yml",
            toolbox / "simple_example_attackgraph.yml",
            toolbox / "simple_example_viable.txt",
        ),
        (
            toolbox / "application_model.yml",
            toolbox / "application_attackgraph.yml",
            toolbox / "application_viable.txt",
        ),
    ]

    for model, graph_path, viable_path in jobs:
        write_graph(model, lang, graph_path, viable_path)


if __name__ == "__main__":
    main()
