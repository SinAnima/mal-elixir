# Stage 03 — pytm-compatible threat modeling

Date: 2026-12-08. Version 0.3.0. No package was published, tagged, or pushed.

## What this stage adds

`MAL.ThreatModel` is an architecture: actors, servers, processes, datastores, external entities, lambdas, LLMs, agents, boundaries, data, and flows. `MAL.Threat.evaluate/2` applies the vendored pytm v1.4.1 catalog and returns findings. A finding is not an attack-graph node, and a pytm element is not a `MAL.Model` asset. `MAL.AttackGraph.generate/3` is unchanged.

The checked-in catalog is `lib/mal/threat/catalog.ex`, produced by `mix mal.threat.translate` from `test/fixtures/upstream/pytm/threats.json`. All 114 conditions are in the supported expression language. AC22 is kept and marked deprecated. Evaluation skips it. That is 113 active rules and 1 deprecated rule.

`MAL.Threat.Error` uses the same construct and message shape as the language and model errors. The threat model does not reuse `MAL.Model` assets or metadata, because the pytm classes are not coreLang types and a finding has no attack-step id.

## Oracle

Python 3.12.9. The virtualenv is `.cache/pytm-venv`, built for this oracle and not used by `mix test`. `pip freeze` sha256 `176d3994fd7307809a36f50a5182e49fcf84a160eee7365759ff1379e430f2dc` (pydantic 2.12.5).

From the repository root, with `upstream/pytm` checked out at `5c0ecddb0c17686f9efc8dd1fa4211e4461fe2fe`:

```text
.cache/pytm-venv/bin/python script/pytm_oracle.py
```

The script loads `tm.py` and the `Testpytm` per-SID setups, then runs each fixture through `TM.check` and `TM.resolve`. It writes `test/fixtures/upstream/pytm/oracle.json`, sha256 `b18b046ac32f5b4d63fc5cb1fbdb5586a76396076c562fc009fb071c63ceee28`. `mix test` reads that file. It does not start Python.

## Deviations

- A source path that leaves the model directory is an error. pytm joins it to the model directory and reads it. A missing file is still a warning and is skipped. Staleness reports both directions, using `>=` days.
- Duplicate names in JSON resolve to the last declaration, matching pytm's loader. The constructors treat a repeated name as an error. `{:id, n}` selects one element.
- A request flow's protocol is replaced from the sink, and a response flow's protocol is replaced from the source. That is pytm `_safeset`. Per-SID fixtures that set a flow protocol also set it on that endpoint, so the condition still sees it after preparation. The `tm.py` system fixture does not: its flow protocols are overwritten by the endpoint defaults, and the oracle records that result.
- JSON `lifetime` is stored on the data item. It is not `credentialsLife`. Catalog conditions read `credentialsLife`.
- An unknown field or control is an error. pytm models allow extra attributes.
- Diagrams are Mermaid. There is no Graphviz or PlantUML output.

## Verification

`mix ci` on 2026-12-10 passed: compile with warnings as errors, format, Credo strict, Doctor, 280 tests (155 doctests and 125 tests), coverage 94.63%, and docs with warnings as errors. One benchmark test is excluded from that run. The coverage gate is 94%.

`mix hex.build` includes `lib`, `lib/mix`, `priv/threat/report.md.eex`, `docs/articles`, `docs/guides` (`language.md`, `models.md`, `attack-graphs.md`, `threat-models.md`, `reference-tooling.md`), `docs/examples` (`declaring-a-language.livemd`, `threat-model.livemd`), `docs/COMPATIBILITY.md`, `docs/UPSTREAM.md`, `README.md`, `CHANGELOG.md`, `LICENSE`, `NOTICE`, `mix.exs`, and `.formatter.exs`. It does not include `docs/stages` or `docs/inventory`.

`script/check_mermaid.sh` runs `@mermaid-js/mermaid-cli` on an attack graph, a data-flow diagram, and a sequence diagram. It is not part of `mix ci`. `script/consumer_compile.sh` unpacks the package, compiles it from a throwaway project, and calls `MAL.Threat.Report`. CI runs that script on the Elixir 1.20 job. It is not part of local `mix ci`.
