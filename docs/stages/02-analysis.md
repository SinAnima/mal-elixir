# Stage 02 — instance models and logical analysis

Date: 2026-12-08. Version 0.2.0. No package was published, tagged, or pushed.

## Language

coreLang 1.0.0 (`3d783d28784c628b1d0a11f2416e556db5123bc8`) loads from `test/fixtures/upstream/coreLang/main.mal`: 19 assets, 530 steps, 48 associations. `include` is resolved from the including file's directory, rejects a path that leaves that tree, and rejects a cycle. A redeclared step with no `->` or `+>` keeps the parent reaches. That is what mal-toolbox does for `# notPresent @Override` on IDPS, which has the tag `Override` and no arrow.

DynaMAL (`A>`, `R>`) and detectors are still construct errors. Time-to-compromise text is stored and not sampled.

`attackstep_inherit.mal` and `attackstep_override.mal` load. Their compiler YAML was generated and checked in:

```text
.cache/mal-toolbox-venv/bin/maltoolbox compile \
  test/fixtures/upstream/mal-toolbox/attackstep_inherit.mal \
  test/fixtures/upstream/mal-toolbox/attackstep_inherit.yml
.cache/mal-toolbox-venv/bin/maltoolbox compile \
  test/fixtures/upstream/mal-toolbox/attackstep_override.mal \
  test/fixtures/upstream/mal-toolbox/attackstep_override.yml
```

mal-toolbox 2.11.0, commit `ed7206e4c3c2322913a9479546755d93f8a7f06d`.

## ex_datalog

The Mix dependency is Hex `ex_datalog` 0.6.0, tag `v0.6.0` at `729d95e2b7771b36b80f9ef22238f032bf820584`. That release records every derivation, the grounded body, a stable fact id, and a cycle node that is not a proof. Stock 0.5.0 (`cb6c48c34ec601575458df8716b2764b9b265431`) kept one rule id per fact.

## Model and graph

`simple_example_model.yml` is copied from mal-toolbox `tests/testdata/` at the same pin. sha256 `3c90a6e2a939bf7a38e7b60093b7ea3701597e672f1df69c6be415b7f2c3cf7f`.

The attack-graph oracle is a fresh run, not the pin's `tests/testdata/attackgraph.yml`. The command, from `/tmp/mal-oracle` so the log path stayed out of this repository:

```text
.cache/mal-toolbox-venv/bin/maltoolbox generate-attack-graph \
  test/fixtures/upstream/mal-toolbox/simple_example_model.yml \
  test/fixtures/upstream/coreLang/main.mal
```

mal-toolbox writes `logs/attackgraph.yml` because `log_configs['attackgraph_file']` is `logs/attackgraph.yml`. The copy checked in here is `test/fixtures/upstream/mal-toolbox/simple_example_attackgraph.yml`, sha256 `ed11b9c3edb8affec7dfec04667447d1cf3784e3815c11c26a2540954863869b`.

The pin's `attackgraph.yml` is sha256 `c7fc6957c32d2dddfa18672f1a37ff2a23394c8030b0e4da2f112fbdaa11b6df`. Both files have the same 545 step names and the same 783 edges. They differ in 15 tag lists (`Override` versus a missing tag) and in 17 existence fields whose boolean value is the same and whose YAML spelling is not. The fresh file is the oracle.

`MAL.AttackGraph.generate/3` matches those 545 nodes, those 783 edges, and the parent set of each of the 159 AND steps. The toolbox file does not record a reached set. Entry points are in the reached set. An unseeded cycle is not. Reachability is partial until a mal-toolbox oracle exists: defense defaults follow the step's `[Enabled]` or `[Disabled]` text, and an instance value overrides that text.

## Gate

`mix ci` on 2026-12-08 passed: compile with warnings as errors, format, Credo strict, Doctor, 108 doctests and 61 tests, coverage 92.31%, and docs with warnings as errors.
