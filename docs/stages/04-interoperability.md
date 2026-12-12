# Stage 04 — MAL interoperability and coreLang

Date: 2026-12-10. Version 0.4.0. No package was published, tagged, or pushed.

## Decisions

coreLang 1.0.0 (`3d783d28784c628b1d0a11f2416e556db5123bc8`) has no instance models of its own. The Java tests under `src/test/java` call the old `attacker.attack()` harness. They are not oracles.

mal-toolbox 2.11.0 (`ed7206e4c3c2322913a9479546755d93f8a7f06d`) writes no reached field. `attackgraph/analyzers/` is empty. Issue 79 is closed: reachability is not a toolbox result. The reached set in this library stays the entry-point fixpoint. The oracle for whether a step can happen is mal-simulator 3.3.1 (`e416f83da2bfa9a34a3344672ac121193f6a71f7`) `calculate_viability`, with `get_pre_enabled_defenses(sample=False)` and an empty impossible set. Viability is not reachability. A step with no parents is viable, and an unseeded cycle stays viable. A defense is enabled only when its value is `1.0` or its unset annotation is `[Enabled]`. On an Apple M1 Max with 64 GB of memory, Elixir 1.20.2, and OTP 28.3.1, a chain of coreLang `Application` assets linked by `AppExecution` measured 2.4 s at 2,485 nodes, 11.3 s at 4,970 nodes, and 38.0 s at 9,940 nodes. The time is `MAL.AttackGraph.Compile.reach/2`. A stack sample of the 4,970-node run, every 20 ms, landed in `ExDatalog.Engine.Join.join/3` and `ExDatalog.Engine.Join.match_at/4`. `:eprof` slowed that run past the engine's 30 s stratum timeout, so the sample is the profile. The default `:limit` of 10_000 is unchanged, and ex_datalog is not patched here. The excluded test `a coreLang application chain of about 5000 nodes` builds the 70-asset chain.

`.sCAD`, `scad_equivalent_model.yml`, and the historical files `simple_example_model_0.0.38.json`, `simple_example_model_0.1.8.yml`, and `simple_example_model_0.2.0.yml` are unsupported. No 2.11.0 test loads them. `upgrade-model` is not implemented. DynaMAL, detectors, trainingLang, and wiperLang stay unsupported.

## Commands

Language graph of `main.mal`. The JSON is 814424 bytes, sha256 `aa2147a2f22e1014fe200c75a147c6356f4ad009859f3924ba16a4918e4ebaff`.

```text
.cache/mal-toolbox-venv/bin/maltoolbox compile \
  test/fixtures/upstream/coreLang/main.mal \
  test/fixtures/upstream/coreLang/main.json
```

Pinned archive `tests/testdata/org.mal-lang.coreLang-1.0.0.mar`, sha256 `822eab92b2e77bb0732a53e0dc4892b2485c70bd01cde6b6c977486332ff4e2d`. Its compile is sha256 `7270f1b9cf130c59d326e9961169f2903bf33f55e55cb758be189aa332ea33c9`.

```text
.cache/mal-toolbox-venv/bin/maltoolbox compile \
  test/fixtures/upstream/mal-toolbox/org.mal-lang.coreLang-1.0.0.mar \
  test/fixtures/upstream/mal-toolbox/coreLang-1.0.0.json
```

The archive holds `langspec.json` (uncompressed 330580 bytes) and an empty `icons/` entry. formatVersion is 1.0.0. The schema is mal-langspec `526b707a` `src/main/resources/org/mal_lang/langspec/lang.schema.json`. Compared with `main.mal`, the archive compile has no time-to-compromise on `Network.bypassEavesdropDefenseFromPhysicalAccess` and `Network.bypassAdversaryInTheMiddleDefenseFromPhysicalAccess` (both `VeryHardAndUncertain` in `main.mal`), lacks `@Override` on `Identity.assume`, `Privileges.assume`, `Group.assume`, `Credentials.read`, `Credentials.write`, and `Credentials.deny`, and adds a `mitre` info entry on `IDPS.effectiveness`, `IAMObject.notPresent`, `Identity.notPresent`, `Privileges.notPresent`, `Group.notPresent`, `ConnectionRule.payloadInspection`, `Vulnerability.notPresent`, `SoftwareVulnerability.notPresent`, and `HardwareVulnerability.notPresent`.

Attack graphs, regenerated 2026-12-10 with the same venv. `simple_example_attackgraph.yml` is unchanged from 2026-12-08, sha256 `ed11b9c3edb8affec7dfec04667447d1cf3784e3815c11c26a2540954863869b`. `application_attackgraph.yml` is sha256 `db07b626247b9a25a99838220f8c5af1a2b2defe2022daa571dedbc5d57b93b5`.

```text
.cache/mal-toolbox-venv/bin/maltoolbox generate-attack-graph \
  test/fixtures/upstream/mal-toolbox/simple_example_model.yml \
  test/fixtures/upstream/coreLang/main.mal
```

The application model is `examples/resources/model.yml` at the pin, sha256 `f114a994869e0e90ed54e5e2e4cf6edc6b1e4d5f07a070b8791f9f531fdce9cc`. The pin's `examples/resources/attack_graph.json` came from toolbox 1.0.4. A fresh 2.11.0 graph has the same 142 node names, children, types, and time-to-compromise values.

Viability names were written by `script/regenerate_graphs.py`. It loads each model with the venv's mal-toolbox 2.11.0 and calls mal-simulator 3.3.1 `calculate_viability` with `get_pre_enabled_defenses(sample=False)` and an empty impossible set. The checkout is added to `sys.path`; mal-simulator is not installed. `bash script/generate-fixtures.sh` recompiles `main.mal`, the pinned `.mar`, and the ten toolbox languages, then regenerates both attack graphs and both viable-name files. The venv `pip freeze` sha256 is `40dfe82264dc4de1185ada2a1a37d7b528edb956ba87f88d89de1b49b4f8d026` (numpy 2.5.5, scipy 1.18.1, networkx 3.7, requests 2.34.2, PyYAML 6.0.4). `simple_example_viable.txt` has 459 names, sha256 `8247cc2ed898ad1dc5a84f97c52cb0afa734d812ba9c29862d5a789839cfcb13`. `application_viable.txt` has 134 names, sha256 `f85552034dad1f9f3fd4914078980a550014dbb3ce8cedecdc1f21984052abd6`.

## Gate

`mix test --cover`: 308 passed, 155 doctests, 153 tests, 2 excluded benchmarks, 92.90% line coverage. The threshold in `mix.exs` stays 90. `mix ci` is the release gate. The clean-consumer script still compiles the package without Python or Java.
