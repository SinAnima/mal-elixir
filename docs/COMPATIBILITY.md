# Compatibility

Version 0.5.0 parses and validates the subset below, loads an instance model, builds the logical attack graph, samples time-to-compromise with `MAL.Simulation`, and evaluates a pytm v1.4.1 architecture. Findings are not attack-graph nodes. `MAL.AttackGraph.generate/3` does not sample. `verified` means a test loads the feature and, where a compiler, attack-graph, or simulator projection exists, matches the pinned tool. `unsupported` means a file that contains the construct fails to load, or a sampling feature this version refuses. The parser does not drop the construct or treat it as an OR step. Evidence is from the pins in `UPSTREAM.md`.

exampleLang loads, including `# encrypted` and the time-to-compromise text on `crack`. That text is stored. `MAL.Simulation` samples the families the pinned simulator samples. The derived file `test/fixtures/derived/example_subset.mal` remains the Stage 01 overlap check against the compiler steps that do not depend on those two constructs.

## Stage 01 subset

Acceptance file: `test/fixtures/upstream/mal-toolbox/association_lang.mal`, copied from mal-toolbox `ed7206e4c3c2322913a9479546755d93f8a7f06d`. It has defines, one category, assets, OR steps, `->` reaches, associations, and `*` multiplicities. It has no `extends`, defense, TTC, `let`, or `include`. The checked-in compiler JSON and YAML were produced by `maltoolbox compile`. The test `association_lang matches the compiler projection` compares steps, reaches, and cardinalities.

A second positive case is `test/fixtures/derived/example_subset.mal`: category `System`, assets `Machine`, `Credentials`, and `Network`, the AND step `authCompromise`, local reaches, `role.step` hops, and the `0..1` end of `Storage`. The defense `# encrypted` and `[HardAndCertain]` are not in that file. `the derived subset agrees with the exampleLang compiler on shared steps` checks the overlap. The compiler output still has the `encrypted` step; the derived language does not.

| Feature | Upstream reference | Local test | Status | Evidence |
| --- | --- | --- | --- | --- |
| `#id` and `#version` defines | exampleLang lines 17-18; association_lang lines 2-3; wiki "define" | `association_lang matches the compiler projection` | verified | Both files compiled with mal-toolbox 2.11.0 |
| Block comment and `//` comment | exampleLang lines 1-15; association_lang line 1 | `comments and string escapes round-trip` | verified | Present in sources the compiler accepted |
| `category` and `asset` | association_lang; wiki "category", "asset" | `association_lang matches the compiler projection` | verified | association_lang compile exited 0 |
| OR step and reaches `->` | association_lang `attackC`; exampleLang `Machine.connect` | `association_lang matches the compiler projection` | verified | Compiler JSON uses `type: or`. A local reach is `own_children` entry `[null]` |
| AND step `&` | exampleLang `Machine.authCompromise` | `the derived subset agrees with the exampleLang compiler on shared steps` | verified | Compiler JSON uses `type: and` for that step |
| Association, roles, multiplicity `*` and `0..1` | association_lang associations; exampleLang `Communication`, `Storage`, `Access` | both projection tests, plus `exact and unbounded cardinalities stay distinct` | verified | `*` is min 0 and max nil. `0..1` is min 0 and max 1. `1` is min 1 and max 1. `1..*` is min 1 and max nil |
| Reject an unresolved attack step | `tests/language/test_compiler.py` `test_compiler_non_existing_step` | `required messages match the recorded compiler text` | verified | Message: `Attack step 'nonExistingStep' not defined for asset 'asset'` |
| Reject a duplicate asset | stage notes snippet | `required messages match the recorded compiler text` | verified | Message uses the 1-based line: `Asset 'A' previously defined at 4`. See deviations |
| Reject an illegal asset identifier | `test_compiler_illegal_asset_names` (`asset-name`, `asset.name`, `asset name`, `asset$`) | `illegal asset names are syntax errors with a location` | verified | Syntax error with file, line, and column. The compiler's `TypeError` is not reproduced |
| A later `#id` or `#version` replaces the earlier one | association_lang has one of each | `the later id and version definitions win` | verified | Both declarations stay in `defines/1` |
| Duplicate attack step | constructed and parsed duplicates | `constructor-built languages validate without spans` and `association endpoints, duplicate steps, and missing fields use the compiler text` | verified | `Attack step 's' previously defined` |
| Repeated non-id define | `#key` twice | `rejects empty id, a non-semver version, and a repeated define` | verified | `Define 'key' previously defined at line 3` |
| Field name collision | far role repeated, or equal to a step | `a repeated far field is rejected` and `a field that repeats an attack step is rejected` | verified | `Field A.b previously defined` and `Field s previously defined as an attack step` |
| Near-role reach | `A [a]` reaching `a.s` | `a near-role reach does not resolve to the same asset` | verified | mal-toolbox 2.11.0 `LookupError: Failed to find field a on asset A`. The reach is rejected |
| All-digit identifier | `asset 123` | `an all-digit asset name loads` | verified | `maltoolbox compile` exited 0 |
| Steps named `action` or `effect` | `| action` | `steps named action or effect are syntax errors` | verified | mal-toolbox raises `MalCompilerError: expected text for name, found empty` |
| `min` greater than `max` | `5..2` | `a cardinality with min greater than max is kept` | verified | mal-toolbox does not reject it |
| Raw string text | `#id: "a\\"b"` | `comments and raw string text are kept` | verified | mal-toolbox keeps the characters between the quotes, including the backslash |

Stage 02 accepts the constructs coreLang 1.0.0 uses. DynaMAL and detectors stay unsupported.

## Stage 02

`test/fixtures/upstream/coreLang/main.mal` is coreLang 1.0.0. `the simple example matches the mal-toolbox attack graph` loads it with `simple_example_model.yml` and compares the grounded graph with `simple_example_attackgraph.yml`, produced by `maltoolbox generate-attack-graph` from mal-toolbox 2.11.0. Nodes, edges, and AND parent sets match. The reached set is computed here; that YAML does not contain one.

| Feature | Where it appears | Status |
| --- | --- | --- |
| `include`, bounded to the source directory | coreLang `main.mal` | verified. `coreLang 1.0.0 loads through include, extends, and transitive reaches` and `include stays inside the source tree and rejects a cycle` |
| `abstract` and `extends` | coreLang `IAMObject`; `attackstep_inherit.mal` | verified. The coreLang test and `inheritance fixtures resolve extends and append` |
| Override `->` and append `+>` | `attackstep_override.mal`; coreLang `+>` | verified. `inheritance fixtures resolve extends and append`. A redeclared step with no arrow keeps the parent reaches |
| `let` and calls | coreLang | verified. The coreLang load. A call is an asset expression |
| Info strings | coreLang | verified. Stored on the asset, category, association, or step |
| Defense `#` | exampleLang `encrypted`; coreLang | partial. `exampleLang loads defenses and stores time-to-compromise text`. `0.0` is off and is a reached fact, including on `[Enabled]`. A value in `(0.0, 1.0]` is on. An unset `[Enabled]` defense is on. An unset `[Disabled]` defense, or a defense with no annotation, is off. A set model value is `Bernoulli` of that value. The distribution is an error only when the value is unset. Reachability has no mal-toolbox oracle |
| TTC text | exampleLang `crack`; coreLang | verified. Stage 04 stores the compiler map. Stage 05 samples it. `MAL.AttackGraph.generate/3` does not |
| Existence `E` / `!E` and `<-` | coreLang | verified. The attack-graph test `existence and absence follow whether the requirement matches` |
| Multi-hop, `*`, `\/`, `/\`, `-`, and type filters | coreLang `propagateOneCredentialCompromised` | verified. The coreLang test and `transitive reaches, lets, and type filters ground the same assets` |
| Tags and CIA text | coreLang | verified. Stored on the step. CIA text is not interpreted |
| Instance YAML and JSON | `simple_example_model.yml` | verified. `the simple example model matches coreLang` |
| Attack graph | the fresh mal-toolbox graph | partial. 545 nodes and 783 edges are verified. Reachability is computed here and is not compared with a toolbox reached set |

## Stage 03

Pin: OWASP/pytm `v1.4.1` at `5c0ecddb0c17686f9efc8dd1fa4211e4461fe2fe`. The catalog row is one row for every rule that translates and matches the oracle, not one row per SID. AC22 is translated, marked deprecated, and skipped during evaluation.

| Feature | Upstream reference | Local test | Status | Evidence |
| --- | --- | --- | --- | --- |
| v1.4.1 catalog, 113 active rules | `pytm/threatlib/threats.json`; `TM.check` then `TM.resolve` | `each catalog rule matches one accepted target and one rejected target` | verified | `test/fixtures/upstream/pytm/oracle.json`. Each active SID has an accepted target and a rejected target |
| Example system `tm.py` | `tm.py` through `TM.check` and `TM.resolve` | `tm.py findings match pytm check and resolve` | verified | 139 findings in the same oracle. Flow protocol is replaced from the endpoint, matching `_safeset` |
| AC22 | `threats.json` `DEPRECATED` | `DS05 has no likelihood and AC22 is deprecated` | verified | Translated and stored. Evaluation skips it. pytm does not load it |
| Boundaries, flows, assumptions, overrides, JSON, Mermaid, staleness | `test_boundary_cycles.py`, `test_flows_helpers.py`, `test_pytmfunc.py`, `test_report_util.py`, `test_report_encoding.py`, `test_stale_paths.py`, `tests/input.json` | `test/mal/threat_model_test.exs` | verified | Semantic results. DOT and PlantUML bytes are not compared |

## Stage 04

coreLang 1.0.0 is compared with mal-toolbox 2.11.0 `LanguageGraph.to_dict`, not with the raw `.mal` bytes. `coreLang matches the compiler language graph` projects `main.mal`. `the pinned coreLang archive matches its compiler graph` projects `org.mal-lang.coreLang-1.0.0.mar` (sha256 `822eab92b2e77bb0732a53e0dc4892b2485c70bd01cde6b6c977486332ff4e2d`). The archive is langspec format 1.0.0, the schema at mal-langspec `526b707a` `src/main/resources/org/mal_lang/langspec/lang.schema.json`. It is not the same graph as `main.mal`: two `Network` steps have no time-to-compromise in the archive and `VeryHardAndUncertain` in `main.mal`, six `@Override` tags exist only in `main.mal`, and nine steps carry a `mitre` info entry only in the archive.

The toolbox languages `set_ops`, `set_ops_adv`, `set_ops_collect_left`, `transitive`, `transitive_advanced`, `inherited_vars`, `interleaved_vars`, `subtype_attack_step`, `shared_assoc_sibling`, and `prob_dists` match their compiles, including own children, requires, variables, and time-to-compromise.

| Feature | Where it appears | Status |
| --- | --- | --- |
| coreLang language graph | `main.mal` compile, 814424 bytes, sha256 `aa2147a2f22e1014fe200c75a147c6356f4ad009859f3924ba16a4918e4ebaff` | verified. Steps, own children, time-to-compromise, tags, info, inheritance, requires, variables, and associations |
| `.mar` langspec 1.0.0 | the pinned archive above | verified. A file that starts with the zip local signature is an archive. A `.mar` path that is not a zip is an archive error. Entry names are `langspec.json` and `icons/`. Duplicate names, a bad CRC-32, a corrupt deflate stream, a local header whose name does not match, a lying uncompressed size, an over-long entry, a document that is not an object, and an asset in an unknown category are rejected. `risk` is stored as `cia` with the letters C, I, and A joined by `", "`. The text path keeps the source spacing. `risk: null` and an all-false risk are `cia: nil` |
| Time-to-compromise structure | `prob_dists.mal`; coreLang `Exponential`, `HardAndUncertain`, `VeryHardAndUncertain`, `EasyAndCertain`, `Enabled`, `Disabled` | verified. Names, arity, and ranges match the compiler. A defense is `Enabled`, `Disabled`, or `Bernoulli(p)`. `Enabled` and `Disabled` are rejected on `|` and `&`. `Bernoulli` and `EasyAndUncertain` are rejected under `-`, `/`, and `^`. An existence or absence step with a time-to-compromise is rejected. Arguments need a comma and may not trail one. `^` is right-associative. `.5` and `5.` are accepted. `Enabled()` is accepted. Text outside that grammar is a syntax error. Sampling is Stage 05 |
| Node time-to-compromise | `simple_example_attackgraph.yml`, all 545 nodes | verified. A set defense is `Bernoulli` of the model value. Seven nodes in that file |
| Simple example graph | 545 nodes, 783 edges, 159 AND groups | verified. Same structural comparison as Stage 02, plus time-to-compromise |
| Application model | `application_model.yml`, 142 nodes | verified. `the toolbox application model matches a fresh coreLang attack graph`. The 1.0.4 `attack_graph.json` has the same nodes, children, types, and time-to-compromise |
| Viability | mal-simulator 3.3.1 `calculate_viability`, sampling off, empty impossible set | verified. 459 names on the simple example, 134 on the application model. A parentless step is viable. This is not reachability |
| Reachability from an entry point | the 2.11.0 serializer writes no reached field | partial. `reached` is still the entry-point fixpoint. There is no toolbox reached fixture. Issue 79 is closed |
| `.sCAD` and historical models | `example_model.sCAD`, `scad_equivalent_model.yml`, `simple_example_model_0.0.38.json`, `_0.1.8.yml`, `_0.2.0.yml` | unsupported. No 2.11.0 test loads them. `upgrade-model` is not implemented |
| DynaMAL, detectors, trainingLang, wiperLang | the toolbox DynaMAL fixtures | unsupported. The same construct errors as Stage 02 |

`step/3` forwards `ttc`, `tags`, `cia`, `info`, and `append`. Reaches stay one hop. `:existence` and `:absence` stay in the text, which is where `<-` preconditions are written.

## Stage 05

Pin: mal-simulator 3.3.1 `e416f83da2bfa9a34a3344672ac121193f6a71f7`. Draws follow `malsim/mal_simulator/ttc_utils.py` `TTCDist.sample_value`, `attempt_bernoulli`, and `named_ttc_dists`, and the means in `tests/test_ttc_utils.py` `test_all_ttc_distributions`. Coins use a uniform on `[0, 1)`. Logarithms and the uniform family use `(0, 1]`. `MAL.AttackGraph.generate/3` does not sample. `MAL.Simulation.estimate/2` does. A trial orders nodes in a priority queue by time. The boolean oracle is an independent evaluator. Policy `:parallel` is the only time model. The work cap counts scenarios and binomial draws.

| Feature | Where it appears | Status |
| --- | --- | --- |
| Bernoulli, Binomial, Exponential, Gamma, LogNormal, Uniform, and the named combinations | `weird_ttc_lang.mal`; `ttc_utils.py` | verified. Expected durations match. Means stay inside six standard errors. A two-sample Kolmogorov–Smirnov statistic against the stored draws stays under 2.69 times the square root of `(n + m) / (n * m)` |
| Static probability and prerequisite times | boolean graphs, a numeric duration, an untimed chain | verified. An independent boolean evaluator is the oracle. The estimator stays inside six standard errors. An entry and two untimed steps finish at 0, 1, and 2 |
| Simple-example frequencies | `simple_example_frequencies.json`, 10,000 seeds | verified. Impossible steps use the production existence coin. Pre-enabled defenses match exactly. `viable_probability` from `MAL.Simulation.estimate/2` stays inside six standard errors of the pooled difference. A frequency of 0 or 1 matches exactly |
| Agent policies, effort-based attempts, per-step resampling | `attacker_step.py`, `TTCSoftMin`, `ShortestPath` | unsupported. The simulator counts ticks and `ShortestPath` sums AND parents. Policy `:parallel` is the only accepted value |
| `Pareto`, `TruncatedNormal`, `Zero`, `Infinity` | the compiler grammar | unsupported. Rejected when the node is a target or an ancestor of a target |
| Subtraction and a negative constant | `selfMadeComboSubtract` | unsupported. The simulator mean is `-0.9`. This library returns one error for that node |

## Deferred

| Feature | Where it actually appears | Status |
| --- | --- | --- |
| DynaMAL `action` / `effect`, `A>`, `R>`, `+A>`, `+R>` | `tests/testdata/actions_effects_lang.mal`, `tests/testdata/dynamal_test_langs/` | unsupported. Constructs `action`, `effect`, `causal`. `deferred constructs are reported with file, line, and name` |
| Detectors | `tests/testdata/detector_lang.mal` | unsupported. Construct `detector` |
| `.mar` archives | `tests/testdata/org.mal-lang.coreLang-1.0.0.mar` | verified for langspec 1.0.0. See Stage 04. `.sCAD` and historical model files stay unsupported |

## Deviations from pytm 1.4.1

These are deliberate. The tests lock the Elixir behavior.

- A source path outside the model directory is construct `"stale"`. pytm joins the path and reads it. A missing file is a warning and is skipped. Both directions are reported when the age is at least the requested number of days.
- A repeated JSON name resolves to the last declaration, matching pytm's loader. The constructors treat a repeated name as an error unless the caller passes `{:id, n}`. Two boundaries with the same name are still different objects.
- A flow's `source` and `sink` must be an element that is not a flow and not a boundary. pytm accepts any element. `inBoundary` must name a boundary. `response` and `responseTo` must name flows.
- Top-level `threatsFile` is rejected. The catalog is the vendored v1.4.1 rules. A custom catalog is not loaded from that field.
- A defense whose time-to-compromise is a distribution is rejected when the model does not set the value. A set value is stored as `Bernoulli` of that value. `MAL.AttackGraph.generate/3` does not sample it. `MAL.Simulation` draws it. Reachability still treats `0.0` as off and `(0.0, 1.0]` as on. Viability treats only `1.0`, or an unset `[Enabled]`, as enabled.
- JSON `lifetime` is its own data field. It is not `credentialsLife`.
- An unknown field or control is an error. pytm allows extra attributes.
- Diagrams are Mermaid flowcharts and sequence diagrams. pytm writes Graphviz DOT and PlantUML.

## Deviations from mal-toolbox 2.11.0

These are deliberate. The tests lock the Elixir behavior.

- Line numbers are 1-based. mal-toolbox prints tree-sitter's 0-based `start_point.row`. The duplicate-asset snippet in the stage notes, with the first `asset A` on line 4, is reported here as `Asset 'A' previously defined at 4`. The same bytes through `MalCompiler().compile` print `at 3`. The stage notes' `at 4` came from a Python string that started with a newline.
- A missing field uses the same two-line text as the compiler, with the 1-based step line: `Field 'noSuch' not defined for asset 'A'` and then `Line 3: All expressions in reaches ('->') must point to a valid attack step`.
- An association whose right asset is missing reports `Right asset 'A' is not defined` when the left asset is `A`, then a second sentence naming the asset that is missing. The first sentence is the string mal-toolbox raises (`mal_analyzer.py` interpolates `leftAsset` in the right-asset branch). The left-asset failure is `Left asset 'X' is not defined`.
- Illegal asset names (`asset-name`, `asset.name`, `asset name`, `asset$`) are syntax errors with a span. The compiler raises `TypeError: 'NoneType' object is not subscriptable`. `Valid_Asset` loads.
- `#version` uses the same unanchored pattern as Python `re.match(r'\d+\.\d+\.\d+', version)`. `1.2.3-rc` is accepted. `1` is rejected with the compiler's semantic-version message.
- Empty categories are allowed. mal-toolbox warns and still compiles.

## Known upstream defects

These are separate from the subset. They were observed; they are not fixed here.

- Illegal asset names crash the current compiler. `tests/language/test_compiler.py` expects any `Exception` for `asset-name`. Running that input through `MalCompiler().compile` raised `TypeError: 'NoneType' object is not subscriptable`, not a language diagnostic. The missing-step and duplicate-asset cases do raise `malAnalyzerException`.
- `grammar.js` records `FIXME: Conflict at end of association when there shouldn't be one` (`conflicts: [$.association]`).
- The live MAL-Syntax wiki, read 2026-12-07, does not describe DynaMAL causal modes, `A>` / `R>`, or detectors. tree-sitter-mal 1.3.1 and mal-toolbox 2.11.0 accept them. The wiki also is not contained in git commit `9193e3c5`. Neither side is treated as corrected by this repository.
- mal-toolbox 2.11.0 still depends on `antlr4-tools` and `antlr4-python3-runtime` after pull request 197 removed the ANTLR compiler.
- The mal-toolbox `LICENSE` appendix copyright line is still the Apache template placeholder.
- tree-sitter-mal declares MIT in `package.json` and has no `LICENSE` file.
- malc `master` (`620923e3`) is one `Next snapshot` commit after `release/0.2.0`. coreLang `master` (`63df37bc`, 2024-10-30) is after `v1.0.0`. pytm `master` (`35a9f9f6`, 2026-11-24) is after `v1.4.1`. Those later commits are not pins.
- exampleLang, coreLang, and pytm are reported as `NOASSERTION` by the GitHub license API. The license files and headers cited in `UPSTREAM.md` are the ones followed.
