# Changelog

## 0.5.0 (2026-12-14)

### Added

`MAL.Simulation.estimate/2` draws each attack-graph node once per trial and reports compromise probability, censored time-to-compromise, quantiles, and a Wilson interval. `MAL.Simulation.compare/3` repeats the same trial indexes under defense overrides and reports the paired difference. The only policy is `:parallel`: an entry point is time 0, an `|` step adds its duration to the earliest finished parent, and an `&` step adds its duration to the latest parent.

The sampled families are Bernoulli, Binomial, Exponential, Gamma, LogNormal, and Uniform, plus the named combinations in mal-simulator 3.3.1. `Pareto`, `TruncatedNormal`, `Zero`, and `Infinity` are rejected when they can affect a requested target. Subtraction and a negative constant are rejected. `MAL.AttackGraph.generate/3` still does not sample. The simulator's tick attacker, effort-based attempts, and per-step resampling are unsupported. `model_uncertainty` on the report lists those divergences separately from the Monte Carlo interval.

`MAL.AttackGraph` records `entries`, the attacker entry-point node ids. `:horizons` asks for several probabilities from the same rows, and each target stores them as `horizons`. An empty conditional quantile is `nil`. Workers are capped at four times the online scheduler count, and at least 4. `MAL.Simulation.compare/3` rejects a top-level `:defenses` option. A Bernoulli or binomial probability outside 0 to 1 is an error, and so is a repeated target. Seeded durations differ from commit `07898bfc` because logarithms and the uniform family draw on `(0, 1]`. Coins stay on `[0, 1)`.

## 0.4.0 (2026-12-10)

### Breaking

`MAL.Language.AttackStep.ttc` and `MAL.AttackGraph.Node.ttc` are the compiler map. Match `ttc["name"]` where 0.3.0 stored the text `"HardAndCertain"`. Asset `info` is no longer inherited from the parent. Step tags are no longer deduplicated: a child keeps its tags and then the parent's.

### Added

Loads coreLang 1.0.0 as a language graph and compares it with mal-toolbox 2.11.0. `MAL.Language.project/1` now includes own children, time-to-compromise, tags, info, inheritance, requires, variables, and abstract parents. `ttc: "Enabled"` still parses. A distribution is stored and is not sampled. A set defense becomes `Bernoulli` of that value. The distribution is an error only when the model does not set the value.

`MAL.Language.load/1` reads an archive when the file starts with the zip local signature, and a `.mar` path in any case that is not a zip is an archive error. The archive contains `langspec.json` in mal-langspec format 1.0.0. Paths other than that entry and `icons/` are rejected. `:max_bytes` caps the file. `:max_inflated_bytes` caps `langspec.json` after inflation and defaults to 1_048_576. A bad CRC-32, a corrupt deflate stream, a document that is not an object, and an asset in an unknown category are errors. `risk` is stored on `cia` as the letters C, I, and A joined by `", "`. The text path keeps the source spacing.

A time-to-compromise the compiler rejects now fails to load: unknown names, the wrong arity, a parameter outside its range, `Enabled` or `Disabled` on `|` and `&`, `Bernoulli` or `EasyAndUncertain` under `-`, `/`, or `^`, and any time-to-compromise on an existence or absence step. `^` is right-associative. `.5` and `5.` are accepted. `Enabled()` is accepted.

`step/3` forwards `ttc`, `tags`, `cia`, `info`, and `append`. Reaches stay one hop. `:existence` and `:absence` stay in the text frontend.

The pinned `org.mal-lang.coreLang-1.0.0.mar` matches its own compiler JSON. It differs from `main.mal` in two time-to-compromise values, six `@Override` tags, and nine `mitre` info entries. `.sCAD` and the historical model files stay unsupported.

`MAL.AttackGraph` adds `viable`, the mal-simulator 3.3.1 viability pass with sampling off. It is not the reached set: a step with no parents is viable, and a defense is enabled only at `1.0` or an unset `[Enabled]`. The simple example matches 545 nodes, 783 edges, 159 AND groups, every node time-to-compromise, and 459 viable names. The toolbox application model matches 142 nodes and 134 viable names. A model may omit `attackers`.

## 0.3.0 (2026-12-08)

Evaluates a pytm v1.4.1 architecture. `MAL.ThreatModel` holds boundaries,
elements, data, and flows. `MAL.Threat.evaluate/2` returns findings for
the 113 active catalog rules. AC22 is translated and skipped because it
is deprecated. A finding is not an attack-graph node, and a pytm element
is not a `MAL.Model` asset.

`prepare/1` sorts flows, links responses, and applies the pytm defaults
before findings, diagrams, or the report. Mermaid data-flow and sequence
diagrams, the Markdown report, and JSON encoding read that prepared
model. The Mix tasks `mal.threat.report`, `dfd`, `seq`, `json`, `list`,
`elements`, `describe`, `rule`, and `stale` read a JSON model and do not
start Python.

The catalog and the example `tm.py` system match pytm `TM.check` and
`TM.resolve` at `5c0ecddb`. A source path that leaves the model directory
is rejected.

`to_dfd_mermaid/2` and `to_sequence_mermaid/1` return
`{:ok, text} | {:error, errors}`. A rule requires `:condition` and
`:severity`. `MAL.Threat.rule/2` builds one rule with those checks.
`Analysis.coverage` counts rules evaluated, matched, excluded, and
incomplete. `MAL.Model.load/2` and `MAL.ThreatModel.load/2` take
`:max_bytes`.

A defense value outside `0.0..1.0` is rejected. `0.0` is off. A value
above `0.0` and at most `1.0` is on. An unset `[Enabled]` defense is on,
and an unset `[Disabled]` defense or a defense with no annotation is
off. The instance value overrides the step text. `Bernoulli` and other
defense time-to-compromise forms are a validation error.

An ambiguous constructor name is an error. `{:id, n}` selects one
element. A repeated JSON name resolves to the last declaration.
`threatsFile` is rejected.

## 0.2.0 (2026-12-08)

Loads instance models and builds a logical attack graph. coreLang 1.0.0
parses: `include`, `abstract`, `extends`, `+>`, `let`, info strings,
defenses, existence and absence steps, preconditions, tags, CIA text,
and reaches with more than one hop, transitive `*`, set operators, and
type filters. Time-to-compromise text is stored and not sampled.
DynaMAL and detectors remain errors.

`MAL.Model.load/1` reads the mal-toolbox YAML or JSON shape.
`use MAL.Model` declares the same structs and checks them against a
language. `MAL.AttackGraph.generate/3` returns the structural edges,
AND conjunction groups, defense values, the steps reached from the
attackers, and a Datalog derivation for each reached step.
`MAL.AttackGraph.to_mermaid/1` writes that structure as a flowchart.
`ex_datalog` 0.6.0 from Hex is a dependency. A graph over the node limit fails with
construct `limit`.

The simple example model is compared with a mal-toolbox 2.11.0 attack
graph: the same 545 steps and the same 783 edges. The checked-in
`attackgraph.yml` from that pin differs in tags and in how existence
booleans are written; the fresh run is the oracle.

## 0.1.0 (2026-12-08)

Parses and validates the MAL subset in `docs/COMPATIBILITY.md`. A language
is defines, categories, assets, OR and AND steps, reaches, and
associations. Names stay binaries. `MAL.Language.load/1` returns
`{:ok, language}` or `{:error, errors}` with 1-based spans. Deferred
syntax is an error, so the checked-in exampleLang file does not load.
`use MAL.Language` builds the same structure from Elixir.

`MAL.Language.validate/1` checks a language built with the constructors.
`load/1` returns construct `file` for a missing path and construct `limit`
when the source is over `:max_bytes`. Invalid names are construct `name`.
String values keep the raw text between the quotes. The formatter exports
the DSL macros for `import_deps: [:mal]`.

The parser is NimbleParsec, a compile-time dependency. Tests compare
`association_lang` with mal-toolbox 2.11.0 JSON and compare a derived
exampleLang subset with the steps that remain after the defense and
the time-to-compromise annotation are removed. The docs add a Livebook
that declares the same small language from Elixir and from source text.

## 0.0.1

Local baseline, not published. Adds the Mix package `:mal` and records
pinned upstream revisions, licenses, and one compiler fixture. This
version does not parse MAL or run analysis.
