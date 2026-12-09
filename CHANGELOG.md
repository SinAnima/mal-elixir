# Changelog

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
