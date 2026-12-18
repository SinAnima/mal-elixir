# MAL

[![CI](https://github.com/SinAnima/mal-elixir/actions/workflows/ci.yml/badge.svg)](https://github.com/SinAnima/mal-elixir/actions/workflows/ci.yml)
[![Hex.pm](https://img.shields.io/hexpm/v/mal.svg)](https://hex.pm/packages/mal)
[![Hex Docs](https://img.shields.io/badge/documentation-6e4a7e)](https://hexdocs.pm/mal)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/SinAnima/mal-elixir/blob/main/LICENSE)

<p align="center">
  <img src="docs/images/mal.jpeg" alt="A raccoon beekeeper reaching for a hive while bees spell MAL" width="360">
</p>

Parser, instance models, logical attack graphs, seeded Monte Carlo, and pytm threat findings for a documented subset of the [Meta Attack Language](https://mal-lang.org). Version 0.5.0 reads a language, including coreLang 1.0.0 and its `.mar` archive, loads a model, computes which steps are reachable, records which steps are viable, estimates compromise and time-to-compromise, and reports architectural findings. The sampling walk-through is [Probabilistic simulation](docs/guides/simulation.md).

This repository is independent of the mal-lang organization. It is not an official mal-lang or Foreseeti release.

## What is MAL

MAL describes kinds of assets and how attacks on those kinds relate. A `.mal` file is that description. `Machine` and `Credentials` are types. `compromise` is an attack step on the type `Machine`. An association says a machine may store credentials. It does not say that any particular machine exists.

An instance model names particular assets and the associations between them. An attack graph is the concrete steps that follow from a language and a model. The split is written out in [A language, a model, and an attack graph](https://hexdocs.pm/mal/language-model-attack-graph.html).

## What's in this release

Version 0.5.0 adds seeded Monte Carlo. `MAL.Simulation.estimate/2` draws each attack step once per trial and reports compromise probability, a censored time, quantiles, and a Wilson interval. `MAL.Simulation.compare/3` repeats those trials under defense overrides. The only policy is `:parallel`. `MAL.AttackGraph.generate/3` does not sample. The walk-through is [Probabilistic simulation](https://hexdocs.pm/mal/simulation.html).

The same release loads coreLang 1.0.0: `include`, `extends`, defenses, existence steps, `let`, info strings, tags, CIA text, and reaches that go past one hop. `MAL.Language.load/1` reads `.mal` text and a mal-langspec 1.0.0 `.mar` archive. `MAL.Model.load/1` reads the mal-toolbox YAML or JSON shape, and a missing attackers object is an empty list. `MAL.AttackGraph.generate/3` grounds one node per instance step and returns the structural edges, the conjunction groups, the steps reachable from the attackers, and the viability pass. `MAL.ThreatModel` loads a pytm architecture and `MAL.Threat.evaluate/2` reports findings from the v1.4.1 catalog. A finding is not an attack step. DynaMAL and detectors are still errors. The list is in [Compatibility](https://hexdocs.pm/mal/compatibility.html). The coreLang walk-through is [Using coreLang](https://hexdocs.pm/mal/corelang.html).

`use MAL.Language` and `use MAL.Model` build the same structs from Elixir. Consumers who want the parenthesis-free macros add `import_deps: [:mal]` to their formatter.

The parser is NimbleParsec, compiled into the library. `ex_datalog` evaluates reachability. There is no runtime dependency on Python or Java.

The notes for this version are in the [Changelog](https://hexdocs.pm/mal/changelog.html). Pins and licenses are in [Upstream](https://hexdocs.pm/mal/upstream.html).

## Quick start

```elixir
def deps do
  [
    {:mal, "~> 0.5.0"}
  ]
end
```

```elixir
defmodule StorageLanguage do
  use MAL.Language

  define id: "storage", version: "1.0.0"

  category "System" do
    asset "Machine" do
      step "connect", :or, reaches: ["compromise"]
      step "compromise", :or, reaches: ["storesCreds.access"]
    end

    asset "Credentials" do
      step "access", :or
    end
  end

  association "Storage",
    {"Machine", "storedOn", {0, 1}},
    {"Credentials", "storesCreds", :star}
end

language = StorageLanguage.language()
MAL.Language.fetch_define(language, "id")
```

`{:ok, "storage"}` is the effective `#id`. The same language as source text is the subject of [Declaring a language](https://hexdocs.pm/mal/declaring-a-language.html). The rules for reaches, cardinalities, and rejected syntax are in [Declaring a MAL language](https://hexdocs.pm/mal/language.html).

## Roadmap

Version 0.5.0 is Stage 05: seeded Monte Carlo over the attack graph, policy `:parallel`, and a paired defense comparison. The simulator's tick attacker stays unsupported. Deferred syntax, and the deviations from mal-toolbox 2.11.0 and pytm 1.4.1, stay listed in [Compatibility](https://hexdocs.pm/mal/compatibility.html). The walk-through is [Probabilistic simulation](https://hexdocs.pm/mal/simulation.html).

- **0.2.0 — Instance models and logical analysis.** Constructors and `use MAL.Model` build an instance model. Attack-step reachability is compiled to ex_datalog. The graph is emitted as Mermaid. ex_datalog is the inference engine for this stage.
- **0.3.0 — pytm-compatible threat modeling.** Architectural findings are reported separately from MAL reachability. The stage adds Mermaid data-flow and sequence diagrams, and a Markdown report.
- **0.4.0 — MAL interoperability and coreLang.** An unmodified coreLang release loads. Selected scenarios match the pinned toolchain on the language, the associations, the attack graph, and reachability.
- **0.5.0 — Probabilistic analysis and simulation.** Time-to-compromise and Monte Carlo follow the pinned MAL simulator.
- **0.6.0 — Navigator adapter.** An adapter outside this package maps a Navigator model into the analysis and writes findings back. Navigator stays a downstream consumer.

Stage 00, the reference baseline, recorded the pins, fixtures, and compatibility evidence this release is built on.

## Contributing

Development pins Elixir 1.20.2, OTP 28, and Python 3.12.9 in `.tool-versions`. `mix.exs` allows Elixir `~> 1.17`. GitHub Actions runs that range on Linux: Elixir 1.20 / OTP 28, 1.19 / OTP 28, 1.18 / OTP 27, and 1.17 / OTP 26.

```shell
mix ci
```

`mix ci` compiles with warnings as errors, checks the format, runs Credo and Doctor, tests with coverage, and builds the docs. `mix test` does not start Python or Java. Refreshing the checked-in compiler fixtures is described in [Running the reference tooling](https://hexdocs.pm/mal/reference-tooling.html).

A tag `vX.Y.Z` whose version matches `mix.exs` runs the same matrix and then publishes to Hex from `SinAnima/mal-elixir`. Publishing needs the `HEX_API_KEY` secret.

The license is Apache-2.0. Third-party attribution is in the NOTICE file.
