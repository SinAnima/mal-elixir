# MAL

[![CI](https://github.com/SinAnima/mal-elixir/actions/workflows/ci.yml/badge.svg)](https://github.com/SinAnima/mal-elixir/actions/workflows/ci.yml)
[![Hex.pm](https://img.shields.io/hexpm/v/mal.svg)](https://hex.pm/packages/mal)
[![Hex Docs](https://img.shields.io/badge/documentation-6e4a7e)](https://hexdocs.pm/mal)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/SinAnima/mal-elixir/blob/main/LICENSE)

Parser and validator for a documented subset of the [Meta Attack Language](https://mal-lang.org). Version 0.1.0 reads a language and checks it. It does not build instance models or attack graphs.

This repository is independent of the mal-lang organization. It is not an official mal-lang or Foreseeti release.

## What is MAL

MAL describes kinds of assets and how attacks on those kinds relate. A `.mal` file is that description. `Machine` and `Credentials` are types. `compromise` is an attack step on the type `Machine`. An association says a machine may store credentials. It does not say that any particular machine exists.

An instance model names particular assets and the associations between them. An attack graph is the concrete steps that follow from a language and a model. Those two artifacts are outside this library. The split is written out in [A language, a model, and an attack graph](docs/articles/language-model-attack-graph.md).

## What's in this release

Version 0.1.0 loads defines, categories, assets, OR and AND attack steps, `->` reaches, and associations. Names stay binaries. `MAL.Language.load/1`, `load_string/2`, and `validate/1` return `{:ok, language}` or `{:error, errors}` with 1-based spans. A missing file is construct `"file"`. A source over `:max_bytes` (default 10 MiB) is construct `"limit"`. An invalid name is construct `"name"`. String values keep the characters between the quotes, including backslashes. `use MAL.Language` builds the same structure from Elixir. Consumers who want the parenthesis-free macros add `import_deps: [:mal]` to their formatter.

Deferred syntax is an error. That includes `include`, `extends`, defenses, time-to-compromise annotations, and the rest of the list in [Compatibility](docs/COMPATIBILITY.md). The checked-in exampleLang file does not load, because it contains a defense and a time-to-compromise annotation.

The parser is NimbleParsec, compiled into the library. Applications do not depend on it at runtime. There is no runtime dependency on Python or Java.

The notes for this version are in the [Changelog](CHANGELOG.md). Pins and licenses are in [Upstream](docs/UPSTREAM.md).

## Quick start

```elixir
def deps do
  [
    {:mal, "~> 0.1.0"}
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

`{:ok, "storage"}` is the effective `#id`. The same language as source text is the subject of [Declaring a language](docs/examples/declaring-a-language.livemd). The rules for reaches, cardinalities, and rejected syntax are in [Declaring a MAL language](docs/guides/language.md).

## Roadmap

Version 0.1.0 is Stage 01: parse and validate the documented MAL subset. Deferred syntax, and the deviations from mal-toolbox 2.11.0, stay listed in [Compatibility](docs/COMPATIBILITY.md).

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

`mix ci` compiles with warnings as errors, checks the format, runs Credo and Doctor, tests with coverage, and builds the docs. `mix test` does not start Python or Java. Refreshing the checked-in compiler fixtures is described in [Running the reference tooling](docs/guides/reference-tooling.md).

A tag `vX.Y.Z` whose version matches `mix.exs` runs the same matrix and then publishes to Hex from `SinAnima/mal-elixir`. Publishing needs the `HEX_API_KEY` secret.

The license is Apache-2.0. Third-party attribution is in the NOTICE file.
