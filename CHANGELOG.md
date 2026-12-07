# Changelog

## 0.1.0 (unreleased)

Parses and validates the MAL subset in `docs/COMPATIBILITY.md`. A language
is defines, categories, assets, OR and AND steps, reaches, and
associations. Names stay binaries. `MAL.Language.load/1` returns
`{:ok, language}` or `{:error, errors}` with 1-based spans. Deferred
syntax is an error, so the checked-in exampleLang file does not load.
`use MAL.Language` builds the same structure from Elixir.

The parser is NimbleParsec, a compile-time dependency. Tests compare
`association_lang` with mal-toolbox 2.11.0 JSON and compare a derived
exampleLang subset with the steps that remain after the defense and
the time-to-compromise annotation are removed. The docs add a Livebook
that declares the same small language from Elixir and from source text.

## 0.0.1 (unreleased)

Reference baseline. Adds the unpublished Mix package `:mal` and records
pinned upstream revisions, licenses, and one compiler fixture. This
version does not parse MAL or run analysis.
