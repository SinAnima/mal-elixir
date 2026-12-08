# Stage 01 notes

Date: 2026-12-07. Version 0.1.0. No package was published, tagged, or pushed.

## Parser

NimbleParsec 1.4 parses the subset. It is `runtime: false`. The plan named a recursive-descent parser and no new dependency. NimbleParsec was already in `mix.lock` because ExDoc's makeup highlighter depends on it. The generated parser is private. Applications call `MAL.Language.load_string/2` and `MAL.Language.validate/1`. Consumers still compile NimbleParsec. The parser was not pre-generated into a plain `.ex` file.

A syntax error uses the furthest offset recorded while a choice was attempted, because NimbleParsec otherwise reports `expected end of string` at the start of the enclosing declaration. Spans are 1-based. A macro span has `column: nil`.

`{:ok, language}` is returned only when the file is in the subset and validation passes. exampleLang returns errors for `# encrypted` (line 51, construct `defense`) and `[HardAndCertain]` (line 45, construct `ttc`). Files that already have a parse error are not semantically validated.

## Messages

The duplicate-asset snippet, first `asset` on line 4:

```text
#id: "test-lang"
#version: "0.0.0"
category Dup {
    asset A { | s }
    asset A { | s }
}
```

This library: `Asset 'A' previously defined at 4`.

mal-toolbox 2.11.0 on those bytes: `Asset 'A' previously defined at 3`. The stage 00 note that says `at 4` used a Python string with a leading newline, which moves the asset to row 4. The Elixir message follows the 1-based line of the snippet as written. The 0-based row was printed by `MalCompiler().compile` on those bytes through `.cache/mal-toolbox-venv/bin/python`.

A missing right asset keeps the compiler's first sentence and adds the asset that is actually missing: `Right asset 'A' is not defined. The missing asset is 'Missing'.`

## Oracle snippets

Run with `.cache/mal-toolbox-venv/bin/maltoolbox compile` on 2026-12-07, mal-toolbox 2.11.0.

- Near role. Source: `asset A { | s -> a.s }` and `A [a] * <-- L --> * [b] B`. Exit 1. No JSON. `LookupError: Failed to find field a on asset A!` This library rejects the reach.
- `asset 123 { | s }`. Exit 0. This library loads it.
- `| action` and `| effect`. Exit 1. `MalCompilerError: expected text for name, found empty`. This library reports `expected identifier`.

`multiplicity_lang.mal` fails while parsing the `A>` expression, so the construct is `syntax` rather than `causal`. `assocChainLang.mal` fails with `collect`.

## Gate

`mix ci` on 2026-12-08 passed: compile with warnings as errors, format, Credo strict with no issues, Doctor at 100% doc, spec, and moduledoc coverage, 115 tests (76 doctests) with 96.03% coverage after ignoring the test-support modules, and docs with warnings as errors. Module coverage: DSL 88.57%, Language 96.58%, Parser 96.97%, Validator 98.47%.

`mix hex.build` lists `docs/articles`, `docs/guides`, `docs/examples`, `docs/COMPATIBILITY.md`, and `docs/UPSTREAM.md`. It does not list `docs/stages` or `docs/inventory`.

## Open items

Association endpoints still share the association span. Tag, CIA, and detector errors still use the position after the construct. `multiplicity_lang.mal` is not reported as `causal`.

## Stage 02

Needs an instance model and an attack graph. The deferred constructs in `docs/COMPATIBILITY.md` stay unsupported until a later stage takes them. ex_datalog is not a dependency.
