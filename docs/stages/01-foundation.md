# Stage 01 notes

Date: 2026-12-07. Version 0.1.0. No package was published, tagged, or pushed.

## Parser

The language parser is NimbleParsec 1.4, declared `runtime: false`. Generated parsers are private. `MAL.Language.Parser.parse/2` is the public wrapper. Spans are 1-based because that is the line an editor shows. mal-toolbox prints tree-sitter's 0-based row.

`{:ok, language}` is returned only when the file is in the subset and validation passes. exampleLang returns errors for `# encrypted` (line 51, construct `defense`) and `[HardAndCertain]` (line 45, construct `ttc`).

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

mal-toolbox 2.11.0 on those bytes: `Asset 'A' previously defined at 3`. The stage 00 note that says `at 4` used a Python string with a leading newline, which moves the asset to row 4. The Elixir message follows the 1-based line of the snippet as written.

Other compiler strings copied as observed:

- `Attack step 'nonExistingStep' not defined for asset 'asset'`
- `Missing required define '#id: ""'` and `Missing required define '#version: ""'`
- `Right asset 'A' is not defined` when the missing asset is the right endpoint and the left asset is `A`. That interpolation is the analyzer bug in `mal_analyzer.py`.

Illegal names `asset-name`, `asset.name`, `asset name`, and `asset$` are syntax errors. The compiler raises `TypeError`. `Valid_Asset` loads.

`#version` uses `~r/^\d+\.\d+\.\d+/`, the same unanchored match as Python `re.match`. `1.2.3-rc` loads. `1` does not.

## Oracles

`association_lang` JSON and YAML are checked in. `MAL.Language.project/1` matches the JSON steps, reaches, and cardinalities. `test/fixtures/derived/example_subset.mal` drops the defense and the TTC annotation from exampleLang, keeps the Foreseeti header, and says it is derived. Every remaining step's type and children match `exampleLang.json`. The compiler file still has `encrypted`.

`use MAL.Language` for the association file and for the derived file normalizes equal to the parsed source.

## Gate

`mix ci` is the check: compile with warnings as errors, format, Credo strict, Doctor, tests with coverage, docs with warnings as errors.
