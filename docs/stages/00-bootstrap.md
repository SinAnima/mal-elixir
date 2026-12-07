# Stage 00 notes

Date: 2026-12-07. No package was published, tagged, or pushed.

## Toolchain

`.tool-versions` selects Elixir `1.20.2-otp-28`, Erlang `28.3.1`, and Python `3.12.9`. Those interpreters are installed. The parent directory's Erlang 29 pin is not.

Hex API:

```text
curl -sS -o /dev/null -w '%{http_code}' https://hex.pm/api/packages/mal
curl -sS -o /dev/null -w '%{http_code}' https://hex.pm/api/packages/mal_lang
```

Both returned `404`.

`./script/fetch-upstream.sh` checked out every pin in `../UPSTREAM.md`. Each printed `HEAD` matched the script.

## Compiler oracle

Python 3.12.9. Virtualenv `.cache/mal-toolbox-venv`.

```text
.cache/mal-toolbox-venv/bin/pip install ./upstream/mal-toolbox
```

Resolved mal-toolbox 2.11.0, tree-sitter-mal 1.3.1, tree-sitter 0.25.2.

Two compiles of `upstream/exampleLang/src/main/mal/exampleLang.mal` to temporary `.yml` files were byte-identical (`cmp`). `./script/generate-fixtures.sh` then wrote the checked-in copy.

SHA-256:

- `exampleLang.mal` `e855c48df29fff07e38b8b5a8bdf22a6f04f3033e0289f1566c3290bc2e67def`
- `exampleLang.yml` `46f896655d28c331c84eb67797b498be30a26f4ca50d507b553ecaf41bf176f9`

The copied MAL file matches the upstream file (`cmp`).

Further compiles with the same binary, output discarded:

| Input | Result |
| --- | --- |
| `tests/testdata/association_lang.mal` | exit 0, 447 lines |
| `tests/testdata/attackstep_inherit.mal` | exit 0, 139 lines |
| `tests/testdata/attackstep_override.mal` | exit 0, 506 lines |
| coreLang `v1.0.0` `src/main/mal/main.mal` | exit 0, 14,956 lines |
| coreLang `src/main/mal/coreLang.mal` | `malAnalyzerException: Missing required define '#id: ""'` |

Negative inputs, via `MalCompiler().compile` in the venv:

Valid control (`asset Valid_Asset`) compiled.

Illegal name `asset-name` raised `TypeError: 'NoneType' object is not subscriptable`.

Missing step:

```text
#id: "test-lang"
#version: "0.0.0"
category TestCategory {
    asset asset {
        | step1 -> nonExistingStep
    }
}
```

`malAnalyzerException: Attack step 'nonExistingStep' not defined for asset 'asset'`.

Duplicate asset:

```text
#id: "test-lang"
#version: "0.0.0"
category Dup {
    asset A { | s }
    asset A { | t }
}
```

`malAnalyzerException: Asset 'A' previously defined at 4`.

`malc` was not built. `mvn` is absent, and the 0.2.0 release assets are Linux packages. JDK 15 is present and was not used.

mal-simulator was not run.

## Decisions

- The Stage 00 oracle compiler is mal-toolbox with tree-sitter-mal, not malc.
- exampleLang is the checked-in fixture because it is the official minimal language and its license header is Apache-2.0, Foreseeti AB.
- The Stage 01 acceptance language is `association_lang.mal`, which stays inside the subset. exampleLang's `Credentials` defense and `[HardAndCertain]` are deferred, so the full YAML is not a Stage 01 gold file.
- ex_datalog 0.5.0 is pinned and not added to `mix.exs`. The four proof scenarios are documented as gaps, not tests.
- pytm `v1.4.1` and Navigator `e79eadf5` are inventory pins only.

## Gate

Runtime selected by `.tool-versions`: Elixir 1.20.2 (compiled with Erlang/OTP 28), asdf Erlang 28.3.1. `erlang:system_info(system_version)` printed `Erlang/OTP 28 [erts-16.2]`.

```text
mix format --check-formatted
mix compile --warnings-as-errors
mix test
mix docs
```

`mix test` ran 2 tests, 0 failures. `mix docs` wrote `doc/index.html` and printed no warnings. `doc/` is gitignored.
