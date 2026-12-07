# Running the reference tooling

Python and Java are development oracles. The Mix package does not require them, and `mix test` does not start them.

The current compiler is mal-toolbox 2.11.0, which parses with tree-sitter-mal 1.3.1. The legacy `malc` 0.2.0 compiler was not run: its published builds are Linux packages, and Maven is not installed in this environment.

## Fetch pins

From the repository root, with network access:

```shell
./script/fetch-upstream.sh
```

The script clones the commits listed in `../UPSTREAM.md` into `upstream/` and checks that each `HEAD` matches the pin. `upstream/` is gitignored. Re-running the script fetches the same SHAs. It does not move the pins forward.

## Compile the exampleLang fixture

Python 3.12 is enough. The script creates `.cache/mal-toolbox-venv` if `maltoolbox` is not already installed there and installs the checked-out mal-toolbox. That install pulls `tree-sitter-mal` 1.3.1 from PyPI, which is the same commit as the grammar pin.

```shell
./script/generate-fixtures.sh
```

The script copies `upstream/exampleLang/src/main/mal/exampleLang.mal` to `test/fixtures/upstream/exampleLang/exampleLang.mal` and writes `exampleLang.yml`, `exampleLang.json`, and `PROVENANCE.md`. It also copies `association_lang.mal`, `attackstep_inherit.mal`, and `attackstep_override.mal` from mal-toolbox `tests/testdata/` and compiles `association_lang` to YAML and JSON. Commit the fixture files together if you regenerate them. `mix test` fails when the checked hashes diverge.

Equivalent command, once the venv exists:

```shell
.cache/mal-toolbox-venv/bin/maltoolbox compile \
  test/fixtures/upstream/exampleLang/exampleLang.mal \
  test/fixtures/upstream/exampleLang/exampleLang.yml
```

The output extension must be `.yml`, `.yaml`, `.json`, or `.mar`. A file without one of those extensions raises `TypeError: Unknown file extension`.

## Other compiles already recorded

These were run with the same venv on 2026-12-07. Their YAML was not kept.

```shell
.cache/mal-toolbox-venv/bin/maltoolbox compile \
  upstream/mal-toolbox/tests/testdata/association_lang.mal /tmp/association_lang.yml

.cache/mal-toolbox-venv/bin/maltoolbox compile \
  upstream/coreLang/src/main/mal/main.mal /tmp/corelang.yml
```

`association_lang.mal` is the Stage 01 acceptance language. Its compiler output is checked in beside the source. `main.mal` is the coreLang `v1.0.0` entry point. Compiling `coreLang.mal` by itself fails because that fragment has no `#id` define.

## What this does not do

The scripts do not publish a Hex package, open an upstream pull request, or vendor the cloned repositories. mal-simulator 3.3.1 is pinned for later simulation work and is not invoked here. pytm and Navigator are inventoried only.
