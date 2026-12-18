# Upstream pins

Read this file before implementing a stage. Revisions below were fetched on 2026-12-07 and checked out by `script/fetch-upstream.sh`. Do not upgrade them automatically. This project is not an official release of any upstream listed here.

On 2026-12-07 both `mal` and `mal_lang` returned HTTP 404 from `https://hex.pm/api/packages/`. The published package name is `mal`. Versions 0.1.0 through 0.4.0 are on Hex. This tree is 0.5.0. `mal_lang` is not a package.

## Current compiler

### mal-toolbox

- Owner: mal-lang
- Purpose: current MAL compiler, language graph, and attack-graph construction. Development oracle for compilation.
- URL: https://github.com/mal-lang/mal-toolbox
- Tag: `2.11.0` (published 2026-09-21)
- SHA: `ed7206e4c3c2322913a9479546755d93f8a7f06d`
- Date: 2026-09-21
- License: Apache-2.0, as declared in `pyproject.toml`. The `LICENSE` appendix still contains the unfilled Apache sample copyright line. Authors are in `AUTHORS`.
- Release versus HEAD: the tag and `main` were the same commit.
- Test source: `tests/language/test_compiler.py`, `tests/language/test_languagegraph.py`, and `tests/testdata/*.mal`. The checked-in oracles are `test/fixtures/upstream/exampleLang/` and `test/fixtures/upstream/mal-toolbox/association_lang.*`.
- Runtime: Python `>=3.10`. Used only by `script/generate-fixtures.sh`. Not a dependency of the Mix package.
- Installed oracle versions: mal-toolbox 2.11.0, tree-sitter-mal 1.3.1, tree-sitter 0.25.2, PyYAML 6.0.4. `antlr4-python3-runtime` 4.13.2 is still a declared dependency after the tree-sitter switch.

`maltoolbox compile <lang> <output.yml>` loads a `.mal` file, or a legacy `.mar` archive, and writes `LanguageGraph.save_to_file`. The in-toolbox ANTLR compiler was removed in pull request 197, merged 2025-12-22 as `97c48a7ff577fdb616b75db87267b62ec581de1d`. Parsing is now `tree-sitter-mal`.

### tree-sitter-mal

- Owner: mal-lang
- Purpose: grammar for the current compiler.
- URL: https://github.com/mal-lang/tree-sitter-mal
- Tag: `v1.3.1` (published 2026-10-02)
- SHA: `54464d15d7a7e25af69f88e1ce26e96c56bef812`
- Date: 2026-10-02
- License: MIT in `package.json` and the header of `grammar.js`. The repository has no `LICENSE` file, and the GitHub license API returned 404.
- Release versus HEAD: the tag and `main` were the same commit.
- Constraint: mal-toolbox 2.11.0 requires `tree-sitter-mal>=1.3.0,<2.0.0` and `tree-sitter>=0.23.1,<0.26.0`. The oracle installed 1.3.1, which satisfies that range. Pin the grammar commit above together with the toolbox commit.
- Test source: `grammar.js`. The toolbox compiler tests are the semantic check.

## Specification

### mal-specification

- Owner: mal-lang
- Purpose: official MAL description. The repository README points at the GitHub wiki. The wiki is not stored in the git tree.
- URL: https://github.com/mal-lang/mal-specification
- Wiki: https://github.com/mal-lang/mal-specification/wiki/MAL-Syntax
- Tag: none
- SHA: `9193e3c5ecccea225ed2b93adbaf0be53102f3ce`
- Date: 2026-03-12 (`Rename project from mal-documentation to mal-specification`)
- License: no license file in the commit. The GitHub license API returned 404.
- Release versus HEAD: no release. `master` was this commit.
- What was read: the live wiki page `MAL-Syntax`, fetched 2026-12-07. That page is not frozen by the git SHA. It documents defines, include, category, asset, extends, abstract, info strings, let, associations, OR/AND, TTC, defenses, `E` / `!E`, `<-`, set operators, collect, and transitive steps. It does not mention DynaMAL `action` / `effect`, `A>` / `R>`, or detectors. Those constructs are in tree-sitter-mal 1.3.1. The disagreement is recorded in `COMPATIBILITY.md`. It is not resolved here.

### mal-langspec

- Owner: mal-lang
- Purpose: older Java library for creating MAL languages. Not the current specification.
- URL: https://github.com/mal-lang/mal-langspec
- Tag: none on the pinned commit
- SHA: `526b707a1ad8abf89ac08ecc6e34efa6a773a555`
- Date: 2022-02-22 (`Next snapshot`)
- License: Apache-2.0. Copyright 2020-2022 Foreseeti AB, from the repository README.
- Release versus HEAD: this commit was `master`.

## Legacy compiler

These repositories are frozen. They were not executed. Maven is not installed here, and the malc release artifacts are Linux packages.

### malc

- Owner: mal-lang
- Purpose: Java/Graal command-line compiler. Historical producer of `.mar` archives.
- URL: https://github.com/mal-lang/malc
- Tag: `release/0.2.0` (published 2022-04-11)
- SHA: `290b1c4b8cbae37361b2afbb61155fa987243269`
- Date: 2022-04-11 (`Release 0.2.0`)
- License: Apache-2.0
- Release versus HEAD: `master` is `620923e3e31c912cc0de53b288556c859241dae2` (2022-04-11, `Next snapshot`), one commit after the release. The pin is the release, not `master`.
- Test source: none in this wrapper repository. Parser fixtures live in malcompiler.

### malcompiler

- Owner: mal-lang
- Purpose: Java compiler implementation and its parser, analyzer, and generator tests. Legacy grammar evidence.
- URL: https://github.com/mal-lang/malcompiler
- Tag: none
- SHA: `b8bf5e803470974b2815862a64b300a18e0dde8b`
- Date: 2022-04-11 (`multi-line strings`)
- License: Apache-2.0
- Release versus HEAD: this commit was `master`.
- Test source: `malcompiler-test/src/test/resources/parser/` and `malcompiler-test/src/test/java/org/mal_lang/compiler/test/lib/`.

### mal-lib

- Owner: mal-lang
- Purpose: companion Java library from the same frozen line.
- URL: https://github.com/mal-lang/mal-lib
- SHA: `5beb3472a2bfb796a47a0ced4c7b40c86f296cd6`
- Date: 2022-04-11 (`Next snapshot`)
- License: Apache-2.0
- Release versus HEAD: this commit was `master`.

## Languages

### exampleLang

- Owner: mal-lang
- Purpose: official minimal MAL language. Source of the Stage 00 compiler fixture.
- URL: https://github.com/mal-lang/exampleLang
- Tag: none on this commit. Language defines `#version: "2.0.0"`.
- SHA: `3c773b42af67b39c6962245bb05e46ccb5e8b153`
- Date: 2026-02-27 (`Add defense steps into exampleLang`)
- License: Apache-2.0 in `LICENSE` and `NOTICE`. Copyright 2020-2022 Foreseeti AB. The GitHub license API reported `NOASSERTION`; the file is the authority. Icon files named in `NOTICE` are CC BY 3.0 and are not checked in here.
- Release versus HEAD: no newer commit. `master` was this SHA. The commit message says compiling with the old toolchain is deprecated.
- Test source: `src/main/mal/exampleLang.mal`, copied to `test/fixtures/upstream/exampleLang/exampleLang.mal`.
- Still contains a Maven `pom.xml` from the malc era. The README tells developers to use mal-toolbox.

### coreLang

- Owner: mal-lang
- Purpose: IT-domain language used by later compatibility work. Not part of the Stage 01 subset.
- URL: https://github.com/mal-lang/coreLang
- Release tag: `v1.0.0` (GitHub release published 2024-02-20)
- Release SHA: `3d783d28784c628b1d0a11f2416e556db5123bc8`
- Release commit date: 2023-06-16 (`Merge branch 'master' into release_candidates`)
- Later `master`: `63df37bc8105945e3e5d024d3871052613d8f4a6` (2024-10-30). Not checked out. Do not treat `master` as the release.
- License: Apache-2.0 in the header of `src/main/mal/main.mal` (Copyright 2019-2022 coreLang contributors). The GitHub license API reported `NOASSERTION`.
- Test source: `src/main/mal/main.mal`, which includes `coreLang.mal`. Compiling `main.mal` with mal-toolbox 2.11.0 exited 0 and wrote 14,956 lines of YAML. That output is not checked in. Compiling `coreLang.mal` alone failed with `Missing required define '#id: ""'`.

## Simulator

### mal-simulator

- Owner: mal-lang
- Purpose: later-stage oracle for attack simulation and TTC. Not executed in Stage 00.
- URL: https://github.com/mal-lang/mal-simulator
- Tag: `3.3.1` (published 2026-11-19; commit date 2026-11-18)
- SHA: `e416f83da2bfa9a34a3344672ac121193f6a71f7`
- License: Apache-2.0
- Release versus HEAD: the tag and `main` were the same commit.
- Test source: the repository's own tests. Version 0.5.0 samples through `script/sample_simulation_fixtures.py`. The command and the fixture hashes are in `test/fixtures/upstream/mal-simulator/PROVENANCE.md`. The script adds this checkout to `sys.path` and does not install mal-simulator.

## pytm

- Owner: OWASP
- Purpose: architectural threat catalog and condition language. Version 0.3.0 vendors `threats.json` and evaluates it. The catalog copy, its sha256, and the MIT plus CAPEC notice are in `test/fixtures/upstream/pytm/PROVENANCE.md` and `NOTICE`.
- URL: https://github.com/OWASP/pytm
- Tag: `v1.4.1` (commit date 2026-11-01, message `Prepare release 1.4.1`)
- SHA: `5c0ecddb0c17686f9efc8dd1fa4211e4461fe2fe`
- License: MIT in `LICENSE`, copyright 2018 Main Project Contributors, plus the CAPEC license reproduced in that same file. The GitHub license API reported `NOASSERTION`.
- Release versus HEAD: `master` was `35a9f9f607369dadb35437abe3c24e8e37162e29` (2026-11-24, `fix: let --describe show Assumption`). The pin is the release.
- Other repository: `izar/pytm` at `9b2d49221b36f8faa36a6165b2fdcf7c5805d324` (2026-11-18) is a different commit and is not a pin.
- Test source: `tests/test_*.py`, example `tm.py`, catalog `pytm/threatlib/threats.json` (114 `SID` entries).

## ex_datalog

- Owner: AnimaLogica
- Purpose: Datalog engine. Version 0.2.0 depends on Hex `ex_datalog` 0.6.0. Provenance keeps every derivation, its grounded body, and a cycle node that is not a proof. `thanos/ex_datalog` redirects to this repository.
- URL: https://github.com/AnimaLogica/ex_datalog
- Hex: `ex_datalog` 0.6.0, published 2026-12-08
- Tag: `v0.6.0`
- SHA: `729d95e2b7771b36b80f9ef22238f032bf820584`
- Date: 2026-12-08
- License: MIT
- Release versus HEAD: the tag, `main`, and the Hex release are this commit. The previous pin, Hex 0.5.0, is `cb6c48c34ec601575458df8716b2764b9b265431`.
- Elixir requirement in that release: `~> 1.17`
- Test source: `test/ex_datalog/provenance_test.exs`, `test/ex_datalog/explain_test.exs`, and `test/integration/engine_test.exs` (`describe "end-to-end: provenance and explain"`).

## Navigator

- Owner: canada-ca
- Purpose: downstream threat-modeling application. Interface inventory only. No dependency from MAL.
- URL: https://github.com/canada-ca/navigator
- Tag: none. The releases API returned an empty list.
- SHA: `e79eadf540ed08b8efdf8926b44e2c49a181d505`
- Date: 2026-11-24 (`Update OTP version in Dockerfile`)
- License: MIT. Copyright 2024 Max Neuvians, from `LICENSE`.
- Release versus HEAD: `main` was this commit. There is no release to prefer.
- Lineage: `maxneuvians/valentine` is retired. Its README points at `canada-ca/valentine`, and that repository's API identity is `canada-ca/navigator`. Last valentine commit inspected: `11491bd7199b` (2025-02-05, `Update README.md`).
- Test source: `valentine/test/valentine/composer/` and `valentine/lib/valentine/composer/`. Schemas live under the `Valentine` application inside the Navigator repository.
