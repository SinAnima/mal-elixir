# Compatibility

Version 0.1.0 parses and validates the subset below. `verified` means a test loads the feature and, where a compiler projection exists, matches mal-toolbox 2.11.0. `unsupported` means a file that contains the construct fails to load. The parser does not drop the construct or treat it as an OR step. Evidence is from the pins in `UPSTREAM.md`, read and, where noted, executed on 2026-12-07.

The full exampleLang file contains a defense and a time-to-compromise annotation, so `MAL.Language.load/1` returns `{:error, errors}` for it. Matching `exampleLang.yml` as a whole is not an acceptance test. The derived file `test/fixtures/derived/example_subset.mal` removes those two constructs and is compared with the compiler steps that remain.

## Stage 01 subset

Acceptance file: `test/fixtures/upstream/mal-toolbox/association_lang.mal`, copied from mal-toolbox `ed7206e4c3c2322913a9479546755d93f8a7f06d`. It has defines, one category, assets, OR steps, `->` reaches, associations, and `*` multiplicities. It has no `extends`, defense, TTC, `let`, or `include`. The checked-in compiler JSON and YAML were produced by `maltoolbox compile`. The test `association_lang matches the compiler projection` compares steps, reaches, and cardinalities.

A second positive case is `test/fixtures/derived/example_subset.mal`: category `System`, assets `Machine`, `Credentials`, and `Network`, the AND step `authCompromise`, local reaches, `role.step` hops, and the `0..1` end of `Storage`. The defense `# encrypted` and `[HardAndCertain]` are not in that file. `the derived subset agrees with the exampleLang compiler on shared steps` checks the overlap. The compiler output still has the `encrypted` step; the derived language does not.

| Feature | Upstream reference | Local test | Status | Evidence |
| --- | --- | --- | --- | --- |
| `#id` and `#version` defines | exampleLang lines 17-18; association_lang lines 2-3; wiki "define" | `association_lang matches the compiler projection` | verified | Both files compiled with mal-toolbox 2.11.0 |
| Block comment and `//` comment | exampleLang lines 1-15; association_lang line 1 | `comments and string escapes round-trip` | verified | Present in sources the compiler accepted |
| `category` and `asset` | association_lang; wiki "category", "asset" | `association_lang matches the compiler projection` | verified | association_lang compile exited 0 |
| OR step and reaches `->` | association_lang `attackC`; exampleLang `Machine.connect` | `association_lang matches the compiler projection` | verified | Compiler JSON uses `type: or`. A local reach is `own_children` entry `[null]` |
| AND step `&` | exampleLang `Machine.authCompromise` | `the derived subset agrees with the exampleLang compiler on shared steps` | verified | Compiler JSON uses `type: and` for that step |
| Association, roles, multiplicity `*` and `0..1` | association_lang associations; exampleLang `Communication`, `Storage`, `Access` | both projection tests, plus `exact and unbounded cardinalities stay distinct` | verified | `*` is min 0 and max nil. `0..1` is min 0 and max 1. `1` is min 1 and max 1. `1..*` is min 1 and max nil |
| Reject an unresolved attack step | `tests/language/test_compiler.py` `test_compiler_non_existing_step` | `required messages match the recorded compiler text` | verified | Message: `Attack step 'nonExistingStep' not defined for asset 'asset'` |
| Reject a duplicate asset | stage notes snippet | `required messages match the recorded compiler text` | verified | Message uses the 1-based line: `Asset 'A' previously defined at 4`. See deviations |
| Reject an illegal asset identifier | `test_compiler_illegal_asset_names` (`asset-name`, `asset.name`, `asset name`, `asset$`) | `illegal asset names are syntax errors with a location` | verified | Syntax error with file, line, and column. The compiler's `TypeError` is not reproduced |
| A later `#id` or `#version` replaces the earlier one | association_lang has one of each | `the later id and version definitions win` | verified | Both declarations stay in `defines/1` |
| Duplicate attack step | constructed and parsed duplicates | `constructor-built languages validate without spans` and `association endpoints, duplicate steps, and missing fields use the compiler text` | verified | `Attack step 's' previously defined` |
| Repeated non-id define | `#key` twice | `rejects empty id, a non-semver version, and a repeated define` | verified | `Define 'key' previously defined at line 3` |
| Field name collision | far role repeated, or equal to a step | `a repeated far field is rejected` and `a field that repeats an attack step is rejected` | verified | `Field A.b previously defined` and `Field s previously defined as an attack step` |
| Near-role reach | `A [a]` reaching `a.s` | `a near-role reach does not resolve to the same asset` | verified | mal-toolbox 2.11.0 `LookupError: Failed to find field a on asset A`. The reach is rejected |
| All-digit identifier | `asset 123` | `an all-digit asset name loads` | verified | `maltoolbox compile` exited 0 |
| Steps named `action` or `effect` | `| action` | `steps named action or effect are syntax errors` | verified | mal-toolbox raises `MalCompilerError: expected text for name, found empty` |
| `min` greater than `max` | `5..2` | `a cardinality with min greater than max is kept` | verified | mal-toolbox does not reject it |
| Raw string text | `#id: "a\\"b"` | `comments and raw string text are kept` | verified | mal-toolbox keeps the characters between the quotes, including the backslash |

Stage 01 is not full MAL compatibility. A parser that accepts the subset must report the deferred constructs below as unsupported when they appear, including when they appear in the checked-in exampleLang file.

## Deferred

| Feature | Where it actually appears | Status |
| --- | --- | --- |
| `include` and path resolution | coreLang `main.mal`; malcompiler `parser/include.mal` | unsupported. `deferred constructs are reported with file, line, and name` |
| `abstract` and `extends` | `test/fixtures/upstream/mal-toolbox/attackstep_inherit.mal`, `attackstep_override.mal` | unsupported. `inheritance fixtures fail on extends and append` |
| Override and append `+>` | the same two fixtures. Both compiled upstream (139 and 506 lines); that output is not kept | unsupported. Same test |
| `let` and `X()` substitution | wiki; malcompiler `parser/assets.mal` | unsupported. Deferred-construct test, construct `let` or `call` |
| Info strings (`user info`, `developer info`, `modeler info`) | malcompiler `parser/assets.mal`; wiki | unsupported. Construct `info` |
| Defense `#` | exampleLang `Credentials.encrypted`; compiler YAML `type: defense` | unsupported. `exampleLang fails on the defense and the time-to-compromise`, line 51 |
| TTC, including `[HardAndCertain]` and distribution calls | exampleLang `Credentials.crack`; `tests/testdata/prob_dists.mal`; wiki distribution list | unsupported. Same test, line 45, construct `ttc` |
| Existence `E` / `!E` and precondition `<-` | wiki MAL Symbols; tree-sitter `step_type` | unsupported. Constructs `existence` and `precondition` |
| Set operators, collect `.`, transitive `*`, type filter `[]` | wiki; `tests/testdata/transitive.mal`, `set_ops.mal` | unsupported. Constructs `set`, `collect`, `transitive`, `type_filter` |
| DynaMAL `action` / `effect`, `A>`, `R>`, `+A>`, `+R>` | `tests/testdata/actions_effects_lang.mal`, `tests/testdata/dynamal_test_langs/` | unsupported. Constructs `action`, `effect`, `causal`, `causal_append`, `causal_remove` |
| Detectors | `tests/testdata/detector_lang.mal`; `tests/language/test_detectors.py` | unsupported. Construct `detector` |
| Tags `@` and CIA `{C,I,A}` | tree-sitter `attack_step`; wiki coding standard | unsupported. Constructs `tag` and `cia` |
| `.mar` archives and instance JSON/YAML | mal-toolbox CLI still accepts `.mar`; `tests/testdata/*.yml` and `*.json` | unsupported. This library does not read them |

## Deviations from mal-toolbox 2.11.0

These are deliberate. The tests lock the Elixir behavior.

- Line numbers are 1-based. mal-toolbox prints tree-sitter's 0-based `start_point.row`. The duplicate-asset snippet in the stage notes, with the first `asset A` on line 4, is reported here as `Asset 'A' previously defined at 4`. The same bytes through `MalCompiler().compile` print `at 3`. The stage notes' `at 4` came from a Python string that started with a newline.
- A missing field uses the same two-line text as the compiler, with the 1-based step line: `Field 'noSuch' not defined for asset 'A'` and then `Line 3: All expressions in reaches ('->') must point to a valid attack step`.
- An association whose right asset is missing reports `Right asset 'A' is not defined` when the left asset is `A`, then a second sentence naming the asset that is missing. The first sentence is the string mal-toolbox raises (`mal_analyzer.py` interpolates `leftAsset` in the right-asset branch). The left-asset failure is `Left asset 'X' is not defined`.
- Illegal asset names (`asset-name`, `asset.name`, `asset name`, `asset$`) are syntax errors with a span. The compiler raises `TypeError: 'NoneType' object is not subscriptable`. `Valid_Asset` loads.
- `#version` uses the same unanchored pattern as Python `re.match(r'\d+\.\d+\.\d+', version)`. `1.2.3-rc` is accepted. `1` is rejected with the compiler's semantic-version message.
- Empty categories are allowed. mal-toolbox warns and still compiles.

## Known upstream defects

These are separate from the subset. They were observed; they are not fixed here.

- Illegal asset names crash the current compiler. `tests/language/test_compiler.py` expects any `Exception` for `asset-name`. Running that input through `MalCompiler().compile` raised `TypeError: 'NoneType' object is not subscriptable`, not a language diagnostic. The missing-step and duplicate-asset cases do raise `malAnalyzerException`.
- `grammar.js` records `FIXME: Conflict at end of association when there shouldn't be one` (`conflicts: [$.association]`).
- The live MAL-Syntax wiki, read 2026-12-07, does not describe DynaMAL causal modes, `A>` / `R>`, or detectors. tree-sitter-mal 1.3.1 and mal-toolbox 2.11.0 accept them. The wiki also is not contained in git commit `9193e3c5`. Neither side is treated as corrected by this repository.
- mal-toolbox 2.11.0 still depends on `antlr4-tools` and `antlr4-python3-runtime` after pull request 197 removed the ANTLR compiler.
- The mal-toolbox `LICENSE` appendix copyright line is still the Apache template placeholder.
- tree-sitter-mal declares MIT in `package.json` and has no `LICENSE` file.
- malc `master` (`620923e3`) is one `Next snapshot` commit after `release/0.2.0`. coreLang `master` (`63df37bc`, 2024-10-30) is after `v1.0.0`. pytm `master` (`35a9f9f6`, 2026-11-24) is after `v1.4.1`. Those later commits are not pins.
- exampleLang, coreLang, and pytm are reported as `NOASSERTION` by the GitHub license API. The license files and headers cited in `UPSTREAM.md` are the ones followed.
