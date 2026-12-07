# Compiler and toolbox fixtures

Pin: mal-toolbox `2.11.0` / `ed7206e4c3c2322913a9479546755d93f8a7f06d`. Grammar: tree-sitter-mal `1.3.1`. One compiler output is checked in. Other successful compiles listed here were run the same day and discarded.

## Checked-in oracle

| File | Role |
| --- | --- |
| `test/fixtures/upstream/exampleLang/exampleLang.mal` | Verbatim copy of exampleLang `src/main/mal/exampleLang.mal` at `3c773b42` |
| `test/fixtures/upstream/exampleLang/exampleLang.yml` | `maltoolbox compile` output, 303 lines |
| `test/fixtures/upstream/exampleLang/PROVENANCE.md` | Command, versions, and SHA-256 hashes |

SHA-256 of the MAL file: `e855c48df29fff07e38b8b5a8bdf22a6f04f3033e0289f1566c3290bc2e67def`.

SHA-256 of the YAML: `46f896655d28c331c84eb67797b498be30a26f4ca50d507b553ecaf41bf176f9`.

Two compiles of the upstream path, before the fixture directory existed, produced identical YAML. The generator writes the file once. `mix test` checks the hashes and does not start Python.

The YAML is a map of asset name to `associations` and `attack_steps`. Steps carry `type` (`or`, `and`, `defense`), `ttc`, `own_children`, `own_parents`, `inherits`, `overrides`, `tags`, `detectors`, and `info`. Association ends carry `asset`, `fieldname`, `min`, and `max`. No absolute path appears in the file.

`overrides: true` is set on steps in this language even though the language has no `extends`. This inventory does not interpret that flag.

## Feature to test

| Feature | Fixture or test | Stage 00 result |
| --- | --- | --- |
| Minimal language with defense and one named TTC | exampleLang | Compiled; output kept |
| Associations and OR reaches | `tests/testdata/association_lang.mal` | Compiled, 447 lines, discarded. Stage 01 acceptance file |
| Inheritance and `+>` | `tests/testdata/attackstep_inherit.mal` | Compiled, 139 lines, discarded |
| Multi-level override | `tests/testdata/attackstep_override.mal` | Compiled, 506 lines, discarded |
| Distributions and arithmetic TTC | `tests/testdata/prob_dists.mal` | Not compiled separately. File read |
| Transitive `*` | `tests/testdata/transitive.mal` | Not compiled. File read |
| Set operators | `tests/testdata/set_ops.mal` | Not compiled. File read |
| `action` / `effect` | `tests/testdata/actions_effects_lang.mal` and `test_compile_actions_effects` | Not run |
| DynaMAL languages | `tests/testdata/dynamal_test_langs/` and `test_compile_basic_dynamal_languages` | Not run |
| Detectors | `tests/testdata/detector_lang.mal`, `tests/language/test_detectors.py` | Not run |
| coreLang release | coreLang `v1.0.0` `src/main/mal/main.mal` | Compiled, 14,956 lines, discarded |
| coreLang fragment alone | `src/main/mal/coreLang.mal` | Failed: missing `#id` |
| Illegal asset name | `test_compiler_illegal_asset_names` | `TypeError` on `asset-name`. See `COMPATIBILITY.md` |
| Valid asset name | `test_compiler_valid_asset_name_control` | `Valid_Asset` compiled |
| Missing step | `test_compiler_non_existing_step` | `malAnalyzerException` |
| Duplicate asset | input in `docs/stages/00-bootstrap.md` | `malAnalyzerException` |
| Instance models | `tests/testdata/simple_example_model.yml`, `wiper_model.yml`, `*.json` | Not loaded. These are models, not languages |
| Attack graph | `tests/attackgraph/`, `tests/testdata/attackgraph.yml` | Not run |

Legacy parser fixtures, not run, are under malcompiler `malcompiler-test/src/test/resources/parser/`. Failing inputs are the `bad-*.mal` files. `parser/assets.mal` is the valid inheritance, info-string, and `let` sample for that old suite.

## What Stage 01 should port

Port the semantic cases in the Stage 01 subset, not the Python or Java test harness. The acceptance language is `association_lang.mal`. The required rejections are the missing step, the duplicate asset, and an explicit diagnostic for an illegal asset name. Matching the current compiler's `TypeError` text is not the goal; the defect is that the compiler crashes. Negative tests from malcompiler stay evidence for the old grammar until a construct is in scope.
