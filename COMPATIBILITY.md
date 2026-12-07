# Compatibility

Version 0.0.1 does not parse or analyze MAL. Every feature below is unimplemented. `blocked` means the feature is in the Stage 01 subset and has no local test yet. `unsupported` means Stage 01 must not implement it and must not treat it as false or drop it silently. Evidence is from the pins in `UPSTREAM.md`, read and, where noted, executed on 2026-12-07.

The checked-in compiler run is the whole of exampleLang. That file contains deferred syntax, so matching `exampleLang.yml` is not a Stage 01 acceptance test.

## Stage 01 subset

Acceptance file: `upstream/mal-toolbox/tests/testdata/association_lang.mal` at mal-toolbox `ed7206e4c3c2322913a9479546755d93f8a7f06d`. It has defines, one category, assets, OR steps, `->` reaches, associations, and `*` multiplicities. It has no `extends`, defense, TTC, `let`, or `include`. `maltoolbox compile` on that file exited 0 and wrote 447 lines. The YAML was not checked in.

A second positive case is the `Machine` and `Network` portion of `test/fixtures/upstream/exampleLang/exampleLang.mal` (category `System`, assets `Machine` and `Network`, steps `connect`, `authenticate`, `authCompromise`, `compromise`, `communicate`, and the `Communication` association). `authCompromise` is the AND step. The `Credentials` asset in the same file is not part of the acceptance case.

| Feature | Upstream reference | Local test | Status | Evidence |
| --- | --- | --- | --- | --- |
| `#id` and `#version` defines | exampleLang lines 17-18; association_lang lines 2-3; wiki "define" | none | blocked | Both files compiled with mal-toolbox 2.11.0 |
| Block comment and `//` comment | exampleLang lines 1-15; association_lang line 1 | none | blocked | Present in sources the compiler accepted |
| `category` and `asset` | association_lang; wiki "category", "asset" | none | blocked | association_lang compile exited 0 |
| OR step and reaches `->` | association_lang `attackC`; exampleLang `Machine.connect` | none | blocked | Compiler YAML uses `type: or` for exampleLang `Machine.connect` |
| AND step `&` | exampleLang `Machine.authCompromise` | none | blocked | Compiler YAML uses `type: and` for that step |
| Association, roles, multiplicity `*` and `0..1` | association_lang associations; exampleLang `Communication`, `Storage`, `Access` | none | blocked | exampleLang YAML records `min`/`max` (`max: null` for `*`, `min: 0`/`max: 1` for `0..1`) |
| Reject an unresolved attack step | `tests/language/test_compiler.py` `test_compiler_non_existing_step` | none | blocked | Re-run raised `malAnalyzerException: Attack step 'nonExistingStep' not defined for asset 'asset'` |
| Reject a duplicate asset | same compiler, input recorded in the stage notes | none | blocked | Re-run raised `malAnalyzerException: Asset 'A' previously defined at 4` |
| Reject an illegal asset identifier | `test_compiler_illegal_asset_names` (`asset-name`, `asset.name`, `asset name`, `asset$`) | none | blocked | `asset-name` raised `TypeError: 'NoneType' object is not subscriptable`. See defects |

Stage 01 is not full MAL compatibility. A parser that accepts the subset must report the deferred constructs below as unsupported when they appear, including when they appear in the checked-in exampleLang file.

## Deferred

| Feature | Where it actually appears | Status |
| --- | --- | --- |
| `include` and path resolution | coreLang `main.mal`; malcompiler `parser/include.mal` | unsupported |
| `abstract` and `extends` | `tests/testdata/attackstep_inherit.mal`, `attackstep_override.mal`, `wiperLang.mal` | unsupported |
| Override and append `+>` | `attackstep_inherit.mal`, `attackstep_override.mal`. Both compiled (139 and 506 lines); output not kept | unsupported |
| `let` and `X()` substitution | wiki; malcompiler `parser/assets.mal` | unsupported |
| Info strings (`user info`, `developer info`, `modeler info`) | malcompiler `parser/assets.mal`; wiki | unsupported |
| Defense `#` | exampleLang `Credentials.encrypted`; compiler YAML `type: defense` | unsupported |
| TTC, including `[HardAndCertain]` and distribution calls | exampleLang `Credentials.crack`; `tests/testdata/prob_dists.mal`; wiki distribution list | unsupported |
| Existence `E` / `!E` and precondition `<-` | wiki MAL Symbols; tree-sitter `step_type` | unsupported |
| Set operators, collect `.`, transitive `*`, type filter `[]` | wiki; `tests/testdata/transitive.mal`, `set_ops.mal` | unsupported |
| DynaMAL `action` / `effect`, `A>`, `R>`, `+A>`, `+R>` | `tests/testdata/actions_effects_lang.mal`, `tests/testdata/dynamal_test_langs/` | unsupported |
| Detectors | `tests/testdata/detector_lang.mal`; `tests/language/test_detectors.py` | unsupported |
| Tags `@` and CIA `{C,I,A}` | tree-sitter `attack_step`; wiki coding standard | unsupported |
| `.mar` archives and instance JSON/YAML | mal-toolbox CLI still accepts `.mar`; `tests/testdata/*.yml` and `*.json` | unsupported |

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
