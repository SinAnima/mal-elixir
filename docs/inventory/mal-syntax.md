# MAL syntax and semantics inventory

Sources, in the order used when they disagree: the live [MAL-Syntax](https://github.com/mal-lang/mal-specification/wiki/MAL-Syntax) wiki page read on 2026-12-07, tree-sitter-mal `grammar.js` at `54464d15`, and mal-toolbox 2.11.0 compiler tests. The wiki is not in the mal-specification git commit. Version 0.2.0 implements the subset in `../COMPATIBILITY.md`. DynaMAL and detectors in this inventory are not implemented.

MAL keeps three layers apart. A domain language declares categories, assets, and attack steps. An instance model creates assets and association instances. An attack graph is computed from both. This inventory is only the language layer.

## Constructs the current grammar accepts

`grammar.js` `declaration` is an include, a category, a `#name: "value"` define, or an `associations` block.

| Construct | Grammar | Wiki on 2026-12-07 | Seen in a pinned fixture |
| --- | --- | --- | --- |
| `#id` / `#version` | `define_declaration` | Required on every project | exampleLang, association_lang, coreLang `main.mal` |
| `include "path"` | `include_declaration` | Relative to the including file | coreLang `main.mal` |
| `category` | `category_declaration` | Organizational, no attack semantics | exampleLang `System` |
| `asset` | `asset_declaration` | Instantiable type | exampleLang `Machine` |
| `abstract asset` | optional `abstract` before `asset` | Cannot be instantiated | `wiperLang.mal`, `attackstep` tests |
| `extends` | optional `extends` identifier | Child inherits steps, defenses, `let`, and associations; same name overrides unless `+>` | `attackstep_inherit.mal` |
| `\|` OR step | `step_type` | Compromised if any parent is | exampleLang `connect` |
| `&` AND step | `step_type` | Compromised only if every parent is | exampleLang `authCompromise` |
| `#` defense | `step_type` | Boolean countermeasure; Bernoulli in simulations | exampleLang `encrypted` |
| `E` and `!E` | `step_type` | Existence and non-existence, using `<-` | grammar and wiki; not in exampleLang |
| `->` | `reaching` | Leads to | exampleLang |
| `+>` | `reaching` | Append on a child; otherwise the child replaces the parent | `attackstep_inherit.mal` |
| `<-` | `preconditions` | Assets required by an existence check | wiki and grammar |
| TTC `[...]` | `ttc` | Distribution of time to compromise | exampleLang `[HardAndCertain]` |
| `let` | `asset_variable` | Named expression, including `name()` substitution | wiki; malcompiler `assets.mal` |
| Association | `associations_declaration` | Bidirectional structural link with two roles and multiplicities | exampleLang `Communication` |
| Info strings | `meta`: `identifier info: "text"` | `user info`, `developer info`, `modeler info` | malcompiler `parser/assets.mal` |
| Comments | `//` and `/* */` | Wiki mentions `//` | both forms occur in pinned `.mal` files |

Multiplicity in the grammar is an integer, `*`, or `start..end`. The wiki's composite examples are `1`, `1..*`, and `*`. exampleLang also uses `0..1`. The compiler wrote that as `min: 0`, `max: 1`, and wrote `*` as `min: 0`, `max: null`.

Asset expressions in the grammar include `.` (collect), a trailing `*` (transitive), union `\/`, intersection `/\`, difference `-`, a type filter `expr[Type]`, and a multiplicity suffix `expr:mult`. Parentheses and `name()` are `let` substitution.

## TTC forms

The wiki lists calls: Bernoulli, Binomial, Exponential, Gamma, LogNormal, Pareto, TruncatedNormal, and Uniform. The grammar also allows a bare identifier, a number, and `+ - * / ^` combinations. `tests/testdata/prob_dists.mal` uses those calls, products of calls, and `[HardAndUncertain]`. exampleLang's `[HardAndCertain]` compiled to:

```yaml
ttc:
  arguments: []
  name: HardAndCertain
  type: function
```

This inventory does not assign a meaning to `HardAndCertain` beyond that compiler encoding.

## Newer than the wiki page

Present in tree-sitter-mal 1.3.1 and exercised by mal-toolbox 2.11.0, absent from the wiki page read on 2026-12-07:

- Causal mode written before the step name: `action` or `effect`. Fixture: `tests/testdata/actions_effects_lang.mal`. `test_compile_actions_effects` asserts those modes.
- Dynamic reaches `A>` and `R>`, and append forms `+A>` and `+R>`, with sentences `base / assoc ^ held`. Fixtures: `tests/testdata/dynamal_test_langs/`.
- Detectors introduced by `!` or `//!`, with a dotted name, optional context, type, and `tpr` / `fpr` rates. Fixture: `tests/testdata/detector_lang.mal`.
- Optional `@tag` and a `{C,I,A}` list on an attack step. The wiki coding standard mentions tags. The CIA brace list was not on the syntax page that was read.

mal-toolbox 2.11.0's release commit is `Implement Support for DynaMAL-like Syntax (#244)` and requires tree-sitter-mal `>= 1.3.0`.

## Legacy grammar

malcompiler `b8bf5e80` (2022-04-11) is the Java compiler test suite. Its valid parser fixture `parser/assets.mal` uses `abstract asset`, the same two tokens as tree-sitter. `parser/bad-asset1.mal` contains the single token `abstractAsset` and is filed as a failing parser test, so that spelling was already rejected there.

malc `release/0.2.0` is the command-line wrapper that produced `.mar` files. mal-toolbox 2.11.0 still accepts `.mar` as a language input (`maltoolbox/__main__.py`). The Java toolchain was not run. The current oracle is tree-sitter plus mal-toolbox.

## Semantics deliberately not taken from the wiki alone

The wiki states OR/AND parent rules, defense disabling, and existence checks in terms of simulation state. Those are attack-graph semantics. Stage 00 records the statements and does not encode them. Where a compiler fixture shows a structural encoding, that encoding is quoted in `../COMPATIBILITY.md` and in the exampleLang YAML. Simulation behavior belongs to the pinned mal-simulator, which was not run.
