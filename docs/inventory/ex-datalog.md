# ex_datalog inventory

Pin: AnimaLogica/ex_datalog `v0.6.0` at `729d95e2b7771b36b80f9ef22238f032bf820584`, the Hex 0.6.0 release. License: MIT. Elixir `~> 1.17`. Version 0.2.0 depends on that Hex release. The notes below describe the 0.5.0 gaps (`cb6c48c34ec601575458df8716b2764b9b265431`) that 0.6.0 closes.

## API that later stages will call

Programs are built with `ExDatalog.Program` or `use ExDatalog.Schema`. `ExDatalog.materialize/2` evaluates them. `explain: true` fills `ExDatalog.Knowledge` provenance:

- `fact_origins`: relation name to tuple to either `:base` or one rule id
- `rules`: rule id to IR rule

`ExDatalog.Explain.explain/3` rebuilds one derivation tree. A node is `:base_fact` or `%ExDatalog.Explain.Node{fact, rule_id, children}`. Negative body atoms and constraints contribute no children. Existing tests are `test/ex_datalog/explain_test.exs` and the `"end-to-end: provenance and explain"` block in `test/integration/engine_test.exs`.

`Explain` states that provenance stores one rule per fact, and that the stored rule is whichever write happened last. That is an engine ordering, not a set of alternative proofs.

## Oracle scenarios

These are the scenarios Stage 02 has to be able to represent. Hex 0.6.0 implements them. The description under each heading is the 0.5.0 behavior.

### Alternative proofs

Facts: `edge(a, b)`.

Rules:

- `path(X, Y) :- edge(X, Y).`
- `path(X, Y) :- bridge(X, Y).` with a second fact `bridge(a, b)`.

`path(a, b)` has two independent derivations. The required result is both rule ids. `fact_origins` can store only one.

### Conjunction

Facts: `edge(a, b)`, `edge(b, c)`, `edge(a, d)`.

Rule: `path(X, Z) :- edge(X, Y), edge(Y, Z).`

`path(a, c)` depends on the pair `edge(a, b)` and `edge(b, c)`. `edge(a, d)` is not a parent of that fact. `Explain.expand_body_relation/4` maps every tuple currently stored for the body relation. It does not recover the substitution that grounded the rule. Conjunction provenance is not a grouped body.

### Shared prerequisites

Facts: `parent(a, b)`, `parent(a, c)`, `parent(b, d)`, `parent(c, d)`.

Rules: the usual base and recursive `ancestor` rules.

`ancestor(a, d)` can be reached through `b` and through `c`. Both paths share `parent(a, _)` facts and the ancestor step from `a`. A usable proof structure names that sharing. It does not flatten the two paths into one rule id, and it does not require the caller to enumerate an infinite set of cyclic trees.

### Recursion

Facts: `parent(a, b)`, `parent(b, a)`.

The ancestor of `a` includes `b` and then `a` again. Evaluation must terminate. A cycle must not count as a reason the fact is true in the absence of a base parent. `Explain.build_tree/5` stops when the same relation and tuple are visited again and returns a node with empty children (`cycle_node/3`). Termination is present. The cycle edge is discarded, and the node still carries whichever single rule id was stored.

## Missing general-purpose capabilities

Closed in Hex 0.6.0:

1. A fact needs a set of derivations, or an explicit way to enumerate them, instead of one last-write rule id.
2. A derivation's children need to be the grounded body atoms of that firing, including the tuples bound for a conjunction, not every tuple of the body relation.
3. Shared subderivations need a stable identity so two parent facts can point at one prerequisite without duplicating it.
4. A recursive cycle needs a finite representation that distinguishes "already explained" from "this cycle is a base proof". The current empty-children node does the first and not the second.

`explain_plan/1` explains the planner, not the proof of a fact. Magic-set tests check that provenance maps still contain rules after transformation. They do not cover the four scenarios above.
