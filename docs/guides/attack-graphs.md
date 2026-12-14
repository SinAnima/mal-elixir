# Attack graphs

`MAL.AttackGraph.generate/3` takes a model and a language. It returns two different results in one struct.

The structural graph is every grounded dependency. There is one node for each attack step of each instance. An edge runs from a prerequisite to its consequence. An `:and` step keeps its parents as a conjunction group. An `:or` step does not: any one parent is enough. Inheritance uses the resolved step, so a `->` override replaces the parent reaches, a `+>` appends them, and a redeclared step with no arrow keeps the parent reaches.

The reached set is the steps an attacker can get to from the entry points. A cycle that nothing else justifies is not in that set. The structural graph still contains the cycle.

## Defenses and existence

A defense value of `0.0` is off, including on a step marked `[Enabled]`. The protection is absent, so the defense step is a reached fact and can satisfy a parent. A value greater than `0.0` and at most `1.0` is on. The step is not a fact, and an AND step that lists it as a parent stays unreached until every parent, including that defense, is reached. An instance value overrides the step text. When the value is unset, `[Enabled]` is on and `[Disabled]` or a missing annotation is off. A defense whose time-to-compromise is a distribution is a validation error when the model does not set the value. A set value is stored as `Bernoulli` of that value.

`viable` is the mal-simulator viability pass with sampling off. A defense is enabled there only when the value is `1.0` or the unset annotation is `[Enabled]`. A fractional value such as `0.5` is on for reachability and is not enabled for viability, so the defense node stays viable. A step with no parents is viable and, without an entry point, is not reached.

An existence step is a fact when one of its `<-` requirements matches an instance. An absence step is a fact when none of them do. Those facts are independent of the attackers. They still only reach the steps their edges name.

Time-to-compromise is the compiler map. `MAL.AttackGraph.generate/3` does not sample it. `MAL.Simulation.estimate/2` does, and that walk-through is [Probabilistic simulation](simulation.md).

## Provenance

The grounded dependencies are compiled to `ex_datalog`. `reached` is the set of facts the engine derives. Each reached node has a list of derivations in `provenance`. A derivation records the rule, the grounded body, and whether expanding that body meets the same fact again.

An OR step reached by two parents has two derivations. An AND step has one derivation whose body is the parent facts, not every fact of the `reached` relation. A shared parent is the same `{relation, tuple}` in each derivation that uses it. A cycle is a node with `cycle: true`, no rule, and no children. That node is not a reason the fact is true. The engine does not enumerate cyclic proof trees.

## Limits and Mermaid

`:limit` defaults to 10_000 nodes. A larger graph returns construct `"limit"` and is not built. A missing target step names the asset id and the step.

A chain of coreLang `Application` assets linked by `AppExecution` spends its time in reachability. On an Apple M1 Max with 64 GB of memory, Elixir 1.20.2, and OTP 28.3.1, that chain measured 2.4 s at 2,485 nodes (35 assets), 11.3 s at 4,970 nodes (70 assets), and 38.0 s at 9,940 nodes (140 assets). A stack sample of the 4,970-node run, taken every 20 ms, landed in the ex_datalog join and its match step. The default limit stays 10_000. The excluded test `a coreLang application chain of about 5000 nodes` builds the 70-asset chain.

`MAL.AttackGraph.to_mermaid/1` writes a `flowchart LR`. Nodes are emitted once, in id order, including nodes on a cycle. The text is not rendered.
