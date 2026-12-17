# What a trial answers

A trial answers two questions from one draw of the attack graph. Does this step exist in this trial, and, if the policy can finish it, how long does that take?

`MAL.Simulation.estimate/2` draws each node once. A Bernoulli answers the first question. A duration answers the second. `sample_value` on a Bernoulli is `1.0` and is not the coin. The reached set is the same fixed point as `MAL.AttackGraph.generate/3`: entry points, AND and OR parents, defense facts, existence, and absence, with no proof from an unseeded cycle. The time is policy `:parallel`, and that policy is this library's composition. An entry point is time 0 even when its own coin fails. An `|` step finishes at its duration plus the earliest finished parent. An `&` step finishes at its duration plus the latest parent. Pontus Johnson, Robert Lagerström, and Mathias Ekstedt, "A Meta Language for Threat Modeling and Attack Simulations" (ARES 2018), define an OR step as available once one parent is compromised and an AND step as available once every parent is.

The time unit is the language's. The named rates are conventions. A probability is conditional on the model.

The draws follow mal-simulator 3.3.1 `malsim/mal_simulator/ttc_utils.py`: `TTCDist.sample_value`, `attempt_bernoulli`, and `named_ttc_dists`. The means are the table in `tests/test_ttc_utils.py` `test_all_ttc_distributions`. Exponential uses rate λ and mean `1/λ`. A missing time-to-compromise on `|` or `&` is `Instant`, so the duration is `1.0`.

`P(compromised)` counts a finite time, including a time past the horizon. `P(T <= horizon)` keeps the censored trials in the denominator. Infinity stays a count. The interval on a probability is a Wilson interval at 95 percent. `model_uncertainty` is a different list: it records where this estimator and the simulator disagree, and it is not the width of that interval.

## What a trial does not answer

It does not run the simulator's attacker. In `PRE_SAMPLE` mode `attempt_attacker_step` increments an attempt counter and succeeds when that counter plus one is at least the sampled value. Which node is attempted on a tick is the attacker policy. `ShortestPath` adds the costs of an AND step's parents. It does not wait for the latest parent. A tick-based or serial attacker is unsupported.

It does not implement another probabilistic logic. ProbLog, described by Luc De Raedt, Angelika Kimmig, and Hannu Toivonen in "ProbLog: A Probabilistic Prolog and Its Application in Link Discovery" (IJCAI 2007), gives a probability to a query over a probabilistic Prolog program. This estimator does not compile a MAL graph to ProbLog and does not compute that probability exactly. MulVAL, described by Xinming Ou, Sudhakar Govindavajhala, and Andrew W. Appel in "MulVAL: A Logic-based Network Security Analyzer" (USENIX Security 2005), is a Datalog consequence relation over a network. `MAL.AttackGraph.generate/3` is that kind of consequence relation for MAL. A trial is a separate Monte Carlo pass over the graph that relation already built.

The estimator also leaves these out. Steps are independent given the seed. There is no correlation model and no CVSS mapping. `Pareto`, `TruncatedNormal`, `Zero`, and `Infinity` are rejected when they can affect a requested target. Subtraction and a negative constant are rejected, including `Gamma(1.0, 0.1) - Binomial(10, 0.1)`, whose simulator mean is `-0.9`. A nested expression is a tree, and every Bernoulli in it has to succeed. The simulator flips only the first Bernoulli and overwrites a nested combination. DynaMAL effects are unsupported.

The walk-through is [Probabilistic simulation](../guides/simulation.md).
