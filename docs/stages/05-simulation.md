# Stage 05 — Probabilistic simulation

Date: 2026-12-16. Version 0.5.0. No package was published, tagged, or pushed.

Pins: mal-simulator 3.3.1 `e416f83da2bfa9a34a3344672ac121193f6a71f7`, mal-toolbox 2.11.0 `ed7206e4c3c2322913a9479546755d93f8a7f06d`. `MAL.AttackGraph.generate/3` does not sample.

## Draws

`malsim/mal_simulator/ttc_utils.py` `TTCDist.sample_value` and `attempt_bernoulli`, and `named_ttc_dists`, are the draw. `tests/test_ttc_utils.py` `test_all_ttc_distributions` is the table of means.

A Bernoulli answers whether the step exists in the trial. Its duration is `1.0` and that number is not the coin. `attempt_bernoulli` walks into a combined Bernoulli. With no Bernoulli, the step exists. This library requires every Bernoulli in the expression to succeed. Upstream flips only the first. That difference is model uncertainty, covered by a two-Bernoulli test.

`EasyAndUncertain` is `Bernoulli(0.5)`. `HardAndUncertain` is `Exponential(0.1)` multiplied by `Bernoulli(0.5)`. `VeryHardAndUncertain` uses rate `0.01` the same way. `EasyAndCertain`, `HardAndCertain`, and `VeryHardAndCertain` are exponentials of rate `1`, `0.1`, and `0.01`. `Enabled` and `Instant` are `Bernoulli(1.0)`. `Disabled` is `Bernoulli(0.0)`. The upstream means of those durations are `1`, `10`, and `100`. The uncertain coin is not folded into the mean.

Exponential uses rate λ and mean `1/λ`, matching `scipy.stats.expon(scale=1/rate)`. The unit is the distribution's own unit.

A missing time-to-compromise on `|` or `&` is `Instant`, so the duration is `1.0`. A missing time-to-compromise on a defense is `Disabled`. Existence and absence steps are not sampled.

`Pareto`, `TruncatedNormal`, `Zero`, and `Infinity` pass the compiler and are absent from `DistFunction` and `named_ttc_dists`. Sampling them is an error when the node is the target or a parent of the target. Binomial `n` must be a positive integer up to 10_000.

Expressions are trees. A number is a constant. Upstream `from_dict` overwrites a nested combination and raises `KeyError` on a number. Subtraction and a negative constant are rejected before any trial. `Gamma(1.0, 0.1) - Binomial(10, 0.1)` has upstream mean `-0.9` and is rejected here. A Bernoulli or binomial probability outside 0 to 1 is the same validator error as the language. An expected duration that overflows is rejected before sampling, so that error does not depend on the seed. A sampled overflow is an error naming the node. A rare sampled overflow can still fail one seed and not another.

Samplers, from an `:exsss` state seeded by `{user_seed, trial, node_id}`:

- Coins, binomial draws, and the defense threshold use a uniform on `[0, 1)` and compare it with `<=`, matching `rng.random() <= p`. `p` of `0` or `1` does not draw.
- Exponential, gamma, and the uniform family use a uniform on `(0, 1]`, so a logarithm is never asked for zero.
- Exponential is `-ln(U) / λ`.
- Normal is `:rand.normal_s/1`. Lognormal is `exp(μ + σZ)`.
- Gamma is Marsaglia–Tsang, and shape below 1 is `gamma(shape + 1) * U^(1/shape)`.
- Uniform is `low + (high - low) * U`. `low < 0` is rejected.
- Binomial is the sum of `n` Bernoulli draws.

No call uses `:rand.seed/1`.

## Policy `:parallel`

The reached set is the entry-point fixed point in `MAL.AttackGraph.Compile`: entry points, AND parents, OR parents, defense facts, existence, and absence. A priority queue computes the times. It is keyed by time and node id. The earliest node is final when it is popped. An `|` node whose time improves is queued again. An `&` node is queued once, when every distinct parent is final, at the latest parent time plus its own duration. It is not `Compile.reach/2` per trial. The boolean tests use an independent evaluator. They do not call the queue.

Compromise is membership of that set. Viability is computed beside it, with the sampled defenses and the impossible steps, and is not the probability.

The time model is policy `:parallel`, the only accepted value, and it is this library's composition. An entry point is time 0 even when its Bernoulli fails, matching `get_entrypoint_compromises`. Its duration is not added. A disabled defense, a true existence step, and a true absence step are time 0. An `:or` step finishes at its duration plus the earliest finished parent. An `:and` step finishes at its duration plus the latest parent. A failed Bernoulli, an enabled defense with no reached parent, an unreachable step, and an unseeded cycle stay at infinity. Equal times are ordered by node id. A non-negative duration cannot loop, so there is no "did not settle" result.

Johnson, Lagerström, and Ekstedt, "A Meta Language for Threat Modeling and Attack Simulations" (ARES 2018), define an OR step as available once one parent is compromised and an AND step as available once every parent is. The earliest-parent and latest-parent times are this library's reading of that. It is not the simulator clock. `attempt_attacker_step` (`attacker_step.py`) sets `num_attempts = agent.num_attempts[node] + 1` and succeeds when `num_attempts + 1 >= ttc_value`. Which node is attempted is the attacker policy. `ShortestPath` sums an AND step's parents (`policies/utils/path_finding.py`). A tick-based or serial attacker is unsupported.

`get_pre_enabled_defenses` decides a defense. `Bernoulli(1)` is on. `Bernoulli(0)` is off. A probability strictly between them is one coin, and the defense is on when the coin succeeds. An enabled defense is not a reached fact. A disabled defense is a fact. A model value already stored as `Bernoulli(p)` is that coin. Reachability without sampling still treats a stored value in `(0, 1]` as on.

Each node is drawn once per trial. A diamond reuses that draw. Steps are independent given the seed. There is no correlation model and no CVSS mapping. DynaMAL `causal_mode == effect` is unsupported.

## Report

`P(compromised)` counts finite times, including times past the horizon. `P(T <= horizon)` drops the censored trials from the numerator and keeps them in the denominator. Infinity stays a count. Conditional quantiles use the times `T <= horizon` only. Unconditional quantiles walk every trial in order: finite times, then `:censored`, then `:infinity`. The rank is `ceil(q * n) - 1`. An empty conditional sample is `nil` at every level. `:horizons` reports more probabilities from the same rows. When it is omitted, that map holds the numeric horizon, or is empty when the horizon is infinity.

The interval is a Wilson interval at 95% (`z = 1.959963984540054`). It is sampling error. `model_uncertainty` on the report lists the divergences above and is not that interval. The time unit is the language's. The named rates are conventions. A probability is conditional on the model.

A paired comparison repeats the same trial index under defense overrides. The difference of the two indicators has the usual standard error. An override of a step that is not a defense is an error. A top-level `:defenses` option on `compare/3` is an unknown-option error. The trial count is at most 100_000. The counted work is the trial count times the scenario count times the ancestors plus the binomial draws in those trees, and that product is at most 2_000_000. Workers are at most four times the online scheduler count, and at least 4. A repeated target is one error.

## Gate

Fixtures come from `.cache/mal-toolbox-venv/bin/python script/sample_simulation_fixtures.py`. The script adds `upstream/mal-simulator` to `sys.path` and does not install packages. The command took 83.4s. The venv freeze sha256 is `40dfe82264dc4de1185ada2a1a37d7b528edb956ba87f88d89de1b49b4f8d026`. The 5,000 draws add about 1 MB. The 10,000-seed simple-example frequencies, and the sha256 hashes, are in `test/fixtures/upstream/mal-simulator/PROVENANCE.md`.

`mix ci` on Elixir 1.20.2 and OTP 28: compile with warnings as errors, format, Credo `--strict`, Doctor, `mix test --cover`, and docs with warnings as errors. 334 passed, 163 doctests, 171 tests, 4 excluded benchmarks, 92.19% line coverage. The threshold in `mix.exs` stays 90. `bash script/consumer_compile.sh` built package 0.5.0 and compiled a clean consumer without Python or Java. No package was published, tagged, or pushed.
