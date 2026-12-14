# Stage 05 — Probabilistic simulation

Date: 2026-12-14. Version 0.5.0. No package was published, tagged, or pushed.

Pins: mal-simulator 3.3.1 `e416f83da2bfa9a34a3344672ac121193f6a71f7`, mal-toolbox 2.11.0 `ed7206e4c3c2322913a9479546755d93f8a7f06d`. `MAL.AttackGraph.generate/3` does not sample.

## Draws

`malsim/mal_simulator/ttc_utils.py` `TTCDist.sample_value` and `attempt_bernoulli`, and `named_ttc_dists`, are the draw. `tests/test_ttc_utils.py` `test_all_ttc_distributions` is the table of means.

A Bernoulli answers whether the step exists in the trial. Its duration is `1.0` and that number is not the coin. `attempt_bernoulli` walks into a combined Bernoulli. With no Bernoulli, the step exists. This library requires every Bernoulli in the expression to succeed. Upstream flips only the first. That difference is model uncertainty, covered by a two-Bernoulli test.

`EasyAndUncertain` is `Bernoulli(0.5)`. `HardAndUncertain` is `Exponential(0.1)` multiplied by `Bernoulli(0.5)`. `VeryHardAndUncertain` uses rate `0.01` the same way. `EasyAndCertain`, `HardAndCertain`, and `VeryHardAndCertain` are exponentials of rate `1`, `0.1`, and `0.01`. `Enabled` and `Instant` are `Bernoulli(1.0)`. `Disabled` is `Bernoulli(0.0)`. The upstream means of those durations are `1`, `10`, and `100`. The uncertain coin is not folded into the mean.

Exponential uses rate λ and mean `1/λ`, matching `scipy.stats.expon(scale=1/rate)`. The unit is the distribution's own unit.

A missing time-to-compromise on `|` or `&` is `Instant`, so the duration is `1.0`. A missing time-to-compromise on a defense is `Disabled`. Existence and absence steps are not sampled.

`Pareto`, `TruncatedNormal`, `Zero`, and `Infinity` pass the compiler and are absent from `DistFunction` and `named_ttc_dists`. Sampling them is an error when the node is the target or a parent of the target. Binomial `n` must be a positive integer up to 10_000.

Expressions are trees. A number is a constant. Upstream `from_dict` overwrites a nested combination and raises `KeyError` on a number. Subtraction and a negative constant are rejected before any trial. `Gamma(1.0, 0.1) - Binomial(10, 0.1)` has upstream mean `-0.9` and is rejected here. A sampled duration that is negative or not finite is an error for that node.

Samplers, from an `:exsss` state seeded by `{user_seed, trial, node_id}`:

- Bernoulli existence is `U <= p`, with `U` from `:rand.uniform_s/1` in `(0, 1]`. `p` of `0` or `1` does not draw.
- Exponential is `-ln(U) / λ`.
- Normal is `:rand.normal_s/1`. Lognormal is `exp(μ + σZ)`.
- Gamma is Marsaglia–Tsang, and shape below 1 is `gamma(shape + 1) * U^(1/shape)`.
- Uniform is `low + (high - low) * U`. `low < 0` is rejected.
- Binomial is the sum of `n` Bernoulli draws.

No call uses `:rand.seed/1`.

## Policy `:parallel`

The reached set is the entry-point fixed point in `MAL.AttackGraph.Compile`: entry points, AND parents, OR parents, defense facts, existence, and absence. A native worklist computes that set and the times together. It is not `Compile.reach/2` per trial.

Compromise is membership of that set. Viability is computed beside it, with the sampled defenses and the impossible steps, and is not the probability.

The time model is policy `:parallel`, the only accepted value. An entry point is time 0 even when its Bernoulli fails, matching `get_entrypoint_compromises`. Its duration is not added. A disabled defense, a true existence step, and a true absence step are time 0. An `:or` step finishes at its duration plus the earliest finished parent. An `:and` step finishes at its duration plus the latest parent. A failed Bernoulli, an enabled defense with no reached parent, an unreachable step, and an unseeded cycle stay at infinity. Equal times are applied in node-id order. The worklist stops after one pass per node.

This is the composition in Johnson, Lagerström, and Ekstedt, "A Meta Language for Threat Modeling and Attack Simulations" (ARES 2018): prerequisites, OR as the earliest parent, AND as the latest parent. It is not the simulator clock. `attempt_attacker_step` (`attacker_step.py`) sets `num_attempts = agent.num_attempts[node] + 1` and succeeds when `num_attempts + 1 >= ttc_value`. Which node is attempted is the attacker policy. `ShortestPath` sums an AND step's parents (`policies/utils/path_finding.py`). A tick-based or serial attacker is unsupported.

`get_pre_enabled_defenses` decides a defense. `Bernoulli(1)` is on. `Bernoulli(0)` is off. A probability strictly between them is one coin, and the defense is on when the coin succeeds. An enabled defense is not a reached fact. A disabled defense is a fact. A model value already stored as `Bernoulli(p)` is that coin. Reachability without sampling still treats a stored value in `(0, 1]` as on.

Each node is drawn once per trial. A diamond reuses that draw. Steps are independent given the seed. There is no correlation model and no CVSS mapping. DynaMAL `causal_mode == effect` is unsupported.

## Report

`P(compromised)` counts finite times, including times past the horizon. `P(T <= horizon)` drops the censored trials from the numerator and keeps them in the denominator. Infinity stays a count. Conditional quantiles use the times `T <= horizon` only. Unconditional quantiles walk every trial in order: finite times, then `:censored`, then `:infinity`. The rank is `ceil(q * n) - 1`. An empty conditional sample is `:infinity` when the horizon is `:infinity`, and `:censored` when the horizon is finite.

The interval is a Wilson interval at 95% (`z = 1.959963984540054`). It is sampling error. `model_uncertainty` on the report lists the divergences above and is not that interval.

A paired comparison repeats the same trial index under defense overrides. The difference of the two indicators has the usual standard error. An override of a step that is not a defense is an error. The work cap is 100_000 trials and 2_000_000 trial-node pairs.

## Gate

Fixtures come from `.cache/mal-toolbox-venv/bin/python script/sample_simulation_fixtures.py`. The script adds `upstream/mal-simulator` to `sys.path` and does not install packages. The command, the 5,000-draw summaries, the 400-seed simple-example frequencies, and the sha256 hashes are in `test/fixtures/upstream/mal-simulator/PROVENANCE.md`.

`mix ci` on Elixir 1.20.2 and OTP 28: compile with warnings as errors, format, Credo `--strict`, Doctor, `mix test --cover`, and docs with warnings as errors. 320 passed, 155 doctests, 165 tests, 2 excluded benchmarks, 91.72% line coverage. The threshold in `mix.exs` stays 90. `bash script/consumer_compile.sh` built package 0.5.0 and compiled a clean consumer without Python or Java. No package was published, tagged, or pushed.
