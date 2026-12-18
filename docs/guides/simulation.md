# Probabilistic simulation

`MAL.AttackGraph.generate/3` does not sample. `MAL.Simulation.estimate/2` draws each node once per trial from the compiler time-to-compromise and evaluates policy `:parallel`. `MAL.Simulation.compare/3` repeats the same trial indexes under defense overrides.

Policy `:parallel` is this library's composition. An entry point is time 0. An `|` step adds its duration to the earliest finished parent. An `&` step adds its duration to the latest parent. Johnson, Lagerström, and Ekstedt, "A Meta Language for Threat Modeling and Attack Simulations" (ARES 2018), define an OR step as available once one parent is compromised and an AND step as available once every parent is. The mal-simulator attacker counts ticks and its `ShortestPath` policy sums the parents of an AND step. Those attackers are unsupported. The differences are `model_uncertainty` on the report, separate from the Wilson interval.

The time unit is the language's. `EasyAndCertain` and the other named rates are conventions from mal-simulator, not a conversion to hours or to CVSS. A reported probability is conditional on the model, the defenses, and this policy.

## A trial on weird_ttc_lang

The language is `tests/testdata/langs/weird_ttc_lang.mal` from mal-simulator 3.3.1. The attacker enters `instantStep`. `easyAndCertainStep` has no path from that entry, so its time is infinity in every trial. `hardAndCertainStep` is reached and its duration is `HardAndCertain`. `selfMadeComboSubtract` is `Gamma(1.0, 0.1) - Binomial(10, 0.1)`. The simulator's mean for that step is `-0.9`. This library rejects it before any trial.

```elixir
{:ok, language} = MAL.Language.load("test/fixtures/upstream/mal-simulator/weird_ttc_lang.mal")

model =
  MAL.Model.new(
    [MAL.Model.asset(1, "host", "Asset")],
    [MAL.Model.attacker(2, "Attacker", [MAL.Model.entry_point("host", 1, ["instantStep"])])],
    MAL.Model.metadata("test", "0.0.0", "Test")
  )

{:ok, graph} = MAL.AttackGraph.generate(model, language)

{:ok, report} =
  MAL.Simulation.estimate(graph,
    trials: 40,
    seed: 1,
    targets: [
      {1, "easyAndCertainStep"},
      {1, "hardAndCertainStep"},
      {1, "easyAndUncertainStep"}
    ]
  )

:parallel = report.policy
1 = report.seed
true = report.assumptions != []
true = report.model_uncertainty != []

miss = Enum.find(report.targets, &(&1.step == "easyAndCertainStep"))
40 = miss.infinity
0 = miss.compromised

hard = Enum.find(report.targets, &(&1.step == "hardAndCertainStep"))
1.0 = hard.probability
0 = hard.infinity

uncertain = Enum.find(report.targets, &(&1.step == "easyAndUncertainStep"))
true = uncertain.probability_interval.low <= 0.5
true = uncertain.probability_interval.high >= 0.5
0.35199526933465386 = uncertain.probability_interval.low
0.6480047306653461 = uncertain.probability_interval.high

{:ok, limited} =
  MAL.Simulation.estimate(graph,
    trials: 40,
    seed: 1,
    horizon: 10,
    targets: [{1, "hardAndCertainStep"}]
  )

14 = hd(limited.targets).censored

{:error, [rejected]} =
  MAL.Simulation.estimate(graph,
    trials: 1,
    seed: 1,
    targets: [{1, "selfMadeComboSubtract"}]
  )

"simulation" = rejected.construct
```

`infinity` is the count of trials whose time is infinity. A finite time past `:horizon` is `censored` and still counts as compromised.

## Two defense settings, one seed

The toolbox simple example has defenses. `{0, "notPresent"}` is a defense and `{0, "successfulUseVulnerability"}` is the step it can block. The two scenarios share seed `1`, so the attack-step draws match and the difference is the defense override. `0.0` forces the defense off. `1.0` forces it on.

```elixir
{:ok, language} = MAL.Language.load("test/fixtures/upstream/coreLang/main.mal")
{:ok, model} = MAL.Model.load("test/fixtures/upstream/mal-toolbox/simple_example_model.yml")
{:ok, graph} = MAL.AttackGraph.generate(model, language)

defense = Enum.find(graph.nodes, &(&1.asset_id == 0 and &1.step == "notPresent"))

{:ok, compared} =
  MAL.Simulation.compare(
    graph,
    [
      %{name: "off", defenses: %{defense.id => 0.0}},
      %{name: "on", defenses: %{defense.id => 1.0}}
    ],
    trials: 8,
    seed: 1,
    targets: [{0, "successfulUseVulnerability"}]
  )

1 = compared.seed
pair = hd(hd(compared.pairs).targets)
1.0 = pair.difference
true = pair.standard_error == 0.0

off = Enum.find(compared.scenarios, &(&1.name == "off"))
true = off.report.assumptions != []
true = off.report.model_uncertainty != []
```

An override of a step that is not a defense is an error. The article is [What a trial answers](../articles/probabilistic-simulation.md). The status of each family is [Compatibility](../COMPATIBILITY.md).
