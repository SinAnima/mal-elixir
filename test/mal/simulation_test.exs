defmodule MAL.SimulationTest do
  use ExUnit.Case, async: true

  alias MAL.Language.Reach
  alias MAL.Language.TTC
  alias MAL.Simulation.Distribution
  alias MAL.Simulation.Rng
  alias MAL.Simulation.Trial

  @trials 4_000
  @seed 1
  @errors 6

  test "two Bernoulli factors both have to succeed" do
    bernoulli = %{"type" => "function", "name" => "Bernoulli", "arguments" => [0.5]}

    {:ok, tree} =
      Distribution.decode(
        %{"type" => "multiplication", "lhs" => bernoulli, "rhs" => bernoulli},
        :or
      )

    assert Distribution.expected_duration(tree) == 1.0

    outcomes =
      for left <- [false, true], right <- [false, true] do
        Distribution.exists_bits(tree, [left, right])
      end

    assert Enum.count(outcomes, & &1) == 1
  end

  test "named durations match the simulator table" do
    assert mean("EasyAndCertain") == 1.0
    assert mean("HardAndCertain") == 10.0
    assert mean("VeryHardAndCertain") == 100.0
    assert mean("EasyAndUncertain") == 1.0
    assert mean("HardAndUncertain") == 10.0
    assert mean("VeryHardAndUncertain") == 100.0
    assert mean("Bernoulli(0.5)") == 1.0
    assert mean("Binomial(10, 0.1) + Exponential(0.1)") == 11.0
    assert mean("Exponential(0.5) * Uniform(1, 10)") == 11.0

    lognormal = :math.exp(1.0 + 0.01 / 2)
    assert_in_delta mean("LogNormal(1.0, 0.1) * Gamma(1.0, 0.1)"), 0.1 * lognormal, 1.0e-9
    assert_in_delta mean("Uniform(1, 10) / LogNormal(1.0, 0.1)"), 5.5 / lognormal, 1.0e-9

    assert {:error, message} =
             Distribution.decode(compiled("Gamma(1.0, 0.1) - Binomial(10, 0.1)"), :or)

    assert message =~ "subtraction"
  end

  test "an exponential sample and a gamma sample stay near their means" do
    exponential = Enum.map(1..20_000, &sample("Exponential(1)", &1))
    assert_mean(exponential, 1.0, 1.0)

    gamma = Enum.map(1..20_000, &sample("Gamma(2, 1)", &1))
    assert_mean(gamma, 2.0, 2.0)
  end

  test "the same seed repeats and worker count does not change the report" do
    graph = chain()
    opts = [trials: 200, seed: 7, horizon: 3, targets: [{1, "tip"}]]
    assert MAL.Simulation.estimate(graph, opts) == MAL.Simulation.estimate(graph, opts)

    {:ok, serial} = MAL.Simulation.estimate(graph, opts ++ [workers: 1])
    {:ok, parallel} = MAL.Simulation.estimate(graph, opts ++ [workers: 4])
    assert serial == parallel
    assert serial.policy == :parallel
    assert serial.model_uncertainty != []
  end

  test "Pareto is rejected only when it can reach the target" do
    graph =
      graph(
        [
          step("start", :or, ["kept", "wide"]),
          step("kept", :or, []),
          step("wide", :or, [], "Pareto(1, 1)")
        ],
        ["start"]
      )

    assert {:ok, _report} =
             MAL.Simulation.estimate(graph, trials: 1, seed: 1, targets: [{1, "kept"}])

    assert {:error, [error]} =
             MAL.Simulation.estimate(graph, trials: 1, seed: 1, targets: [{1, "wide"}])

    assert error.message =~ "Pareto"
  end

  test "boolean graphs match the exact fractions and the estimator stays inside the bound" do
    assert_case(independent_and(), "goal", 0.25)
    assert_case(independent_or(), "goal", 0.75)
    assert_case(diamond(), "tip", 0.5)
    assert_case(conjunction(), "goal", 0.0)
    assert_case(cycle(false), "a", 0.0)
    assert_case(cycle(true), "b", 1.0)
    assert_case(parentless(), "alone", 0.0)
  end

  test "defenses, entry points, and untimed steps follow the policy" do
    assert probability(defense(false), "open") == 1.0
    assert probability(defense(true), "open") == 0.0
    assert probability(certain("Bernoulli(0)"), "step") == 0.0
    assert probability(certain("Bernoulli(1)"), "step") == 1.0

    {:ok, report} = MAL.Simulation.estimate(failed_entry(), trials: 8, seed: 3, horizon: 10)
    entry = find(report, "step")
    child = find(report, "next")
    assert entry.probability == 1.0
    assert entry.conditional_quantiles[0.5] == 0.0
    assert child.conditional_quantiles[0.5] == 1.0

    {:ok, chain} = MAL.Simulation.estimate(untimed_chain(), trials: 1, seed: 1, horizon: 10)
    assert find(chain, "a").conditional_quantiles[0.5] == 0.0
    assert find(chain, "b").conditional_quantiles[0.5] == 1.0
    assert find(chain, "c").conditional_quantiles[0.5] == 2.0
  end

  test "a numeric duration is exact and a non-defense override is rejected" do
    {:ok, report} = MAL.Simulation.estimate(numbered(), trials: 5, seed: 1, horizon: 4)
    step = find(report, "step")
    assert step.probability == 1.0
    assert step.censored == 5
    assert step.by_horizon == 0.0
    assert step.unconditional_quantiles[0.5] == :censored
    assert step.conditional_quantiles[0.5] == :censored

    {:ok, open} = MAL.Simulation.estimate(numbered(), trials: 5, seed: 1, horizon: 9)
    assert find(open, "step").conditional_quantiles[0.5] == 5.0

    locked = defense(true)
    lock = defense_id(locked, "lock")

    {:ok, compared} =
      MAL.Simulation.compare(
        locked,
        [
          %{name: "off", defenses: %{lock => 0.0}},
          %{name: "on", defenses: %{lock => 1.0}}
        ],
        trials: 4,
        seed: 1,
        targets: [{1, "open"}]
      )

    pair = hd(hd(compared.pairs).targets)
    assert pair.difference == 1.0
    assert pair.standard_error == 0.0

    assert {:error, [error]} =
             MAL.Simulation.compare(
               defense(true),
               [
                 %{name: "bad", defenses: %{defense_id(defense(true), "open") => 0.0}},
                 %{name: "on", defenses: %{}}
               ],
               trials: 1,
               seed: 1
             )

    assert error.message =~ "not a defense"
  end

  test "a deterministic trial matches generate/3" do
    for graph <- [
          independent_and(),
          diamond(),
          cycle(true),
          cycle(false),
          defense(true),
          defense(false)
        ] do
      {:ok, times} = Trial.deterministic(graph)
      assert MapSet.new(Map.keys(times)) == graph.reached
    end
  end

  test "coreLang scenarios keep the unsampled reached set" do
    assert reached_matches("test/fixtures/upstream/mal-toolbox/simple_example_model.yml")
    assert reached_matches("test/fixtures/upstream/mal-toolbox/application_model.yml")
  end

  defp reached_matches(model_path) do
    {:ok, language} = MAL.Language.load("test/fixtures/upstream/coreLang/main.mal")
    {:ok, model} = MAL.Model.load(model_path)
    {:ok, graph} = MAL.AttackGraph.generate(model, language)
    {:ok, times} = Trial.deterministic(graph)
    assert MapSet.new(Map.keys(times)) == graph.reached
  end

  defp assert_case(graph, step, exact) do
    {:ok, node} = MAL.AttackGraph.fetch(graph, 1, step)
    assert MAL.SimulationExact.probability(graph, node.id) == exact

    {:ok, report} =
      MAL.Simulation.estimate(graph,
        trials: @trials,
        seed: @seed,
        horizon: :infinity,
        targets: [{1, step}]
      )

    estimate = find(report, step).probability
    standard_error = :math.sqrt(exact * (1 - exact) / @trials)
    assert abs(estimate - exact) <= @errors * standard_error
  end

  defp probability(graph, step) do
    {:ok, report} =
      MAL.Simulation.estimate(graph, trials: 1, seed: 1, horizon: :infinity, targets: [{1, step}])

    find(report, step).probability
  end

  defp find(report, step), do: Enum.find(report.targets, &(&1.step == step))

  defp mean(text) do
    {:ok, tree} = Distribution.decode(compiled(text), :or)
    Distribution.expected_duration(tree)
  end

  defp compiled(text) do
    {:ok, value} = TTC.parse(text)
    value
  end

  defp sample(text, trial) do
    {:ok, tree} = Distribution.decode(compiled(text), :or)
    state = Rng.state(@seed, trial, 0)
    {:ok, value, _state} = Distribution.sample_duration(tree, state)
    value
  end

  defp assert_mean(samples, expected, variance) do
    mean = Enum.sum(samples) / length(samples)
    standard_error = :math.sqrt(variance / length(samples))
    assert abs(mean - expected) <= @errors * standard_error
  end

  defp defense_id(graph, step) do
    {:ok, node} = MAL.AttackGraph.fetch(graph, 1, step)
    node.id
  end

  defp independent_and do
    graph(
      [
        step("start", :or, ["a", "b"]),
        step("a", :or, ["goal"], "Bernoulli(0.5)"),
        step("b", :or, ["goal"], "Bernoulli(0.5)"),
        step("goal", :and, [])
      ],
      ["start"]
    )
  end

  defp independent_or do
    graph(
      [
        step("start", :or, ["a", "b"]),
        step("a", :or, ["goal"], "Bernoulli(0.5)"),
        step("b", :or, ["goal"], "Bernoulli(0.5)"),
        step("goal", :or, [])
      ],
      ["start"]
    )
  end

  defp diamond do
    graph(
      [
        step("start", :or, ["root"]),
        step("root", :or, ["left", "right"], "Bernoulli(0.5)"),
        step("left", :or, ["tip"]),
        step("right", :or, ["tip"]),
        step("tip", :or, [])
      ],
      ["start"]
    )
  end

  defp conjunction do
    graph(
      [
        step("start", :or, ["dead", "live"]),
        step("dead", :or, ["goal"], "Bernoulli(0)"),
        step("live", :or, ["goal"], "Bernoulli(1)"),
        step("goal", :and, [])
      ],
      ["start"]
    )
  end

  defp cycle(seeded) do
    entry = if seeded, do: ["a"], else: []
    graph([step("a", :or, ["b"]), step("b", :or, ["a"])], entry)
  end

  defp parentless, do: graph([step("alone", :or, [])], [])

  defp certain(ttc) do
    graph([step("start", :or, ["step"]), step("step", :or, [], ttc)], ["start"])
  end

  defp failed_entry do
    graph([step("step", :or, ["next"], "Bernoulli(0)"), step("next", :or, [])], ["step"])
  end

  defp untimed_chain do
    graph([step("a", :or, ["b"]), step("b", :or, ["c"]), step("c", :or, [])], ["a"])
  end

  defp numbered do
    graph([step("start", :or, ["step"]), step("step", :or, [], "5")], ["start"])
  end

  defp defense(enabled) do
    ttc = if enabled, do: "Enabled", else: "Disabled"

    graph(
      [
        MAL.Language.attack_step("lock", :defense, [%Reach{step: "open"}], ttc: ttc),
        step("open", :or, [])
      ],
      []
    )
  end

  defp chain do
    graph(
      [
        step("start", :or, ["mid"]),
        step("mid", :or, ["tip"], "Bernoulli(0.5)"),
        step("tip", :or, [], "Exponential(1)")
      ],
      ["start"]
    )
  end

  defp graph(steps, entry) do
    language =
      MAL.Language.new(
        [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
        [MAL.Language.category("C", [MAL.Language.asset("Machine", steps)])],
        []
      )

    model =
      MAL.Model.new(
        [MAL.Model.asset(1, "host", "Machine")],
        [MAL.Model.attacker(2, "Attacker", [MAL.Model.entry_point("host", 1, entry)])],
        MAL.Model.metadata("demo", "1.0.0", "Demo")
      )

    {:ok, graph} = MAL.AttackGraph.generate(model, language)
    graph
  end

  defp step(name, kind, targets, ttc \\ nil) do
    reaches = Enum.map(targets, &%Reach{step: &1})

    if ttc do
      MAL.Language.attack_step(name, kind, reaches, ttc: ttc)
    else
      MAL.Language.attack_step(name, kind, reaches)
    end
  end
end
