defmodule MAL.SimulationFixtureTest do
  use ExUnit.Case, async: true

  alias MAL.AttackGraph.Viability
  alias MAL.Simulation.Distribution
  alias MAL.Simulation.Rng
  alias MAL.Simulation.Trial

  @sample_n 5_000
  @errors 6
  @frequency_bound 0.25

  test "weird_ttc durations match the simulator summaries" do
    summaries =
      "test/fixtures/upstream/mal-simulator/weird_ttc_summaries.json"
      |> File.read!()
      |> Jason.decode!()

    {:ok, language} = MAL.Language.load("test/fixtures/upstream/mal-simulator/weird_ttc_lang.mal")
    {:ok, asset} = MAL.Language.fetch_asset(language, "Asset")

    Enum.each(MAL.Language.steps(asset), fn step ->
      row = Map.fetch!(summaries, step.name)

      case {row["status"], Distribution.decode(step.ttc, step.kind)} do
        {"rejected", {:error, _message}} ->
          assert_in_delta row["upstream_mean"], -0.9, 1.0e-9

        {"ok", {:ok, tree}} ->
          assert_in_delta Distribution.expected_duration(tree), row["expected"], 1.0e-9
          {mean, variance} = sample(tree)
          bound = @errors * :math.sqrt(2 * variance / @sample_n)
          assert_in_delta mean, row["mean"], bound

        other ->
          flunk("#{step.name} #{inspect(other)}")
      end
    end)
  end

  @tag timeout: 120_000
  test "simple example frequencies stay near the simulator fixture" do
    fixture =
      "test/fixtures/upstream/mal-simulator/simple_example_frequencies.json"
      |> File.read!()
      |> Jason.decode!()

    {:ok, language} = MAL.Language.load("test/fixtures/upstream/coreLang/main.mal")
    {:ok, model} = MAL.Model.load("test/fixtures/upstream/mal-toolbox/simple_example_model.yml")
    {:ok, graph} = MAL.AttackGraph.generate(model, language)
    counts = tally(graph, fixture["n"])

    assert MapSet.new(Map.keys(counts.viable)) == MapSet.new(Map.keys(fixture["viable"]))
    assert_frequencies(counts.impossible, fixture["impossible"])
    assert_frequencies(counts.enabled, fixture["enabled"])
    assert_frequencies(counts.viable, fixture["viable"])
  end

  defp sample(tree) do
    values =
      Enum.map(1..@sample_n, fn trial ->
        state = Rng.state(1, trial, 0)
        {:ok, value, _state} = Distribution.sample_duration(tree, state)
        value
      end)

    mean = Enum.sum(values) / @sample_n

    variance =
      Enum.sum(for value <- values, do: (value - mean) * (value - mean)) / (@sample_n - 1)

    {mean, variance}
  end

  defp tally(graph, trials) do
    trees =
      Map.new(graph.nodes, fn node ->
        {:ok, tree} = Distribution.decode(node.ttc, node.kind)
        {node.id, tree}
      end)

    zeros = Map.new(graph.nodes, &{label(&1), 0})

    0..(trials - 1)
    |> Enum.reduce(%{impossible: zeros, enabled: zeros, viable: zeros}, fn trial, acc ->
      draws =
        Map.new(graph.nodes, fn node ->
          {:ok, draw} = Trial.sample(node, Map.fetch!(trees, node.id), 0, trial, %{})
          {node.id, draw}
        end)

      impossible =
        MapSet.new(
          for node <- graph.nodes,
              node.kind in [:or, :and],
              not draws[node.id].exists,
              do: node.id
        )

      defenses =
        Map.new(
          for node <- graph.nodes,
              node.kind == :defense,
              do: {node.id, if(draws[node.id].fact, do: 0.0, else: 1.0)}
        )

      viable = Viability.calculate(graph.nodes, defenses, impossible)

      %{
        impossible: bump(acc.impossible, graph, &impossible?(&1, draws, impossible)),
        enabled: bump(acc.enabled, graph, &enabled?(&1, draws)),
        viable: bump(acc.viable, graph, &(&1.id in viable))
      }
    end)
    |> Map.new(fn {metric, counts} ->
      {metric, Map.new(counts, fn {name, count} -> {name, count / trials} end)}
    end)
  end

  defp impossible?(node, draws, impossible) do
    node.kind in [:or, :and] and (node.id in impossible or not draws[node.id].exists)
  end

  defp enabled?(node, draws) do
    node.kind == :defense and not draws[node.id].fact
  end

  defp bump(counts, graph, predicate) do
    Enum.reduce(graph.nodes, counts, fn node, counts ->
      if predicate.(node), do: Map.update!(counts, label(node), &(&1 + 1)), else: counts
    end)
  end

  defp assert_frequencies(ours, theirs) do
    mismatches =
      for {name, frequency} <- theirs,
          not near?(Map.fetch!(ours, name), frequency),
          do: {name, Map.fetch!(ours, name), frequency}

    assert mismatches == []
  end

  defp near?(ours, theirs) when theirs in [0, 0.0, 1, 1.0], do: ours == theirs / 1
  defp near?(ours, theirs), do: abs(ours - theirs) <= @frequency_bound

  defp label(node), do: "#{node.asset_name}:#{node.step}"
end
