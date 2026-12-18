defmodule MAL.SimulationFixtureTest do
  use ExUnit.Case, async: true

  alias MAL.Simulation.Distribution
  alias MAL.Simulation.Rng
  alias MAL.Simulation.Trial

  @sample_n 5_000
  @chunk 2_000
  @chunks 5
  @errors 6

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
          {:ok, expected} = Distribution.expected_duration(tree)
          assert_in_delta expected, row["expected"], 1.0e-9
          values = sample_values(tree)
          {mean, variance} = summarize(values)
          bound = @errors * :math.sqrt(2 * variance / @sample_n)
          assert_in_delta mean, row["mean"], bound
          draws = Enum.map(row["draws"], &(&1 * 1.0))
          assert ks(values, draws) <= ks_critical(length(values), length(draws))

        other ->
          flunk("#{step.name} #{inspect(other)}")
      end
    end)
  end

  @tag timeout: 180_000
  test "simple example frequencies stay near the simulator fixture" do
    fixture =
      "test/fixtures/upstream/mal-simulator/simple_example_frequencies.json"
      |> File.read!()
      |> Jason.decode!()

    {:ok, language} = MAL.Language.load("test/fixtures/upstream/coreLang/main.mal")
    {:ok, model} = MAL.Model.load("test/fixtures/upstream/mal-toolbox/simple_example_model.yml")
    {:ok, graph} = MAL.AttackGraph.generate(model, language)
    n = fixture["n"]
    coins = coin_rates(graph, n)
    viable = pooled_viable(graph)

    assert MapSet.new(Map.keys(viable)) ==
             MapSet.new(
               for node <- graph.nodes, node.kind in [:or, :and, :defense], do: label(node)
             )

    assert_rates(coins.impossible, fixture["impossible"], n, n)
    assert_rates(coins.enabled, fixture["enabled"], n, n)
    assert_rates(viable, Map.take(fixture["viable"], Map.keys(viable)), n, n)
  end

  defp sample_values(tree) do
    Enum.map(1..@sample_n, fn trial ->
      state = Rng.state(1, trial, 0)
      {:ok, value, _state} = Distribution.sample_duration(tree, state)
      value
    end)
  end

  defp summarize(values) do
    mean = Enum.sum(values) / length(values)

    variance =
      Enum.sum(for value <- values, do: (value - mean) * (value - mean)) / (length(values) - 1)

    {mean, variance}
  end

  defp pooled_viable(graph) do
    targets =
      for node <- graph.nodes, node.kind in [:or, :and, :defense], do: {node.asset_id, node.step}

    reports =
      Enum.map(0..(@chunks - 1), fn seed ->
        {:ok, report} =
          MAL.Simulation.estimate(graph,
            trials: @chunk,
            seed: seed,
            workers: System.schedulers_online(),
            targets: targets
          )

        report
      end)

    Map.new(hd(reports).targets, fn target ->
      probability =
        reports
        |> Enum.map(fn report ->
          Enum.find(report.targets, &(&1.id == target.id)).viable_probability
        end)
        |> Enum.sum()
        |> Kernel./(length(reports))

      {"#{target.asset_name}:#{target.step}", probability}
    end)
  end

  defp coin_rates(graph, trials) do
    nodes = Enum.filter(graph.nodes, &(&1.kind in [:or, :and, :defense]))

    trees =
      Map.new(nodes, fn node ->
        {:ok, tree} = Distribution.decode(node.ttc, node.kind)
        {node.id, tree}
      end)

    zeros = Map.new(graph.nodes, &{label(&1), 0})
    per_chunk = div(trials, @chunks)

    0..(@chunks - 1)
    |> Enum.reduce(%{impossible: zeros, enabled: zeros}, fn seed, acc ->
      Enum.reduce(0..(per_chunk - 1), acc, fn trial, acc ->
        count_trial(nodes, trees, seed, trial, acc)
      end)
    end)
    |> Map.new(fn {metric, counts} ->
      {metric, Map.new(counts, fn {name, count} -> {name, count / trials} end)}
    end)
  end

  defp count_trial(nodes, trees, seed, trial, acc) do
    Enum.reduce(nodes, acc, fn node, acc ->
      tree = Map.fetch!(trees, node.id)
      count_node(node, tree, seed, trial, acc)
    end)
  end

  defp count_node(%{kind: kind} = node, tree, seed, trial, acc) when kind in [:or, :and] do
    {exists, _state} = Distribution.exists?(tree, Rng.state(seed, trial, node.id))
    bump_impossible(acc, node, exists)
  end

  defp count_node(%{kind: :defense} = node, tree, seed, trial, acc) do
    {:ok, draw} = Trial.sample(node, tree, seed, trial, %{})
    bump_enabled(acc, node, draw.fact)
  end

  defp bump_impossible(acc, _node, true), do: acc

  defp bump_impossible(acc, node, false) do
    %{acc | impossible: Map.update!(acc.impossible, label(node), &(&1 + 1))}
  end

  defp bump_enabled(acc, _node, true), do: acc

  defp bump_enabled(acc, node, false) do
    %{acc | enabled: Map.update!(acc.enabled, label(node), &(&1 + 1))}
  end

  defp assert_rates(ours, theirs, n1, n2) do
    mismatches =
      for {name, frequency} <- theirs,
          not near?(Map.fetch!(ours, name), frequency, n1, n2),
          do: {name, Map.fetch!(ours, name), frequency}

    assert mismatches == []
  end

  defp near?(ours, theirs, _n1, _n2) when theirs in [0, 0.0, 1, 1.0], do: ours == theirs / 1

  defp near?(ours, theirs, n1, n2) do
    p = (ours * n1 + theirs * n2) / (n1 + n2)
    bound = @errors * :math.sqrt(p * (1 - p) * (1 / n1 + 1 / n2))
    abs(ours - theirs) <= bound
  end

  defp ks_critical(n, m), do: 2.69 * :math.sqrt((n + m) / (n * m))

  defp ks(left, right) do
    walk(Enum.sort(left), Enum.sort(right), 0, 0, length(left), length(right), 0.0)
  end

  defp walk([], [], _i, _j, _n, _m, best), do: best

  defp walk([left | _] = lefts, [], i, j, n, m, best) do
    {count, rest} = take(lefts, left)
    i = i + count
    walk(rest, [], i, j, n, m, max(best, abs(i / n - j / m)))
  end

  defp walk([], [right | _] = rights, i, j, n, m, best) do
    {count, rest} = take(rights, right)
    j = j + count
    walk([], rest, i, j, n, m, max(best, abs(i / n - j / m)))
  end

  defp walk([left | _] = lefts, [right | _] = rights, i, j, n, m, best) when left < right do
    {count, rest} = take(lefts, left)
    i = i + count
    walk(rest, rights, i, j, n, m, max(best, abs(i / n - j / m)))
  end

  defp walk([left | _] = lefts, [right | _] = rights, i, j, n, m, best) when right < left do
    {count, rest} = take(rights, right)
    j = j + count
    walk(lefts, rest, i, j, n, m, max(best, abs(i / n - j / m)))
  end

  defp walk([value | _] = lefts, rights, i, j, n, m, best) do
    {left_count, left_rest} = take(lefts, value)
    {right_count, right_rest} = take(rights, value)
    i = i + left_count
    j = j + right_count
    walk(left_rest, right_rest, i, j, n, m, max(best, abs(i / n - j / m)))
  end

  defp take([value | rest], value), do: take(rest, value, 1)
  defp take(rest, _value), do: {0, rest}

  defp take([value | rest], value, count), do: take(rest, value, count + 1)
  defp take(rest, _value, count), do: {count, rest}

  defp label(node), do: "#{node.asset_name}:#{node.step}"
end
