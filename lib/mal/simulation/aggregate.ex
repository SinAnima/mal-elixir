defmodule MAL.Simulation.Aggregate do
  @moduledoc false

  alias MAL.Simulation.Comparison
  alias MAL.Simulation.Report

  @levels [0.25, 0.5, 0.75, 0.9]
  @z 1.959963984540054

  @doc false
  @spec report(map(), [map()], map(), [String.t()], [String.t()]) :: Report.t()
  def report(plan, rows, opts, assumptions, uncertainty) do
    %Report{
      seed: opts.seed,
      trials: opts.trials,
      horizon: opts.horizon,
      policy: opts.policy,
      assumptions: assumptions,
      model_uncertainty: uncertainty,
      targets: Enum.map(plan.targets, &target(&1, rows, opts))
    }
  end

  @doc false
  @spec comparison([map()], map(), [String.t()], [String.t()]) :: Comparison.t()
  def comparison(runs, opts, assumptions, uncertainty) do
    [%{name: baseline, rows: base_rows, targets: targets} | rest] = runs

    %Comparison{
      seed: opts.seed,
      trials: opts.trials,
      horizon: opts.horizon,
      policy: opts.policy,
      assumptions: assumptions,
      model_uncertainty: uncertainty,
      scenarios: Enum.map(runs, &%{name: &1.name, report: &1.report}),
      pairs: Enum.map(rest, &pair(baseline, base_rows, &1, targets, opts.horizon))
    }
  end

  defp target(node, rows, opts) do
    labels = Enum.map(rows, &label(&1, node.id, opts.horizon))
    n = length(labels)
    numbers = Enum.count(labels, &is_number/1)
    censored = Enum.count(labels, &(&1 == :censored))
    infinity = Enum.count(labels, &(&1 == :infinity))
    viable = Enum.count(rows, &MapSet.member?(&1.viable, node.id))
    compromised = numbers + censored

    %{
      id: node.id,
      asset_id: node.asset_id,
      asset_name: node.asset_name,
      step: node.step,
      compromised: compromised,
      infinity: infinity,
      censored: censored,
      viable: viable,
      probability: compromised / n,
      by_horizon: numbers / n,
      viable_probability: viable / n,
      probability_interval: wilson(compromised, n),
      by_horizon_interval: wilson(numbers, n),
      horizons: horizon_map(rows, node.id, horizons_of(opts)),
      conditional_quantiles: conditional_quantiles(conditional(labels)),
      unconditional_quantiles: quantiles(labels)
    }
  end

  defp horizons_of(%{horizons: horizons}), do: horizons
  defp horizons_of(%{horizon: :infinity}), do: []
  defp horizons_of(%{horizon: horizon}), do: [horizon * 1.0]

  defp horizon_map(rows, id, horizons) do
    n = length(rows)

    Map.new(horizons, fn horizon ->
      numbers = Enum.count(rows, &within?(&1, id, horizon))
      {horizon, %{probability: numbers / n, interval: wilson(numbers, n)}}
    end)
  end

  defp within?(row, id, horizon) do
    case Map.fetch(row.times, id) do
      {:ok, time} -> time <= horizon
      :error -> false
    end
  end

  defp label(row, id, horizon) do
    case Map.fetch(row.times, id) do
      :error -> :infinity
      {:ok, time} -> censor(time, horizon)
    end
  end

  defp censor(time, :infinity), do: time
  defp censor(time, horizon) when time <= horizon, do: time
  defp censor(_time, _horizon), do: :censored

  defp conditional(labels) do
    Enum.filter(labels, &is_number/1)
  end

  defp conditional_quantiles([]), do: Map.new(@levels, &{&1, nil})
  defp conditional_quantiles(samples), do: quantiles(samples)

  defp quantiles(samples) do
    ordered = Enum.sort_by(samples, &sort_key/1)
    Map.new(@levels, &{&1, rank(ordered, &1)})
  end

  defp rank(samples, level) do
    index = trunc(Float.ceil(level * length(samples))) - 1
    Enum.at(samples, index)
  end

  defp sort_key(time) when is_number(time), do: {0, time * 1.0}
  defp sort_key(:censored), do: {1, 0.0}
  defp sort_key(:infinity), do: {2, 0.0}

  defp wilson(successes, n) do
    p = successes / n
    z2 = @z * @z
    denom = 1 + z2 / n
    center = (p + z2 / (2 * n)) / denom
    margin = @z * :math.sqrt(p * (1 - p) / n + z2 / (4 * n * n)) / denom

    %{
      method: :wilson,
      level: 0.95,
      low: max(0.0, center - margin),
      high: min(1.0, center + margin)
    }
  end

  defp pair(baseline, base_rows, scenario, targets, horizon) do
    %{
      left: baseline,
      right: scenario.name,
      targets: Enum.map(targets, &pair_target(&1, base_rows, scenario.rows, horizon))
    }
  end

  defp pair_target(node, left, right, horizon) do
    diffs = Enum.zip_with(left, right, &difference(&1, &2, node.id, :compromised))
    horizon_diffs = Enum.zip_with(left, right, &difference(&1, &2, node.id, horizon))

    %{
      id: node.id,
      asset_id: node.asset_id,
      step: node.step,
      difference: mean(diffs),
      standard_error: standard_error(diffs),
      by_horizon_difference: mean(horizon_diffs),
      by_horizon_standard_error: standard_error(horizon_diffs)
    }
  end

  defp difference(left, right, id, :compromised) do
    bit(left, id) - bit(right, id)
  end

  defp difference(left, right, id, horizon) do
    horizon_bit(left, id, horizon) - horizon_bit(right, id, horizon)
  end

  defp bit(row, id) do
    if Map.has_key?(row.times, id), do: 1.0, else: 0.0
  end

  defp horizon_bit(row, id, horizon) do
    case Map.fetch(row.times, id) do
      {:ok, time} -> if censor(time, horizon) == time, do: 1.0, else: 0.0
      :error -> 0.0
    end
  end

  defp mean(values), do: Enum.sum(values) / length(values)

  defp standard_error([_value]), do: nil

  defp standard_error(values) do
    n = length(values)
    avg = mean(values)
    variance = Enum.sum(for value <- values, do: (value - avg) * (value - avg)) / (n - 1)
    :math.sqrt(variance / n)
  end
end
