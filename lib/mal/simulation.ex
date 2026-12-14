defmodule MAL.Simulation do
  @moduledoc """
  Seeded Monte Carlo over an attack graph.

  `estimate/2` draws each step once per trial and evaluates policy
  `:parallel`: an entry point is time 0, an `|` step adds its duration to
  the earliest finished parent, and an `&` step adds its duration to the
  latest parent. `compare/3` repeats those trials under defense overrides
  and reports the paired difference.

  The interactive mal-simulator attacker is not this policy. The
  differences are `model_uncertainty` on the report, separate from the
  Wilson interval. Time-to-compromise is not sampled by
  `MAL.AttackGraph.generate/3`.
  """

  alias MAL.AttackGraph
  alias MAL.AttackGraph.Viability
  alias MAL.Simulation.Aggregate
  alias MAL.Simulation.Draws
  alias MAL.Simulation.Error
  alias MAL.Simulation.Options
  alias MAL.Simulation.Trial

  @assumptions [
    "Each node is drawn once per trial and every path reuses that draw.",
    "Steps are independent given the seed. There is no correlation model.",
    "There is no CVSS mapping and no conversion of the time unit.",
    "Defenses are drawn once at the start. No defender acts during a trial.",
    "Compromise is the reached set. Viability is recorded beside it.",
    "Conditional quantiles use T <= horizon. Unconditional quantiles report :censored or :infinity.",
    "Intervals are Wilson intervals at 95 percent."
  ]

  @uncertainty [
    "Policy :parallel adds a duration after the earliest OR parent or the latest AND parent. The simulator counts attacker ticks, and ShortestPath sums AND parents.",
    "A step exists only when every Bernoulli in its expression succeeds. The simulator flips only the first Bernoulli.",
    "Expressions are trees and a number is a constant. The simulator overwrites a nested combination and rejects a number.",
    "Subtraction and a negative constant are rejected. The simulator accepts Gamma(1.0, 0.1) - Binomial(10, 0.1).",
    "An OR or AND step with no time-to-compromise has duration 1.0.",
    "Pareto, TruncatedNormal, Zero, and Infinity are rejected on a target or its parents.",
    "An entry point is time 0 even when its Bernoulli fails, and its duration is not added."
  ]

  @doc """
  Estimates compromise and time-to-compromise.

  ## Arguments

  `graph` is a `MAL.AttackGraph` from `MAL.AttackGraph.generate/3`.

  ## Options

  - `:trials` defaults to 1000 and must be at most 100_000. Trials times
    the node count must be at most 2_000_000.
  - `:seed` is an integer and defaults to 0. Each trial and node has its
    own `:exsss` state. Nothing reads the process random seed.
  - `:horizon` is `:infinity` or a non-negative number. A finite time above
    the horizon is censored.
  - `:targets` is a list of node ids or `{asset_id, step}` tuples. The
    default is every `|` and `&` step.
  - `:policy` must be `:parallel`.
  - `:workers` is the `Task.async_stream/3` concurrency. It defaults to 1.
  - `:defenses` maps a defense node id to a probability from 0 to 1 and
    replaces that node's draw.

  ## Returns

  `{:ok, report}` or `{:error, errors}`.

  ## Examples

      iex> step = MAL.Language.attack_step("connect", :or, [])
      iex> asset = MAL.Language.asset("Machine", [step])
      iex> language =
      ...>   MAL.Language.new(
      ...>     [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      ...>     [MAL.Language.category("System", [asset])],
      ...>     []
      ...>   )
      iex> model =
      ...>   MAL.Model.new(
      ...>     [MAL.Model.asset(1, "host", "Machine")],
      ...>     [MAL.Model.attacker(2, "Attacker", [MAL.Model.entry_point("host", 1, ["connect"])])],
      ...>     MAL.Model.metadata("demo", "1.0.0", "Demo")
      ...>   )
      iex> {:ok, graph} = MAL.AttackGraph.generate(model, language)
      iex> {:ok, report} = MAL.Simulation.estimate(graph, trials: 1, seed: 1, horizon: 5)
      iex> {report.policy, hd(report.targets).probability, hd(report.targets).infinity}
      {:parallel, 1.0, 0}

  """
  @spec estimate(AttackGraph.t(), keyword()) ::
          {:ok, MAL.Simulation.Report.t()} | {:error, [Error.t()]}
  def estimate(%AttackGraph{} = graph, opts \\ []) when is_list(opts) do
    with {:ok, opts} <- Options.validate(opts),
         :ok <- Options.work(opts.trials, length(graph.nodes)),
         :ok <- defense_overrides(graph, opts.defenses),
         {:ok, plan} <- Draws.plan(graph, opts.targets),
         {:ok, rows} <- trials(graph, plan, opts) do
      {:ok, Aggregate.report(plan, rows, opts, @assumptions, @uncertainty)}
    end
  end

  @doc """
  Compares defense overrides on one graph.

  ## Arguments

  `scenarios` has at least two maps, each with a unique `name` and a
  `defenses` map. The same trial index is used for every scenario.
  `pairs` compares each later scenario with the first.

  ## Options

  The options are the ones accepted by `estimate/2`, except `:defenses`,
  which belongs on each scenario.

  ## Returns

  `{:ok, comparison}` or `{:error, errors}`.

  ## Examples

      iex> step = MAL.Language.attack_step("connect", :or, [])
      iex> asset = MAL.Language.asset("Machine", [step])
      iex> language =
      ...>   MAL.Language.new(
      ...>     [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      ...>     [MAL.Language.category("System", [asset])],
      ...>     []
      ...>   )
      iex> model =
      ...>   MAL.Model.new(
      ...>     [MAL.Model.asset(1, "host", "Machine")],
      ...>     [MAL.Model.attacker(2, "Attacker", [MAL.Model.entry_point("host", 1, ["connect"])])],
      ...>     MAL.Model.metadata("demo", "1.0.0", "Demo")
      ...>   )
      iex> {:ok, graph} = MAL.AttackGraph.generate(model, language)
      iex> {:error, [error]} = MAL.Simulation.compare(graph, [], trials: 1, seed: 1)
      iex> error.construct
      "simulation"

  """
  @spec compare(AttackGraph.t(), [map()], keyword()) ::
          {:ok, MAL.Simulation.Comparison.t()} | {:error, [Error.t()]}
  def compare(%AttackGraph{} = graph, scenarios, opts \\ [])
      when is_list(scenarios) and is_list(opts) do
    with {:ok, opts} <- Options.validate(Keyword.delete(opts, :defenses)),
         :ok <- Options.work(opts.trials, length(graph.nodes)),
         {:ok, scenarios} <- normalize_scenarios(scenarios),
         :ok <- overrides(graph, scenarios),
         {:ok, plan} <- Draws.plan(graph, opts.targets),
         {:ok, runs} <- run_scenarios(graph, plan, opts, scenarios) do
      {:ok, Aggregate.comparison(runs, opts, @assumptions, @uncertainty)}
    end
  end

  defp trials(graph, plan, opts) do
    indexes = Enum.to_list(0..(opts.trials - 1))

    indexes
    |> run_indexes(graph, plan, opts)
    |> collect()
  end

  defp run_indexes(indexes, graph, plan, %{workers: 1} = opts) do
    Enum.map(indexes, &one(graph, plan, opts, &1))
  end

  defp run_indexes(indexes, graph, plan, opts) do
    indexes
    |> Task.async_stream(&one(graph, plan, opts, &1),
      max_concurrency: opts.workers,
      ordered: true,
      timeout: :infinity
    )
    |> Enum.map(fn {:ok, result} -> result end)
  end

  defp one(graph, plan, opts, index) do
    case build_draws(graph, plan.trees, opts.seed, index, opts.defenses) do
      {:ok, draws} -> finish_trial(graph, draws)
      {:error, message, node} -> {:error, node_error(node, message)}
    end
  end

  defp finish_trial(graph, draws) do
    case Trial.propagate(graph.nodes, graph.entries, draws) do
      {:ok, times} -> {:ok, %{times: times, viable: viable(graph, draws)}}
      {:error, message} -> {:error, %Error{construct: "simulation", message: message}}
    end
  end

  defp viable(graph, draws) do
    impossible =
      graph.nodes
      |> Enum.filter(&(&1.kind in [:or, :and] and not draws[&1.id].exists))
      |> MapSet.new(& &1.id)

    defenses =
      graph.nodes
      |> Enum.filter(&(&1.kind == :defense))
      |> Map.new(fn node -> {node.id, if(draws[node.id].fact, do: 0.0, else: 1.0)} end)

    Viability.calculate(graph.nodes, defenses, impossible)
  end

  defp build_draws(graph, trees, seed, index, overrides) do
    Enum.reduce_while(graph.nodes, {:ok, %{}}, fn node, {:ok, acc} ->
      add_draw(node, trees, seed, index, overrides, acc)
    end)
  end

  defp add_draw(node, trees, seed, index, overrides, acc) do
    case Map.fetch(trees, node.id) do
      :error ->
        {:cont, {:ok, Map.put(acc, node.id, %{exists: false, duration: 0.0, fact: false})}}

      {:ok, tree} ->
        case Trial.sample(node, tree, seed, index, overrides) do
          {:ok, draw} -> {:cont, {:ok, Map.put(acc, node.id, draw)}}
          {:error, message} -> {:halt, {:error, message, node}}
        end
    end
  end

  defp collect(results) do
    case Enum.find(results, &match?({:error, _}, &1)) do
      {:error, error} -> {:error, List.wrap(error)}
      nil -> {:ok, Enum.map(results, fn {:ok, row} -> row end)}
    end
  end

  defp run_scenarios(graph, plan, opts, scenarios) do
    Enum.reduce_while(scenarios, {:ok, []}, fn scenario, {:ok, acc} ->
      scenario_opts = %{opts | defenses: scenario.defenses}

      case trials(graph, plan, scenario_opts) do
        {:ok, rows} ->
          report = Aggregate.report(plan, rows, scenario_opts, @assumptions, @uncertainty)

          {:cont,
           {:ok,
            acc ++ [%{name: scenario.name, rows: rows, report: report, targets: plan.targets}]}}

        {:error, errors} ->
          {:halt, {:error, errors}}
      end
    end)
  end

  defp normalize_scenarios(scenarios) when is_list(scenarios) do
    if length(scenarios) >= 2 and scenarios_ok?(scenarios) do
      {:ok, Enum.map(scenarios, &%{name: &1.name, defenses: &1.defenses})}
    else
      {:error,
       [error("compare/3 needs at least two scenarios, each with a unique name and defenses")]}
    end
  end

  defp scenarios_ok?(scenarios) do
    Enum.all?(scenarios, &scenario?/1) and unique?(Enum.map(scenarios, & &1.name))
  end

  defp scenario?(%{name: name, defenses: defenses}) when is_binary(name) and is_map(defenses),
    do: true

  defp scenario?(_other), do: false

  defp unique?(names), do: length(names) == length(Enum.uniq(names))

  defp overrides(graph, scenarios) do
    Enum.reduce_while(scenarios, :ok, fn scenario, :ok ->
      case defense_overrides(graph, scenario.defenses) do
        :ok -> {:cont, :ok}
        {:error, errors} -> {:halt, {:error, errors}}
      end
    end)
  end

  defp defense_overrides(_graph, overrides) when map_size(overrides) == 0, do: :ok

  defp defense_overrides(graph, overrides) do
    by_id = Map.new(graph.nodes, &{&1.id, &1})

    if Enum.any?(overrides, fn {_id, value} -> not probability?(value) end) do
      {:error, [error("a defense override must be a probability from 0 to 1")]}
    else
      missing_defense(by_id, overrides)
    end
  end

  defp missing_defense(by_id, overrides) do
    case Enum.find(Map.keys(overrides), &(defense_node?(by_id, &1) == false)) do
      nil -> :ok
      id -> {:error, [error("node #{id} is not a defense")]}
    end
  end

  defp probability?(value) when is_number(value) and value >= 0 and value <= 1, do: true
  defp probability?(_value), do: false

  defp defense_node?(by_id, id) do
    case Map.get(by_id, id) do
      %{kind: :defense} -> true
      _other -> false
    end
  end

  defp node_error(node, message) do
    %Error{construct: "simulation", message: message, asset_id: node.asset_id, step: node.step}
  end

  defp error(message), do: %Error{construct: "simulation", message: message}
end
