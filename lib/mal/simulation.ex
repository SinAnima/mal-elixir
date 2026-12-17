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
  alias MAL.Simulation.Distribution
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
    "Conditional quantiles use T <= horizon and are nil when that sample is empty. Unconditional quantiles report :censored or :infinity.",
    "Intervals are Wilson intervals at 95 percent."
  ]

  @uncertainty [
    "Policy :parallel adds a duration after the earliest OR parent or the latest AND parent. The simulator counts attacker ticks, and ShortestPath sums AND parents.",
    "A step exists only when every Bernoulli in its expression succeeds. The simulator flips only the first Bernoulli.",
    "Expressions are trees and a number is a constant. The simulator overwrites a nested combination and rejects a number.",
    "Subtraction and a negative constant are rejected. The simulator accepts Gamma(1.0, 0.1) - Binomial(10, 0.1).",
    "An OR or AND step with no time-to-compromise has duration 1.0.",
    "Pareto, TruncatedNormal, Zero, and Infinity are rejected on a target or its parents.",
    "An entry point is time 0 even when its Bernoulli fails, and its duration is not added.",
    "A time whose expected value overflows is rejected before sampling. A sampled overflow is an error for that seed."
  ]

  @doc """
  Estimates compromise and time-to-compromise.

  ## Arguments

  `graph` is a `MAL.AttackGraph` from `MAL.AttackGraph.generate/3`.

  ## Options

  - `:trials` defaults to 1000 and must be at most 100_000. The product of
    the trial count, the scenario count, and the sampled nodes plus their
    binomial draws must be at most 2_000_000. `compare/3` counts every
    scenario. A sampled node is an ancestor of a target.
  - `:seed` is an integer and defaults to 0. Each trial and node has its
    own `:exsss` state. Nothing reads the process random seed.
  - `:horizon` is `:infinity` or a non-negative number. A finite time above
    the horizon is censored. Quantiles follow this horizon.
  - `:horizons` is a non-empty list of non-negative numbers. Each target's
    `horizons` map reports the probability at those times from the same
    rows. When it is omitted, the map holds the numeric `:horizon`, or is
    empty when `:horizon` is `:infinity`.
  - `:targets` is `:all`, a list of node ids, or `{asset_id, step}` tuples.
    The default is every `|` and `&` step.
  - `:policy` must be `:parallel`.
  - `:workers` is the `Task.async_stream/3` concurrency. It defaults to 1
    and must be at most four times the online scheduler count, and at
    least 4.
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
      iex> {:error, [unknown]} = MAL.Simulation.estimate(graph, nope: 1)
      iex> unknown.message
      "unknown simulation option :nope"

      iex> start = MAL.Language.attack_step("start", :or, [%MAL.Language.Reach{step: "slow"}])
      iex> slow = MAL.Language.attack_step("slow", :or, [], ttc: "5")
      iex> asset = MAL.Language.asset("Machine", [start, slow])
      iex> language =
      ...>   MAL.Language.new(
      ...>     [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      ...>     [MAL.Language.category("System", [asset])],
      ...>     []
      ...>   )
      iex> model =
      ...>   MAL.Model.new(
      ...>     [MAL.Model.asset(1, "host", "Machine")],
      ...>     [MAL.Model.attacker(2, "Attacker", [MAL.Model.entry_point("host", 1, ["start"])])],
      ...>     MAL.Model.metadata("demo", "1.0.0", "Demo")
      ...>   )
      iex> {:ok, graph} = MAL.AttackGraph.generate(model, language)
      iex> {:ok, censored} =
      ...>   MAL.Simulation.estimate(graph, trials: 1, seed: 1, horizon: 1, targets: [{1, "slow"}])
      iex> hd(censored.targets).conditional_quantiles[0.5]
      nil

      iex> pareto = MAL.Language.attack_step("connect", :or, [], ttc: "Pareto(1, 1)")
      iex> asset = MAL.Language.asset("Machine", [pareto])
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
      iex> {:error, [rejected]} = MAL.Simulation.estimate(graph, trials: 1, seed: 1)
      iex> rejected.message =~ "not sampled"
      true

      iex> lock =
      ...>   MAL.Language.attack_step("lock", :defense, [%MAL.Language.Reach{step: "goal"}],
      ...>     ttc: "Disabled"
      ...>   )
      iex> start = MAL.Language.attack_step("start", :or, [%MAL.Language.Reach{step: "goal"}])
      iex> goal = MAL.Language.attack_step("goal", :and, [])
      iex> asset = MAL.Language.asset("Machine", [start, lock, goal])
      iex> language =
      ...>   MAL.Language.new(
      ...>     [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      ...>     [MAL.Language.category("System", [asset])],
      ...>     []
      ...>   )
      iex> model =
      ...>   MAL.Model.new(
      ...>     [MAL.Model.asset(1, "host", "Machine")],
      ...>     [MAL.Model.attacker(2, "Attacker", [MAL.Model.entry_point("host", 1, ["start"])])],
      ...>     MAL.Model.metadata("demo", "1.0.0", "Demo")
      ...>   )
      iex> {:ok, graph} = MAL.AttackGraph.generate(model, language)
      iex> lock_id = Enum.find(graph.nodes, &(&1.step == "lock")).id
      iex> {:ok, blocked} =
      ...>   MAL.Simulation.estimate(graph,
      ...>     trials: 1,
      ...>     seed: 1,
      ...>     defenses: %{lock_id => 1.0},
      ...>     targets: [{1, "goal"}]
      ...>   )
      iex> hd(blocked.targets).probability
      0.0

  """
  @spec estimate(AttackGraph.t(), keyword()) ::
          {:ok, MAL.Simulation.Report.t()} | {:error, [Error.t()]}
  def estimate(%AttackGraph{} = graph, opts \\ []) when is_list(opts) do
    with {:ok, opts} <- Options.validate(opts),
         :ok <- defense_overrides(graph, opts.defenses),
         {:ok, plan} <- Draws.plan(graph, opts.targets),
         :ok <- Options.work(opts.trials, 1, units(plan)),
         {:ok, rows} <- trials(graph, plan, opts) do
      {:ok, Aggregate.report(plan, rows, opts, @assumptions, @uncertainty)}
    end
  end

  @doc """
  Compares defense overrides on one graph.

  ## Arguments

  `scenarios` has at least two maps, each with a unique `name` and a
  `defenses` map. The same trial index is used for every scenario.

  ## Options

  The options are the ones accepted by `estimate/2`, except `:defenses`,
  which belongs on each scenario.

  ## Returns

  `{:ok, comparison}` or `{:error, errors}`. `pairs` compares each later
  scenario with the first.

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

      iex> lock =
      ...>   MAL.Language.attack_step("lock", :defense, [%MAL.Language.Reach{step: "goal"}],
      ...>     ttc: "Disabled"
      ...>   )
      iex> start = MAL.Language.attack_step("start", :or, [%MAL.Language.Reach{step: "goal"}])
      iex> goal = MAL.Language.attack_step("goal", :and, [])
      iex> asset = MAL.Language.asset("Machine", [start, lock, goal])
      iex> language =
      ...>   MAL.Language.new(
      ...>     [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      ...>     [MAL.Language.category("System", [asset])],
      ...>     []
      ...>   )
      iex> model =
      ...>   MAL.Model.new(
      ...>     [MAL.Model.asset(1, "host", "Machine")],
      ...>     [MAL.Model.attacker(2, "Attacker", [MAL.Model.entry_point("host", 1, ["start"])])],
      ...>     MAL.Model.metadata("demo", "1.0.0", "Demo")
      ...>   )
      iex> {:ok, graph} = MAL.AttackGraph.generate(model, language)
      iex> lock_id = Enum.find(graph.nodes, &(&1.step == "lock")).id
      iex> {:ok, compared} =
      ...>   MAL.Simulation.compare(
      ...>     graph,
      ...>     [
      ...>       %{name: "off", defenses: %{lock_id => 0.0}},
      ...>       %{name: "on", defenses: %{lock_id => 1.0}}
      ...>     ],
      ...>     trials: 2,
      ...>     seed: 1,
      ...>     targets: [{1, "goal"}]
      ...>   )
      iex> pair = hd(hd(compared.pairs).targets)
      iex> {pair.difference, pair.standard_error}
      {1.0, 0.0}

  """
  @spec compare(AttackGraph.t(), [map()], keyword()) ::
          {:ok, MAL.Simulation.Comparison.t()} | {:error, [Error.t()]}
  def compare(%AttackGraph{} = graph, scenarios, opts \\ [])
      when is_list(scenarios) and is_list(opts) do
    with :ok <- reject_defenses(opts),
         {:ok, opts} <- Options.validate(opts),
         {:ok, scenarios} <- normalize_scenarios(scenarios),
         :ok <- overrides(graph, scenarios),
         {:ok, plan} <- Draws.plan(graph, opts.targets),
         :ok <- Options.work(opts.trials, length(scenarios), units(plan)),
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
    |> chunks(opts.workers)
    |> Task.async_stream(&run_chunk(&1, graph, plan, opts),
      max_concurrency: opts.workers,
      ordered: true,
      timeout: :infinity
    )
    |> Enum.flat_map(fn {:ok, rows} -> rows end)
  end

  defp chunks(indexes, workers) do
    size = max(div(length(indexes) + workers - 1, workers), 1)
    Enum.chunk_every(indexes, size)
  end

  defp run_chunk(indexes, graph, plan, opts) do
    Enum.map(indexes, &one(graph, plan, opts, &1))
  end

  defp one(graph, plan, opts, index) do
    graph = scope(graph, plan)

    try do
      case build_draws(graph, plan.trees, opts.seed, index, opts.defenses) do
        {:ok, draws} -> finish_trial(graph, draws, target_ids(plan))
        {:error, message, node} -> {:error, node_error(node, message)}
      end
    rescue
      ArithmeticError ->
        {:error, error("trial #{index} with seed #{opts.seed} raised ArithmeticError")}
    end
  end

  defp finish_trial(graph, draws, targets) do
    case Trial.propagate(graph.nodes, graph.entries, draws) do
      {:ok, times} -> {:ok, row(times, viable(graph, draws), targets)}
      {:error, message} -> {:error, %Error{construct: "simulation", message: message}}
    end
  end

  defp row(times, viable, targets) do
    %{
      times: Map.take(times, MapSet.to_list(targets)),
      viable: MapSet.intersection(viable, targets)
    }
  end

  defp target_ids(plan), do: MapSet.new(plan.targets, & &1.id)

  defp scope(graph, plan) do
    %{
      graph
      | nodes: Enum.filter(graph.nodes, &MapSet.member?(plan.ancestors, &1.id)),
        entries: MapSet.intersection(graph.entries, plan.ancestors)
    }
  end

  defp units(plan) do
    binomial =
      plan.ancestors
      |> Enum.map(&Distribution.binomial_draws(Map.get(plan.trees, &1, :none)))
      |> Enum.sum()

    MapSet.size(plan.ancestors) + binomial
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

  defp reject_defenses(opts) do
    if Keyword.has_key?(opts, :defenses) do
      {:error, [error("unknown simulation option :defenses")]}
    else
      :ok
    end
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
      case scenario_defenses(graph, scenario.defenses) do
        :ok -> {:cont, :ok}
        {:error, errors} -> {:halt, {:error, errors}}
      end
    end)
  end

  defp scenario_defenses(graph, defenses) do
    if Enum.all?(defenses, fn {_id, value} -> probability?(value) end) do
      defense_overrides(graph, defenses)
    else
      {:error, [error("a defense override must be a probability from 0 to 1")]}
    end
  end

  defp defense_overrides(_graph, overrides) when map_size(overrides) == 0, do: :ok

  defp defense_overrides(graph, overrides) do
    by_id = Map.new(graph.nodes, &{&1.id, &1})
    missing_defense(by_id, overrides)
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
