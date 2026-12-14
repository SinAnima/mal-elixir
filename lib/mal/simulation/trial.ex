defmodule MAL.Simulation.Trial do
  @moduledoc false

  alias MAL.AttackGraph.Node
  alias MAL.Language.TTC
  alias MAL.Simulation.Distribution
  alias MAL.Simulation.Rng

  @type draw :: %{exists: boolean(), duration: float(), fact: boolean()}

  @doc false
  @spec propagate([Node.t()], MapSet.t(non_neg_integer()), %{
          optional(non_neg_integer()) => draw()
        }) ::
          {:ok, %{optional(non_neg_integer()) => float()}} | {:error, String.t()}
  def propagate(nodes, entries, draws) do
    times = seed_times(nodes, entries, draws)
    relax(Enum.sort_by(nodes, & &1.id), draws, times, length(nodes))
  end

  @doc false
  @spec deterministic(MAL.AttackGraph.t()) ::
          {:ok, %{optional(non_neg_integer()) => float()}} | {:error, String.t()}
  def deterministic(%MAL.AttackGraph{} = graph) do
    draws = Map.new(graph.nodes, &{&1.id, deterministic_draw(&1, graph.defenses)})
    propagate(graph.nodes, graph.entries, draws)
  end

  @doc false
  @spec sample(Node.t(), Distribution.tree(), integer(), non_neg_integer(), map()) ::
          {:ok, draw()} | {:error, String.t()}
  def sample(%Node{kind: kind}, :none, _seed, _trial, _overrides)
      when kind in [:existence, :absence] do
    {:ok, %{exists: true, duration: 0.0, fact: false}}
  end

  def sample(%Node{kind: :defense, id: id}, tree, seed, trial, overrides) do
    on = defense_on(id, tree, seed, trial, overrides)
    {:ok, %{exists: true, duration: 0.0, fact: not on}}
  end

  def sample(%Node{id: id}, tree, seed, trial, _overrides) do
    state = Rng.state(seed, trial, id)
    {exists, state} = Distribution.exists?(tree, state)

    case Distribution.sample_duration(tree, state) do
      {:ok, duration, _state} -> {:ok, %{exists: exists, duration: duration, fact: false}}
      {:error, message} -> {:error, message}
    end
  end

  defp defense_on(id, tree, seed, trial, overrides) do
    case Map.fetch(overrides, id) do
      :error -> coin_on(tree, Rng.state(seed, trial, id))
      {:ok, value} when value == 0 -> false
      {:ok, value} when value == 1 -> true
      {:ok, value} -> threshold(value, Rng.state(seed, trial, id))
    end
  end

  defp threshold(probability, state) do
    {uniform, _state} = Rng.uniform(state)
    uniform <= probability
  end

  defp coin_on(tree, state) do
    {exists, _state} = Distribution.exists?(tree, state)
    exists
  end

  defp deterministic_draw(%Node{kind: :defense} = node, defenses) do
    %{exists: true, duration: 0.0, fact: defense_fact?(node, defenses)}
  end

  defp deterministic_draw(%Node{kind: kind}, _defenses) when kind in [:existence, :absence] do
    %{exists: true, duration: 0.0, fact: false}
  end

  defp deterministic_draw(_node, _defenses) do
    %{exists: true, duration: 1.0, fact: false}
  end

  defp defense_fact?(node, defenses) do
    case Map.get(defenses, node.id) do
      value when value == 0.0 -> true
      value when is_number(value) and value > 0.0 and value <= 1.0 -> false
      nil -> TTC.disabled?(node.ttc)
      _other -> false
    end
  end

  defp seed_times(nodes, entries, draws) do
    Enum.reduce(nodes, %{}, fn node, acc ->
      if seed?(node, entries, draws), do: Map.put(acc, node.id, 0.0), else: acc
    end)
  end

  defp seed?(node, entries, draws) do
    MapSet.member?(entries, node.id) or fact?(node, draws)
  end

  defp fact?(%Node{kind: :defense, id: id}, draws), do: draws[id].fact
  defp fact?(%Node{kind: :existence, existence: true}, _draws), do: true
  defp fact?(%Node{kind: :absence, existence: false}, _draws), do: true
  defp fact?(_node, _draws), do: false

  defp relax(_nodes, _draws, _times, 0), do: {:error, "the time fixed point did not settle"}

  defp relax(nodes, draws, times, left) do
    {times, changed} = Enum.reduce(nodes, {times, false}, &relax_node(&1, &2, draws))

    if changed do
      relax(nodes, draws, times, left - 1)
    else
      {:ok, times}
    end
  end

  defp relax_node(node, {times, changed}, draws) do
    case propose(node, times, draws) do
      :unchanged -> {times, changed}
      {:time, time} -> improve(times, changed, node.id, time)
    end
  end

  defp improve(times, changed, id, time) do
    case Map.get(times, id) do
      nil -> {Map.put(times, id, time), true}
      old when time < old -> {Map.put(times, id, time), true}
      _old -> {times, changed}
    end
  end

  defp propose(%Node{kind: kind, id: id, parents: parents}, times, draws)
       when kind in [:or, :and] do
    if draws[id].exists do
      compose(kind, parents, times, draws[id].duration)
    else
      :unchanged
    end
  end

  defp propose(%Node{kind: kind, parents: parents}, times, _draws)
       when kind in [:defense, :existence, :absence] do
    compose(:or, parents, times, 0.0)
  end

  defp compose(:or, [], _times, _duration), do: :unchanged

  defp compose(:or, parents, times, duration) do
    reached = for parent <- parents, Map.has_key?(times, parent), do: times[parent]

    case reached do
      [] -> :unchanged
      values -> {:time, Enum.min(values) + duration}
    end
  end

  defp compose(:and, parents, times, duration) do
    if parents != [] and Enum.all?(parents, &Map.has_key?(times, &1)) do
      {:time, Enum.max(Enum.map(parents, &Map.fetch!(times, &1))) + duration}
    else
      :unchanged
    end
  end
end
