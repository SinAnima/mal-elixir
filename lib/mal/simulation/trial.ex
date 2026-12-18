defmodule MAL.Simulation.Trial do
  @moduledoc false

  alias MAL.AttackGraph.Node
  alias MAL.Language.TTC
  alias MAL.Simulation.Distribution
  alias MAL.Simulation.Rng

  @max_finite 1.797_693_134_862_315_7e308

  @type draw :: %{exists: boolean(), duration: float(), fact: boolean()}

  @doc false
  @spec propagate([Node.t()], MapSet.t(non_neg_integer()), %{
          optional(non_neg_integer()) => draw()
        }) ::
          {:ok, %{optional(non_neg_integer()) => float()}} | {:error, String.t()}
  def propagate(nodes, entries, draws) do
    by_id = Map.new(nodes, &{&1.id, &1})
    times = seed_times(nodes, entries, draws)

    ctx = %{
      by_id: by_id,
      children: child_index(nodes),
      draws: draws
    }

    drain(enqueue(times), MapSet.new(), times, ctx)
  end

  # Bridge to MAL.AttackGraph.generate/3: every attack step exists, and a defense
  # is a fact only when the unsampled reachability rule says it is off.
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

  defp child_index(nodes) do
    nodes
    |> Enum.reduce(%{}, fn node, acc ->
      Enum.reduce(node.parents, acc, fn parent, acc ->
        Map.update(acc, parent, [node.id], &[node.id | &1])
      end)
    end)
    |> Map.new(fn {parent, ids} -> {parent, Enum.reverse(ids)} end)
  end

  defp enqueue(times) do
    times
    |> Enum.map(fn {id, time} -> {time, id} end)
    |> :gb_sets.from_list()
  end

  defp drain(queue, final, times, ctx) do
    if :gb_sets.is_empty(queue) do
      {:ok, times}
    else
      take(queue, final, times, ctx)
    end
  end

  defp take(queue, final, times, ctx) do
    {{_time, id}, queue} = :gb_sets.take_smallest(queue)

    if MapSet.member?(final, id) do
      drain(queue, final, times, ctx)
    else
      ctx
      |> spread(id, queue, MapSet.put(final, id), times)
      |> continue(ctx)
    end
  end

  defp continue({:error, _message} = error, _ctx), do: error
  defp continue({queue, final, times}, ctx), do: drain(queue, final, times, ctx)

  defp spread(ctx, parent_id, queue, final, times) do
    ctx.children
    |> Map.get(parent_id, [])
    |> Enum.reduce_while({queue, times}, fn child_id, state ->
      offer(ctx.by_id[child_id], state, final, ctx.draws)
    end)
    |> pack(final)
  end

  defp pack({:error, _message} = error, _final), do: error
  defp pack({queue, times}, final), do: {queue, final, times}

  defp offer(node, {queue, times}, final, draws) do
    case candidate(node, times, final, draws) do
      :later -> {:cont, {queue, times}}
      {:error, message} -> {:halt, {:error, "#{node.step}: #{message}"}}
      {:time, time} -> {:cont, insert(queue, times, node.id, time)}
    end
  end

  defp insert(queue, times, id, time) do
    {:gb_sets.add({time, id}, queue), Map.put(times, id, time)}
  end

  defp candidate(%Node{kind: :and} = node, times, final, draws) do
    and_time(node, times, final, draws)
  end

  defp candidate(node, times, final, draws) do
    or_time(node, times, final, draws)
  end

  defp and_time(%Node{id: id, parents: parents}, times, final, draws) do
    parents = Enum.uniq(parents)

    if draws[id].exists and parents != [] and parents_final?(parents, final) do
      combine(parent_max(parents, times), draws[id].duration, times, id)
    else
      :later
    end
  end

  defp or_time(node, times, final, draws) do
    if MapSet.member?(final, node.id) or not open?(node, draws) do
      :later
    else
      case parent_min(node.parents, times) do
        nil -> :later
        base -> combine(base, own_duration(node, draws), times, id_of(node))
      end
    end
  end

  defp id_of(%Node{id: id}), do: id

  defp parents_final?(parents, final), do: Enum.all?(parents, &MapSet.member?(final, &1))

  defp open?(%Node{kind: kind}, _draws) when kind in [:defense, :existence, :absence], do: true
  defp open?(%Node{id: id}, draws), do: draws[id].exists

  defp own_duration(%Node{kind: kind}, _draws) when kind in [:defense, :existence, :absence],
    do: 0.0

  defp own_duration(%Node{id: id}, draws), do: draws[id].duration

  defp parent_min(parents, times) do
    parents
    |> Enum.flat_map(fn parent ->
      case Map.fetch(times, parent) do
        {:ok, time} -> [time]
        :error -> []
      end
    end)
    |> min_or_nil()
  end

  defp min_or_nil([]), do: nil
  defp min_or_nil(values), do: Enum.min(values)

  defp parent_max(parents, times), do: Enum.max(Enum.map(parents, &Map.fetch!(times, &1)))

  defp combine(base, duration, times, id) do
    case add_time(base, duration) do
      {:error, message} -> {:error, message}
      {:time, time} -> improved(Map.get(times, id), time)
    end
  end

  defp improved(nil, time), do: {:time, time}
  defp improved(old, time) when time < old, do: {:time, time}
  defp improved(_old, _time), do: :later

  defp add_time(base, duration) when base > @max_finite - duration do
    {:error, "a time-to-compromise sample is not finite"}
  end

  defp add_time(base, duration), do: {:time, base + duration}
end
