defmodule MAL.SimulationExact do
  @moduledoc false

  import Bitwise

  @mask_limit 16

  @doc false
  @spec probability(MAL.AttackGraph.t(), non_neg_integer()) :: float()
  def probability(graph, target_id) do
    coins = coins(graph)

    if length(coins) > @mask_limit do
      raise "the exact oracle allows at most #{@mask_limit} coins"
    end

    total = bsl(1, length(coins))

    Enum.reduce(0..(total - 1), 0.0, fn mask, acc ->
      if reached?(graph, coins, mask, target_id), do: acc + weight(coins, mask), else: acc
    end)
  end

  defp coins(graph) do
    Enum.flat_map(graph.nodes, fn node ->
      case uncertain(node) do
        nil -> []
        probability -> [{node.id, probability}]
      end
    end)
  end

  defp uncertain(%{kind: kind, ttc: ttc}) when kind in [:or, :and, :defense] do
    {:ok, tree} = decode(ttc, kind)
    gates = Enum.filter(bernoulli_gates(tree), &(&1 > 0.0 and &1 < 1.0))

    case gates do
      [] -> nil
      [probability] -> probability
      _many -> raise "the exact oracle allows one uncertain Bernoulli per step"
    end
  end

  defp uncertain(_node), do: nil

  defp reached?(graph, coins, mask, target_id) do
    forced =
      Map.new(Enum.with_index(coins), fn {{id, _probability}, index} ->
        {id, band(mask, bsl(1, index)) != 0}
      end)

    exists = Map.new(graph.nodes, &{&1.id, step_exists?(&1, forced)})
    on = Map.new(graph.nodes, &{&1.id, defense_on?(&1, forced)})
    close(graph.nodes, exists, seeds(graph, on)) |> MapSet.member?(target_id)
  end

  defp seeds(graph, on) do
    Enum.reduce(graph.nodes, graph.entries, fn node, acc ->
      if seed?(node, on), do: MapSet.put(acc, node.id), else: acc
    end)
  end

  defp seed?(%{kind: :defense, id: id}, on), do: not on[id]
  defp seed?(%{kind: :existence, existence: true}, _on), do: true
  defp seed?(%{kind: :absence, existence: false}, _on), do: true
  defp seed?(_node, _on), do: false

  defp close(nodes, exists, reached) do
    next =
      Enum.reduce(nodes, reached, fn node, acc ->
        if MapSet.member?(acc, node.id) or arrives?(node, exists, acc) do
          MapSet.put(acc, node.id)
        else
          acc
        end
      end)

    if MapSet.equal?(next, reached), do: reached, else: close(nodes, exists, next)
  end

  defp arrives?(%{kind: :and, id: id, parents: parents}, exists, reached) do
    exists[id] and parents != [] and Enum.all?(parents, &MapSet.member?(reached, &1))
  end

  defp arrives?(%{kind: :or, id: id, parents: parents}, exists, reached) do
    exists[id] and Enum.any?(parents, &MapSet.member?(reached, &1))
  end

  defp arrives?(%{kind: kind, parents: parents}, _exists, reached)
       when kind in [:defense, :existence, :absence] do
    Enum.any?(parents, &MapSet.member?(reached, &1))
  end

  defp step_exists?(%{kind: kind} = node, forced) when kind in [:or, :and] do
    Map.get(forced, node.id, certain?(node))
  end

  defp step_exists?(_node, _forced), do: true

  defp defense_on?(%{kind: :defense} = node, forced) do
    Map.get(forced, node.id, certain?(node))
  end

  defp defense_on?(_node, _forced), do: false

  defp certain?(node) do
    {:ok, tree} = decode(node.ttc, node.kind)
    gates = bernoulli_gates(tree)
    gates == [] or Enum.all?(gates, &(&1 == 1.0))
  end

  defp weight(coins, mask) do
    Enum.reduce(Enum.with_index(coins), 1.0, fn {{_id, probability}, index}, acc ->
      if band(mask, bsl(1, index)) != 0, do: acc * probability, else: acc * (1.0 - probability)
    end)
  end

  defp decode(nil, kind) when kind in [:or, :and], do: {:ok, {:bernoulli, 1.0}}
  defp decode(nil, :defense), do: {:ok, {:bernoulli, 0.0}}

  defp decode(%{"type" => "function", "name" => "Bernoulli", "arguments" => [p]}, _kind) do
    {:ok, {:bernoulli, p * 1.0}}
  end

  defp decode(%{"type" => "function", "name" => name}, _kind)
       when name in ["Enabled", "Instant"] do
    {:ok, {:bernoulli, 1.0}}
  end

  defp decode(%{"type" => "function", "name" => "Disabled"}, _kind), do: {:ok, {:bernoulli, 0.0}}

  defp decode(%{"type" => "multiplication", "lhs" => left, "rhs" => right}, kind) do
    with {:ok, left} <- decode(left, kind), {:ok, right} <- decode(right, kind) do
      {:ok, {:mul, left, right}}
    end
  end

  defp decode(_value, _kind), do: {:ok, :other}

  @doc false
  def bernoulli_gates(:none), do: []
  def bernoulli_gates({:bernoulli, probability}), do: [probability * 1.0]

  def bernoulli_gates({:mul, left, right}) do
    bernoulli_gates(left) ++ bernoulli_gates(right)
  end

  def bernoulli_gates(_tree), do: []

  @doc false
  def exists_bits(tree, bits) do
    {result, []} = bits(tree, bits)
    result
  end

  defp bits({:bernoulli, probability}, [bit | rest]) when probability > 0 and probability < 1 do
    {bit, rest}
  end

  defp bits({:bernoulli, probability}, bits) when probability == 0, do: {false, bits}
  defp bits({:bernoulli, probability}, bits) when probability == 1, do: {true, bits}

  defp bits({:mul, left, right}, bits) do
    {left_ok, bits} = bits(left, bits)
    {right_ok, bits} = bits(right, bits)
    {left_ok and right_ok, bits}
  end

  defp bits(_tree, bits), do: {true, bits}
end
