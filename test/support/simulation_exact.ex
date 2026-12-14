defmodule MAL.SimulationExact do
  @moduledoc false

  import Bitwise

  alias MAL.Language.TTC
  alias MAL.Simulation.Distribution
  alias MAL.Simulation.Trial

  @doc false
  @spec probability(MAL.AttackGraph.t(), non_neg_integer()) :: float()
  def probability(graph, target_id) do
    coins = coins(graph)
    total = bsl(1, length(coins))

    hits =
      Enum.count(0..(total - 1), fn mask ->
        {:ok, times} = Trial.propagate(graph.nodes, graph.entries, draws(graph, coins, mask))
        Map.has_key?(times, target_id)
      end)

    hits / total
  end

  defp coins(graph) do
    Enum.flat_map(graph.nodes, fn node ->
      case uncertain(node) do
        nil -> []
        probability -> [{node.id, probability}]
      end
    end)
  end

  defp uncertain(%{kind: kind, ttc: ttc} = _node) when kind in [:or, :and] do
    {:ok, tree} = Distribution.decode(ttc, kind)
    gates = Enum.filter(Distribution.bernoulli_gates(tree), &(&1 > 0 and &1 < 1))

    case gates do
      [] -> nil
      [probability] -> probability
      _many -> raise "the exact oracle allows one uncertain Bernoulli per step"
    end
  end

  defp uncertain(_node), do: nil

  defp draws(graph, coins, mask) do
    forced =
      Map.new(Enum.with_index(coins), fn {{id, _probability}, index} ->
        {id, band(mask, bsl(1, index)) != 0}
      end)

    Map.new(graph.nodes, &{&1.id, draw(&1, graph.defenses, forced)})
  end

  defp draw(%{kind: :defense} = node, defenses, _forced) do
    %{exists: true, duration: 0.0, fact: defense_fact?(node, defenses)}
  end

  defp draw(%{kind: kind}, _defenses, _forced) when kind in [:existence, :absence] do
    %{exists: true, duration: 0.0, fact: false}
  end

  defp draw(%{kind: kind, ttc: ttc} = node, _defenses, forced) when kind in [:or, :and] do
    {:ok, tree} = Distribution.decode(ttc, kind)

    %{
      exists: Map.get(forced, node.id, certain?(tree)),
      duration: 1.0,
      fact: false
    }
  end

  defp certain?(tree) do
    Distribution.bernoulli_gates(tree) |> Enum.all?(&(&1 == 1.0))
  end

  defp defense_fact?(node, defenses) do
    case Map.get(defenses, node.id) do
      value when value == 0.0 -> true
      value when is_number(value) and value > 0.0 and value <= 1.0 -> false
      nil -> TTC.disabled?(node.ttc)
      _other -> false
    end
  end
end
