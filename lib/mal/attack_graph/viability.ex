defmodule MAL.AttackGraph.Viability do
  @moduledoc false

  alias MAL.AttackGraph.Node
  alias MAL.Language.TTC

  @doc false
  @spec calculate([Node.t()], %{optional(non_neg_integer()) => float() | nil}) ::
          MapSet.t(non_neg_integer())
  def calculate(nodes, defenses) when is_list(nodes) and is_map(defenses) do
    by_id = Map.new(nodes, &{&1.id, &1})
    state = Map.new(nodes, &{&1.id, true})

    state =
      nodes
      |> Enum.sort_by(& &1.id)
      |> Enum.reduce(state, fn node, state -> visit(node, state, defenses, by_id) end)

    state
    |> Enum.filter(&elem(&1, 1))
    |> MapSet.new(&elem(&1, 0))
  end

  defp visit(node, state, defenses, by_id) do
    state = Map.put(state, node.id, viable?(node, state, defenses))

    if state[node.id] do
      state
    else
      propagate(node.children, state, defenses, by_id)
    end
  end

  defp propagate(children, state, defenses, by_id) do
    Enum.reduce(children, state, fn child_id, state ->
      child = Map.fetch!(by_id, child_id)
      next = viable?(child, state, defenses)
      if next == state[child_id], do: state, else: carry(child, next, state, defenses, by_id)
    end)
  end

  defp carry(child, true, state, _defenses, _by_id), do: Map.put(state, child.id, true)

  defp carry(child, false, state, defenses, by_id) do
    state |> Map.put(child.id, false) |> then(&propagate(child.children, &1, defenses, by_id))
  end

  defp viable?(%{kind: :defense} = node, _state, defenses), do: not enabled?(node, defenses)
  defp viable?(%{kind: :existence} = node, _state, _defenses), do: node.existence == true
  defp viable?(%{kind: :absence} = node, _state, _defenses), do: node.existence == false
  defp viable?(%{kind: :or, parents: []}, _state, _defenses), do: true
  defp viable?(%{kind: :and, parents: []}, _state, _defenses), do: true

  defp viable?(%{kind: :or, parents: parents}, state, _defenses) do
    Enum.any?(parents, &state[&1])
  end

  defp viable?(%{kind: :and, parents: parents}, state, _defenses) do
    Enum.all?(parents, &state[&1])
  end

  defp enabled?(node, defenses) do
    case Map.get(defenses, node.id) do
      value when value == 1.0 -> true
      nil -> TTC.enabled?(node.ttc)
      _other -> false
    end
  end
end
