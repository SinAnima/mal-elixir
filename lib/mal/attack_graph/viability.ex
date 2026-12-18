defmodule MAL.AttackGraph.Viability do
  @moduledoc false

  alias MAL.AttackGraph.Node
  alias MAL.Language.TTC

  @doc false
  @spec calculate([Node.t()], %{optional(non_neg_integer()) => float() | nil}) ::
          MapSet.t(non_neg_integer())
  @spec calculate(
          [Node.t()],
          %{optional(non_neg_integer()) => float() | nil},
          MapSet.t(non_neg_integer())
        ) ::
          MapSet.t(non_neg_integer())
  def calculate(nodes, defenses, impossible \\ MapSet.new())
      when is_list(nodes) and is_map(defenses) do
    by_id = Map.new(nodes, &{&1.id, &1})
    state = Map.new(nodes, &{&1.id, true})

    state =
      nodes
      |> Enum.sort_by(& &1.id)
      |> Enum.reduce(state, fn node, state -> visit(node, state, defenses, by_id, impossible) end)

    state
    |> Enum.filter(&elem(&1, 1))
    |> MapSet.new(&elem(&1, 0))
  end

  defp visit(node, state, defenses, by_id, impossible) do
    state = Map.put(state, node.id, viable?(node, state, defenses, impossible))

    if state[node.id] do
      state
    else
      propagate(node.children, state, defenses, by_id, impossible)
    end
  end

  defp propagate(children, state, defenses, by_id, impossible) do
    Enum.reduce(children, state, fn child_id, state ->
      follow(Map.fetch(by_id, child_id), state, defenses, by_id, impossible)
    end)
  end

  defp follow(:error, state, _defenses, _by_id, _impossible), do: state

  defp follow({:ok, child}, state, defenses, by_id, impossible) do
    next = viable?(child, state, defenses, impossible)

    if next == state[child.id],
      do: state,
      else: carry(child, next, state, defenses, by_id, impossible)
  end

  defp carry(child, true, state, _defenses, _by_id, _impossible),
    do: Map.put(state, child.id, true)

  defp carry(child, false, state, defenses, by_id, impossible) do
    state = Map.put(state, child.id, false)
    propagate(child.children, state, defenses, by_id, impossible)
  end

  defp viable?(node, state, defenses, impossible) do
    if MapSet.member?(impossible, node.id) do
      false
    else
      viable_kind?(node, state, defenses)
    end
  end

  defp viable_kind?(%{kind: :defense} = node, _state, defenses), do: not enabled?(node, defenses)
  defp viable_kind?(%{kind: :existence} = node, _state, _defenses), do: node.existence == true
  defp viable_kind?(%{kind: :absence} = node, _state, _defenses), do: node.existence == false
  defp viable_kind?(%{kind: :or, parents: []}, _state, _defenses), do: true
  defp viable_kind?(%{kind: :and, parents: []}, _state, _defenses), do: true

  defp viable_kind?(%{kind: :or, parents: parents}, state, _defenses) do
    Enum.any?(parents, &state[&1])
  end

  defp viable_kind?(%{kind: :and, parents: parents}, state, _defenses) do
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
