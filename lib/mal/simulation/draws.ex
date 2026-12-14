defmodule MAL.Simulation.Draws do
  @moduledoc false

  alias MAL.Simulation.Distribution
  alias MAL.Simulation.Error

  @doc false
  @spec plan(MAL.AttackGraph.t(), :all | list()) ::
          {:ok, map()} | {:error, [Error.t()]}
  def plan(graph, target_spec) do
    with {:ok, targets} <- targets(graph, target_spec) do
      by_id = Map.new(graph.nodes, &{&1.id, &1})
      ancestors = ancestors(Enum.map(targets, & &1.id), by_id, MapSet.new())
      decode(graph.nodes, ancestors, targets)
    end
  end

  defp targets(graph, :all) do
    case Enum.filter(graph.nodes, &(&1.kind in [:or, :and])) do
      [] -> {:error, [error("the graph has no attack step to estimate", nil, nil)]}
      nodes -> {:ok, nodes}
    end
  end

  defp targets(graph, specs) when is_list(specs) and specs != [] do
    specs
    |> Enum.reduce_while({:ok, []}, fn spec, {:ok, acc} ->
      case fetch(graph, spec) do
        {:ok, node} -> {:cont, {:ok, [node | acc]}}
        :error -> {:halt, {:error, [missing(spec)]}}
      end
    end)
    |> reverse_targets()
  end

  defp targets(_graph, _specs),
    do: {:error, [error("targets must be a non-empty list", nil, nil)]}

  defp reverse_targets({:ok, nodes}), do: {:ok, Enum.reverse(nodes)}
  defp reverse_targets(error), do: error

  defp fetch(graph, id) when is_integer(id) do
    case Enum.find(graph.nodes, &(&1.id == id)) do
      nil -> :error
      node -> {:ok, node}
    end
  end

  defp fetch(graph, {asset_id, step}) when is_integer(asset_id) and is_binary(step) do
    case Enum.find(graph.nodes, &(&1.asset_id == asset_id and &1.step == step)) do
      nil -> :error
      node -> {:ok, node}
    end
  end

  defp fetch(_graph, _spec), do: :error

  defp missing(id) when is_integer(id), do: error("target node #{id} was not found", nil, nil)

  defp missing({asset_id, step}) when is_integer(asset_id) and is_binary(step) do
    error("target #{asset_id}.#{step} was not found", asset_id, step)
  end

  defp missing(spec), do: error("target #{inspect(spec)} was not found", nil, nil)

  defp ancestors([], _by_id, seen), do: seen

  defp ancestors([id | rest], by_id, seen) do
    if MapSet.member?(seen, id) do
      ancestors(rest, by_id, seen)
    else
      node = Map.fetch!(by_id, id)
      ancestors(node.parents ++ rest, by_id, MapSet.put(seen, id))
    end
  end

  defp decode(nodes, ancestors, targets) do
    {trees, errors} = Enum.reduce(nodes, {%{}, []}, &accumulate/2)
    selected = ancestor_errors(errors, ancestors)

    if selected == [] do
      {:ok, %{targets: targets, trees: trees}}
    else
      {:error, selected}
    end
  end

  defp accumulate(node, {trees, errors}) do
    case Distribution.decode(node.ttc, node.kind) do
      {:ok, tree} -> {Map.put(trees, node.id, tree), errors}
      {:error, message} -> {trees, [{node, message} | errors]}
    end
  end

  defp ancestor_errors(errors, ancestors) do
    Enum.flat_map(errors, fn {node, message} ->
      if MapSet.member?(ancestors, node.id) do
        [error(message, node.asset_id, node.step)]
      else
        []
      end
    end)
  end

  defp error(message, asset_id, step) do
    %Error{construct: "simulation", message: message, asset_id: asset_id, step: step}
  end
end
