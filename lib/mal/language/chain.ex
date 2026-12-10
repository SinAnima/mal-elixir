defmodule MAL.Language.Chain do
  @moduledoc false

  alias MAL.Language.Validator

  @doc false
  @spec children(map(), map(), String.t(), map()) :: map()
  def children(step, index, asset_name, assets) do
    Enum.reduce(step.own_reaches, %{}, fn reach, acc ->
      expr = expr_of(reach)
      target = if expr, do: target(expr, asset_name, index, assets), else: asset_name
      chain = if expr, do: chain(expr, asset_name, index, assets), else: nil
      key = "#{target}:#{reach.step}"
      Map.update(acc, key, [chain], &(&1 ++ [chain]))
    end)
  end

  @doc false
  @spec variables([map()], map(), String.t(), map()) :: map()
  def variables(lets, index, asset_name, assets) do
    lets
    |> Enum.filter(&Map.get(&1, :declared, true))
    |> Map.new(fn let ->
      owner = Map.get(let, :owner) || asset_name

      {let.name,
       %{
         asset: target(let.expr, owner, index, assets),
         chain: chain(let.expr, owner, index, assets)
       }}
    end)
  end

  @doc false
  @spec requires(map(), map(), String.t(), map()) :: [map() | nil]
  def requires(step, index, asset_name, assets) do
    Enum.map(step.own_preconditions, fn %{expr: expr} ->
      chain(expr, asset_name, index, assets)
    end)
  end

  @doc false
  @spec flatten(term(), String.t(), map(), map()) ::
          {:field, String.t() | nil, String.t() | nil, String.t()}
          | {:typed, String.t() | nil, String.t()}
  def flatten({:call, name}, asset_name, index, assets) do
    let = find_let(name, asset_name, assets)
    owner = Map.get(let, :owner) || asset_name
    flatten(let.expr, owner, index, assets)
  end

  def flatten({:var, role}, asset_name, index, _assets) do
    case Validator.lookup(index, asset_name, role) do
      {far, association} -> {:field, far, association.name, role}
      nil -> {:field, nil, nil, role}
    end
  end

  def flatten(expr, asset_name, index, assets) do
    {:typed, target(expr, asset_name, index, assets), root_name(expr)}
  end

  defp root_name({:dot, _, _}), do: "collect"
  defp root_name({:union, _, _}), do: "union"
  defp root_name({:intersect, _, _}), do: "intersection"
  defp root_name({:diff, _, _}), do: "difference"
  defp root_name({:star, _}), do: "transitive"
  defp root_name({:filter, _, _}), do: "subType"

  defp expr_of(%{expr: expr}) when not is_nil(expr), do: expr
  defp expr_of(%{role: role}) when is_binary(role), do: {:var, role}
  defp expr_of(_reach), do: nil

  defp target({:var, role}, asset_name, index, _assets) do
    case Validator.lookup(index, asset_name, role) do
      {far, _association} -> far
      nil -> nil
    end
  end

  defp target({:dot, left, right}, asset_name, index, assets) do
    target(right, target(left, asset_name, index, assets), index, assets)
  end

  defp target({op, left, _right}, asset_name, index, assets)
       when op in [:union, :intersect, :diff] do
    target(left, asset_name, index, assets)
  end

  defp target({:star, inner}, asset_name, index, assets),
    do: target(inner, asset_name, index, assets)

  defp target({:filter, _inner, type}, _asset_name, _index, _assets), do: type

  defp target({:call, name}, asset_name, index, assets) do
    let = find_let(name, asset_name, assets)
    owner = Map.get(let, :owner) || asset_name
    target(let.expr, owner, index, assets)
  end

  defp chain({:var, role}, asset_name, index, _assets) do
    case Validator.lookup(index, asset_name, role) do
      {far, association} ->
        %{type: "field", association: association.name, field: role, asset: far}

      nil ->
        nil
    end
  end

  defp chain({:dot, left, right}, asset_name, index, assets) do
    %{
      type: "collect",
      left: chain(left, asset_name, index, assets),
      right: chain(right, target(left, asset_name, index, assets), index, assets)
    }
  end

  defp chain({op, left, right}, asset_name, index, assets)
       when op in [:union, :intersect, :diff] do
    %{
      type: op_name(op),
      left: chain(left, asset_name, index, assets),
      right: chain(right, asset_name, index, assets)
    }
  end

  defp chain({:star, inner}, asset_name, index, assets) do
    %{type: "transitive", expression: chain(inner, asset_name, index, assets)}
  end

  defp chain({:filter, inner, type}, asset_name, index, assets) do
    %{type: "subType", subtype: type, expression: chain(inner, asset_name, index, assets)}
  end

  defp chain({:call, name}, asset_name, index, assets) do
    let = find_let(name, asset_name, assets)
    owner = Map.get(let, :owner) || asset_name
    chain(let.expr, owner, index, assets)
  end

  defp op_name(:union), do: "union"
  defp op_name(:intersect), do: "intersection"
  defp op_name(:diff), do: "difference"

  defp find_let(name, asset_name, assets) do
    asset = Map.fetch!(assets, asset_name)

    case Enum.find(asset.lets, &(&1.name == name)) do
      nil -> find_let(name, asset.parent, assets)
      let -> let
    end
  end
end
