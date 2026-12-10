defmodule MAL.AttackGraph.Ground do
  @moduledoc false

  alias MAL.AttackGraph.Error
  alias MAL.AttackGraph.Node
  alias MAL.Language

  @doc false
  @spec build(MAL.Model.t(), Language.t(), non_neg_integer()) ::
          {:ok, [Node.t()]} | {:error, [Error.t()]}
  def build(model, language, limit) do
    by_id = Map.new(model.assets, &{&1.id, &1})
    drafted = draft(model.assets, language)

    if length(drafted) > limit do
      {:error,
       [
         %Error{
           construct: "limit",
           message: "Attack graph has #{length(drafted)} nodes, limit is #{limit}."
         }
       ]}
    else
      link(drafted, by_id, language)
    end
  end

  defp node_ttc(asset, %{kind: :defense, name: name, ttc: ttc}) do
    case Map.fetch(asset.defenses, name) do
      {:ok, value} ->
        %{"type" => "function", "name" => "Bernoulli", "arguments" => [value * 1.0]}

      :error ->
        ttc
    end
  end

  defp node_ttc(_asset, step), do: step.ttc

  defp draft(assets, language) do
    assets
    |> Enum.sort_by(& &1.id)
    |> Enum.flat_map(fn asset ->
      language
      |> steps(asset.type)
      |> Enum.map(fn step -> {asset, step} end)
    end)
    |> Enum.with_index()
    |> Enum.map(fn {{asset, step}, id} ->
      %Node{
        id: id,
        asset_id: asset.id,
        asset_name: asset.name,
        step: step.name,
        kind: step.kind,
        existence: nil,
        tags: step.tags,
        ttc: node_ttc(asset, step)
      }
    end)
  end

  defp link(nodes, by_id, language) do
    index = Map.new(nodes, &{{&1.asset_id, &1.step}, &1.id})

    Enum.reduce_while(nodes, {:ok, []}, fn node, {:ok, edges} ->
      case children(node, by_id, language, index) do
        {:ok, child_ids} -> {:cont, {:ok, Enum.map(child_ids, &{node.id, &1}) ++ edges}}
        {:error, errors} -> {:halt, {:error, errors}}
      end
    end)
    |> case do
      {:ok, edges} -> {:ok, nodes |> mark_existence(by_id, language) |> attach(edges)}
      {:error, errors} -> {:error, Enum.reverse(errors)}
    end
  end

  defp children(node, by_id, language, index) do
    source = Map.fetch!(by_id, node.asset_id)
    step = Enum.find(steps(language, source.type), &(&1.name == node.step))
    ctx = expr_ctx(by_id, language, source, node.step)

    Enum.reduce_while(step.reaches, {:ok, []}, fn reach, {:ok, ids} ->
      case target_ids(ctx, source, reach, index, node) do
        {:ok, more} -> {:cont, {:ok, more ++ ids}}
        {:error, errors} -> {:halt, {:error, errors}}
      end
    end)
    |> case do
      {:ok, ids} -> {:ok, ids |> Enum.uniq() |> Enum.sort()}
      {:error, _} = error -> error
    end
  end

  defp target_ids(ctx, source, reach, index, node) do
    case assets_of(ctx, [source], reach_expr(reach)) do
      {:ok, assets} -> collect_targets(assets, reach, index, node)
      {:error, errors} -> {:error, errors}
    end
  end

  defp collect_targets(assets, reach, index, node) do
    Enum.reduce_while(assets, {:ok, []}, fn asset, {:ok, ids} ->
      take_target(asset, reach, index, node, ids)
    end)
  end

  defp take_target(asset, reach, index, node, ids) do
    case Map.fetch(index, {asset.id, reach.step}) do
      {:ok, id} ->
        {:cont, {:ok, [id | ids]}}

      :error ->
        {:halt, {:error, [missing_target(node, reach.step, asset.id)]}}
    end
  end

  defp missing_target(node, step, asset_id) do
    %Error{
      construct: "attack_step",
      message:
        "Asset #{node.asset_id} step '#{node.step}' does not reach '#{step}' on asset #{asset_id}.",
      asset_id: node.asset_id,
      step: node.step
    }
  end

  defp reach_expr(%{expr: expr}) when not is_nil(expr), do: expr
  defp reach_expr(%{role: role}) when is_binary(role), do: {:var, role}
  defp reach_expr(_reach), do: nil

  defp attach(nodes, edges) do
    children = Enum.group_by(edges, &elem(&1, 0), &elem(&1, 1))
    parents = Enum.group_by(edges, &elem(&1, 1), &elem(&1, 0))

    Enum.map(nodes, fn node ->
      %{
        node
        | children: children |> Map.get(node.id, []) |> Enum.uniq() |> Enum.sort(),
          parents: parents |> Map.get(node.id, []) |> Enum.uniq() |> Enum.sort()
      }
    end)
  end

  defp steps(language, type) do
    case Language.fetch_asset(language, type) do
      {:ok, asset} -> asset.steps
      :error -> []
    end
  end

  defp mark_existence(nodes, by_id, language) do
    Enum.map(nodes, fn node ->
      %{node | existence: existence(node, by_id, language)}
    end)
  end

  defp existence(node, by_id, language) when node.kind in [:existence, :absence] do
    source = Map.fetch!(by_id, node.asset_id)
    step = Enum.find(steps(language, source.type), &(&1.name == node.step))

    Enum.any?(step.preconditions, fn %{expr: expr} ->
      match?(
        {:ok, [_ | _]},
        assets_of(expr_ctx(by_id, language, source, node.step), [source], expr)
      )
    end)
  end

  defp existence(_node, _by_id, _language), do: nil

  defp expr_ctx(by_id, language, asset, step) do
    %{by_id: by_id, language: language, asset_id: asset.id, step: step, seen: %{}}
  end

  defp assets_of(_ctx, assets, nil), do: {:ok, uniq(assets)}

  defp assets_of(ctx, assets, {:var, role}) do
    found =
      Enum.flat_map(assets, fn asset ->
        ctx.by_id
        |> Map.get(asset.id, asset)
        |> Map.get(:associations, %{})
        |> Map.get(role, [])
        |> Enum.map(&Map.fetch!(ctx.by_id, &1.id))
      end)

    {:ok, uniq(found)}
  end

  defp assets_of(ctx, assets, {:dot, left, right}) do
    with {:ok, lefts} <- assets_of(ctx, assets, left) do
      follow_each(ctx, lefts, right)
    end
  end

  defp assets_of(ctx, assets, {:union, left, right}) do
    with {:ok, lefts} <- assets_of(ctx, assets, left),
         {:ok, rights} <- assets_of(ctx, assets, right) do
      {:ok, uniq(lefts ++ rights)}
    end
  end

  defp assets_of(ctx, assets, {:intersect, left, right}) do
    with {:ok, lefts} <- assets_of(ctx, assets, left),
         {:ok, rights} <- assets_of(ctx, assets, right) do
      ids = MapSet.new(rights, & &1.id)
      {:ok, Enum.filter(lefts, &MapSet.member?(ids, &1.id))}
    end
  end

  defp assets_of(ctx, assets, {:diff, left, right}) do
    with {:ok, lefts} <- assets_of(ctx, assets, left),
         {:ok, rights} <- assets_of(ctx, assets, right) do
      ids = MapSet.new(rights, & &1.id)
      {:ok, Enum.reject(lefts, &MapSet.member?(ids, &1.id))}
    end
  end

  defp assets_of(ctx, assets, {:star, inner}) do
    grow(ctx, uniq(assets), uniq(assets), inner)
  end

  defp assets_of(ctx, assets, {:filter, inner, type}) do
    if Language.fetch_asset(ctx.language, type) == :error do
      {:error,
       [
         %Error{
           construct: "attack_step",
           message: "Asset #{ctx.asset_id} step '#{ctx.step}' filters unknown type '#{type}'.",
           asset_id: ctx.asset_id,
           step: ctx.step
         }
       ]}
    else
      with {:ok, found} <- assets_of(ctx, assets, inner) do
        {:ok, Enum.filter(found, &subtype?(ctx.language, &1.type, type))}
      end
    end
  end

  defp assets_of(ctx, assets, {:call, name}) do
    Enum.reduce_while(assets, {:ok, []}, fn asset, {:ok, acc} ->
      call_let(ctx, asset, name, acc)
    end)
    |> unwrap_uniq()
  end

  defp call_let(ctx, asset, name, acc) do
    key = {asset.id, name}

    if Map.has_key?(ctx.seen, key) do
      {:cont, {:ok, acc}}
    else
      follow_let(ctx, asset, name, key, acc)
    end
  end

  defp follow_let(ctx, asset, name, key, acc) do
    case let_expr(ctx.language, asset.type, name) do
      nil -> {:halt, {:error, [unknown_let(asset, ctx.step, name)]}}
      expr -> eval_let(ctx, asset, expr, key, acc)
    end
  end

  defp eval_let(ctx, asset, expr, key, acc) do
    case assets_of(%{ctx | seen: Map.put(ctx.seen, key, true)}, [asset], expr) do
      {:ok, found} -> {:cont, {:ok, acc ++ found}}
      {:error, _} = error -> {:halt, error}
    end
  end

  defp unknown_let(asset, step, name) do
    %Error{
      construct: "attack_step",
      message: "Asset #{asset.id} step '#{step}' calls unknown let '#{name}'.",
      asset_id: asset.id,
      step: step
    }
  end

  defp follow_each(ctx, assets, expr) do
    Enum.reduce_while(assets, {:ok, []}, fn asset, {:ok, acc} ->
      append_assets(ctx, asset, expr, acc)
    end)
    |> unwrap_uniq()
  end

  defp append_assets(ctx, asset, expr, acc) do
    case assets_of(ctx, [asset], expr) do
      {:ok, found} -> {:cont, {:ok, acc ++ found}}
      {:error, _} = error -> {:halt, error}
    end
  end

  defp grow(ctx, all, frontier, inner) do
    case assets_of(ctx, frontier, inner) do
      {:error, _} = error ->
        error

      {:ok, found} ->
        known = MapSet.new(all, & &1.id)
        new = Enum.reject(found, &MapSet.member?(known, &1.id))

        if new == [] do
          {:ok, all}
        else
          grow(ctx, uniq(all ++ new), uniq(new), inner)
        end
    end
  end

  defp let_expr(language, type, name) do
    case Language.fetch_asset(language, type) do
      {:ok, asset} ->
        case Enum.find(asset.lets, &(&1.name == name)) do
          %{expr: expr} -> expr
          nil -> parent_let(language, asset.parent, name)
        end

      :error ->
        nil
    end
  end

  defp parent_let(_language, nil, _name), do: nil
  defp parent_let(language, parent, name), do: let_expr(language, parent, name)

  defp subtype?(_language, type, type), do: true

  defp subtype?(language, type, expected) do
    case Language.fetch_asset(language, type) do
      {:ok, %{parent: parent}} when is_binary(parent) ->
        parent == expected or subtype?(language, parent, expected)

      _ ->
        false
    end
  end

  defp unwrap_uniq({:ok, assets}), do: {:ok, uniq(assets)}
  defp unwrap_uniq({:error, _} = error), do: error

  defp uniq(assets) do
    assets
    |> Enum.uniq_by(& &1.id)
    |> Enum.sort_by(& &1.id)
  end
end
