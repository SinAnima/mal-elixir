defmodule MAL.Language.Inheritance do
  @moduledoc false

  alias MAL.Language
  alias MAL.Language.Error

  @doc false
  @spec resolve(Language.t()) :: {:ok, Language.t()} | {:error, [Error.t()]}
  def resolve(%Language{} = language) do
    listed = Language.assets(language)
    names = Enum.map(listed, & &1.name)

    if length(names) != length(Enum.uniq(names)) do
      {:ok, language}
    else
      assets = Map.new(listed, &{&1.name, &1})

      case resolve_all(assets) do
        {:ok, resolved} -> {:ok, put_assets(language, resolved)}
        {:error, errors} -> {:error, errors}
      end
    end
  end

  defp resolve_all(assets) do
    Enum.reduce_while(Map.keys(assets), {:ok, %{}}, fn name, {:ok, memo} ->
      case resolve_one(name, assets, memo, []) do
        {:ok, memo} -> {:cont, {:ok, memo}}
        {:error, errors} -> {:halt, {:error, errors}}
      end
    end)
  end

  defp resolve_one(name, assets, memo, stack) do
    cond do
      Map.has_key?(memo, name) ->
        {:ok, memo}

      name in stack ->
        {:error, [cycle_error(assets, name)]}

      true ->
        asset = Map.fetch!(assets, name)

        case asset.parent do
          nil ->
            {:ok, Map.put(memo, name, asset)}

          parent ->
            resolve_parent(asset, parent, assets, memo, stack)
        end
    end
  end

  defp resolve_parent(asset, parent, assets, memo, stack) do
    if Map.has_key?(assets, parent) do
      merge_parent(asset, parent, assets, memo, stack)
    else
      {:error, [missing_parent(asset)]}
    end
  end

  defp merge_parent(asset, parent, assets, memo, stack) do
    case resolve_one(parent, assets, memo, [asset.name | stack]) do
      {:ok, memo} -> {:ok, Map.put(memo, asset.name, merge(asset, Map.fetch!(memo, parent)))}
      {:error, errors} -> {:error, errors}
    end
  end

  defp merge(child, parent) do
    %{
      child
      | steps: merge_steps(parent, child.steps),
        lets: merge_lets(parent.lets, child.lets)
    }
  end

  defp merge_steps(parent, child_steps) do
    copied = Enum.map(parent.steps, &copy_step(&1, parent.name))

    Enum.reduce(child_steps, copied, fn child, acc ->
      overlay_step(acc, child, parent.name, Enum.find_index(acc, &(&1.name == child.name)))
    end)
  end

  defp copy_step(step, parent_name) do
    %{
      step
      | overrides: false,
        inherits: "#{parent_name}:#{step.name}",
        own_reaches: [],
        own_preconditions: []
    }
  end

  defp overlay_step(steps, child, _parent_name, nil), do: steps ++ [%{child | append: false}]

  defp overlay_step(steps, child, parent_name, index) do
    parent_step = Enum.at(steps, index)
    List.replace_at(steps, index, combined_step(parent_step, child, parent_name))
  end

  defp combined_step(_parent_step, %{overrides: true} = child, _parent_name) do
    %{child | append: false, inherits: nil}
  end

  defp combined_step(parent_step, %{own_reaches: [_ | _]} = child, parent_name) do
    inherit_fields(parent_step, child, parent_name, parent_step.reaches ++ child.own_reaches)
  end

  defp combined_step(parent_step, child, parent_name) do
    inherit_fields(parent_step, child, parent_name, parent_step.reaches)
  end

  defp inherit_fields(parent_step, child, parent_name, reaches) do
    %{
      child
      | reaches: reaches,
        own_reaches: child.own_reaches,
        append: false,
        overrides: false,
        inherits: "#{parent_name}:#{child.name}",
        tags: child.tags ++ parent_step.tags,
        info: Map.merge(child.info, parent_step.info),
        preconditions: child.own_preconditions ++ parent_step.preconditions,
        own_preconditions: child.own_preconditions
    }
  end

  defp merge_lets(parent_lets, child_lets) do
    replaced = Map.new(child_lets, &{&1.name, Map.put(&1, :declared, true)})
    parent_names = MapSet.new(parent_lets, & &1.name)

    kept =
      Enum.map(parent_lets, fn let ->
        Map.get(replaced, let.name, Map.put(let, :declared, false))
      end)

    extra =
      child_lets
      |> Enum.reject(&MapSet.member?(parent_names, &1.name))
      |> Enum.map(&Map.put(&1, :declared, true))

    kept ++ extra
  end

  defp put_assets(language, resolved) do
    categories =
      Enum.map(language.categories, fn category ->
        %{category | assets: Enum.map(category.assets, &Map.fetch!(resolved, &1.name))}
      end)

    %{language | categories: categories}
  end

  defp missing_parent(asset) do
    %Error{
      construct: "extends",
      message: "Asset '#{asset.name}' extends undefined asset '#{asset.parent}'",
      span: asset.span
    }
  end

  defp cycle_error(assets, name) do
    asset = Map.fetch!(assets, name)

    %Error{
      construct: "extends",
      message: "Asset '#{name}' is part of an inheritance cycle",
      span: asset.span
    }
  end
end
