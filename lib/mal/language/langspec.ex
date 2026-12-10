defmodule MAL.Language.Langspec do
  @moduledoc false

  alias MAL.Language
  alias MAL.Language.Error
  alias MAL.Language.Reach
  alias MAL.Language.Span

  @format "1.0.0"

  @doc false
  @spec load(map(), String.t()) :: {:ok, Language.t()} | {:error, [Error.t()]}
  def load(spec, file) when is_map(spec) and is_binary(file) do
    with :ok <- format(spec, file),
         {:ok, defines} <- defines(spec, file),
         {:ok, categories} <- categories(spec, file),
         {:ok, associations} <- associations(spec, file) do
      defines |> Language.new(categories, associations) |> Language.validate()
    end
  end

  defp format(%{"formatVersion" => @format}, _file), do: :ok

  defp format(_spec, file) do
    {:error, [error(file, "langspec formatVersion must be #{@format}")]}
  end

  defp defines(%{"defines" => defines}, file) when is_map(defines) do
    compiled =
      defines
      |> Map.to_list()
      |> Enum.sort()
      |> Enum.map(fn {key, value} -> Language.define(key, to_string(value), span: span(file)) end)

    {:ok, compiled}
  end

  defp defines(_spec, file), do: {:error, [error(file, "langspec defines must be an object")]}

  defp categories(%{"categories" => categories, "assets" => assets}, file)
       when is_list(categories) and is_list(assets) do
    grouped = Enum.group_by(assets, & &1["category"])

    MAL.Fold.collect(
      Enum.map(categories, fn category ->
        category(category, Map.get(grouped, category["name"], []), file)
      end)
    )
  end

  defp categories(_spec, file), do: {:error, [error(file, "langspec categories are missing")]}

  defp category(%{"name" => name} = category, assets, file) do
    with {:ok, compiled} <- MAL.Fold.collect(Enum.map(assets, &asset(&1, file))) do
      {:ok, Language.category(name, compiled, info: meta(category), span: span(file))}
    end
  end

  defp asset(spec, file) do
    with {:ok, steps} <- MAL.Fold.collect(Enum.map(spec["attackSteps"], &step(&1, file))),
         {:ok, lets} <-
           MAL.Fold.collect(Enum.map(spec["variables"] || [], &variable(&1, spec["name"], file))) do
      {:ok,
       Language.asset(spec["name"], steps,
         abstract: spec["isAbstract"] == true,
         parent: empty(spec["superAsset"]),
         info: meta(spec),
         lets: lets,
         span: span(file)
       )}
    end
  end

  defp variable(%{"name" => name, "stepExpression" => expr}, owner, file) do
    case asset_expr(expr) do
      {:ok, compiled} ->
        {:ok, %{name: name, expr: compiled, span: span(file), declared: true, owner: owner}}

      {:error, message} ->
        {:error, [error(file, message)]}
    end
  end

  defp step(spec, file) do
    with {:ok, step_kind} <- kind(spec["type"], file),
         {:ok, reaches, append} <- reaches(spec["reaches"], file),
         {:ok, preconditions} <- preconditions(spec["requires"], file) do
      {:ok,
       Language.attack_step(spec["name"], step_kind, reaches,
         append: append,
         tags: spec["tags"] || [],
         ttc: spec["ttc"],
         info: meta(spec),
         preconditions: preconditions,
         span: span(file)
       )}
    end
  end

  defp reaches(nil, _file), do: {:ok, [], false}

  defp reaches(%{"overrides" => overrides, "stepExpressions" => exprs}, file) do
    case MAL.Fold.collect(Enum.map(exprs, &reach(&1, file))) do
      {:ok, reaches} -> {:ok, reaches, overrides == false}
      {:error, errors} -> {:error, errors}
    end
  end

  defp reaches(_other, file),
    do: {:error, [error(file, "langspec reaches are not a step expression")]}

  defp preconditions(nil, _file), do: {:ok, []}

  defp preconditions(%{"stepExpressions" => exprs}, file) do
    MAL.Fold.collect(Enum.map(exprs, &precondition(&1, file)))
  end

  defp precondition(expr, file) do
    case asset_expr(expr) do
      {:ok, compiled} -> {:ok, %{expr: compiled, span: span(file)}}
      {:error, message} -> {:error, [error(file, message)]}
    end
  end

  defp reach(expr, file) do
    case peel(expr) do
      {:ok, step, nil} ->
        {:ok, %Reach{step: step, span: span(file)}}

      {:ok, step, {:var, role}} ->
        {:ok, %Reach{step: step, role: role, span: span(file)}}

      {:ok, step, asset_expr} ->
        {:ok, %Reach{step: step, expr: asset_expr, span: span(file)}}

      {:error, message} ->
        {:error, [error(file, message)]}
    end
  end

  defp peel(%{"type" => "attackStep", "name" => name}), do: {:ok, name, nil}

  defp peel(%{"type" => "collect", "lhs" => lhs, "rhs" => rhs}) do
    with {:ok, step, right} <- peel(rhs),
         {:ok, left} <- asset_expr(lhs) do
      expr = if right, do: {:dot, left, right}, else: left
      {:ok, step, expr}
    end
  end

  defp peel(%{"type" => type, "lhs" => lhs, "rhs" => rhs})
       when type in ["union", "intersection", "difference"] do
    with {:ok, step, left} <- peel(lhs),
         {:ok, ^step, right} <- peel(rhs) do
      {:ok, step, {set_op(type), left_expr(left), left_expr(right)}}
    else
      {:ok, _other, _right} -> {:error, "langspec #{type} reaches do not share a step"}
      {:error, message} -> {:error, message}
    end
  end

  defp peel(%{"type" => type}), do: {:error, "langspec expression #{type} is not a reach"}
  defp peel(_other), do: {:error, "langspec expression is not an object"}

  defp left_expr(nil), do: nil
  defp left_expr({:var, role}), do: {:var, role}
  defp left_expr(expr), do: expr

  defp asset_expr(%{"type" => "field", "name" => name}), do: {:ok, {:var, name}}
  defp asset_expr(%{"type" => "variable", "name" => name}), do: {:ok, {:call, name}}

  defp asset_expr(%{"type" => "collect", "lhs" => lhs, "rhs" => rhs}) do
    with {:ok, left} <- asset_expr(lhs), {:ok, right} <- asset_expr(rhs) do
      {:ok, {:dot, left, right}}
    end
  end

  defp asset_expr(%{"type" => type, "lhs" => lhs, "rhs" => rhs})
       when type in ["union", "intersection", "difference"] do
    with {:ok, left} <- asset_expr(lhs), {:ok, right} <- asset_expr(rhs) do
      {:ok, {set_op(type), left, right}}
    end
  end

  defp asset_expr(%{"type" => "transitive", "stepExpression" => inner}) do
    with {:ok, expr} <- asset_expr(inner), do: {:ok, {:star, expr}}
  end

  defp asset_expr(%{"type" => "subType", "subType" => type, "stepExpression" => inner}) do
    with {:ok, expr} <- asset_expr(inner), do: {:ok, {:filter, expr, type}}
  end

  defp asset_expr(%{"type" => type}), do: {:error, "langspec expression #{type} is unsupported"}
  defp asset_expr(_other), do: {:error, "langspec expression is not an object"}

  defp set_op("union"), do: :union
  defp set_op("intersection"), do: :intersect
  defp set_op("difference"), do: :diff

  defp associations(%{"associations" => associations}, file) when is_list(associations) do
    MAL.Fold.collect(Enum.map(associations, &association(&1, file)))
  end

  defp associations(_spec, file),
    do: {:error, [error(file, "langspec associations must be a list")]}

  defp association(spec, file) do
    {:ok,
     Language.association(
       spec["name"],
       endpoint(spec["leftAsset"], spec["leftField"], spec["leftMultiplicity"], file),
       endpoint(spec["rightAsset"], spec["rightField"], spec["rightMultiplicity"], file),
       info: meta(spec),
       span: span(file)
     )}
  end

  defp endpoint(asset, role, %{"min" => min, "max" => max}, file) do
    Language.endpoint(asset, role, Language.cardinality(min, max, span: span(file)),
      span: span(file)
    )
  end

  defp kind("or", _file), do: {:ok, :or}
  defp kind("and", _file), do: {:ok, :and}
  defp kind("defense", _file), do: {:ok, :defense}
  defp kind("exist", _file), do: {:ok, :existence}
  defp kind("notExist", _file), do: {:ok, :absence}

  defp kind(other, file),
    do: {:error, [error(file, "langspec attack step type #{inspect(other)} is unsupported")]}

  defp meta(%{"meta" => meta}) when is_map(meta), do: meta
  defp meta(_other), do: %{}

  defp empty(nil), do: nil
  defp empty(""), do: nil
  defp empty(name), do: name

  defp span(file), do: %Span{file: file, line: nil, column: nil}

  defp error(file, message) do
    %Error{construct: "langspec", message: message, span: span(file)}
  end
end
