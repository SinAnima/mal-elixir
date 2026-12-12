defmodule MAL.Language.Langspec do
  @moduledoc false

  alias MAL.Language
  alias MAL.Language.Error
  alias MAL.Language.Reach
  alias MAL.Language.Span
  alias MAL.Language.TTC

  @format "1.0.0"

  @doc false
  @spec load(term(), String.t()) :: {:ok, Language.t()} | {:error, [Error.t()]}
  def load(spec, file) when is_map(spec) and is_binary(file) do
    with :ok <- format(spec, file),
         {:ok, defines} <- defines(spec, file),
         {:ok, categories} <- categories(spec, file),
         {:ok, associations} <- associations(spec, file) do
      defines |> Language.new(categories, associations) |> Language.validate()
    end
  end

  def load(_spec, file) when is_binary(file) do
    {:error, [error(file, "langspec document must be an object")]}
  end

  defp format(%{"formatVersion" => @format}, _file), do: :ok

  defp format(_spec, file) do
    {:error, [error(file, "langspec formatVersion must be #{@format}")]}
  end

  defp defines(%{"defines" => defines}, file) when is_map(defines) do
    defines
    |> Map.to_list()
    |> Enum.sort()
    |> Enum.map(&define_pair(&1, file))
    |> MAL.Fold.collect()
  end

  defp defines(_spec, file), do: {:error, [error(file, "langspec defines must be an object")]}

  defp define_pair({key, value}, file) when is_binary(key) and is_binary(value) do
    {:ok, Language.define(key, value, span: span(file))}
  end

  defp define_pair({key, value}, file) when is_binary(key) and is_number(value) do
    {:ok, Language.define(key, to_string(value), span: span(file))}
  end

  defp define_pair({key, _value}, file) when is_binary(key) do
    {:error, [error(file, "langspec define #{key} must be a string or a number")]}
  end

  defp define_pair(_pair, file),
    do: {:error, [error(file, "langspec define name must be a string")]}

  defp categories(%{"categories" => categories, "assets" => assets}, file)
       when is_list(categories) and is_list(assets) do
    with :ok <- each_object(categories, file, "category"),
         :ok <- each_object(assets, file, "asset"),
         :ok <- known_categories(categories, assets, file) do
      grouped = Enum.group_by(assets, & &1["category"])

      MAL.Fold.collect(
        Enum.map(categories, fn category ->
          category(category, Map.get(grouped, category["name"], []), file)
        end)
      )
    end
  end

  defp categories(_spec, file), do: {:error, [error(file, "langspec categories are missing")]}

  defp each_object(items, file, label) do
    if Enum.all?(items, &is_map/1) do
      :ok
    else
      {:error, [error(file, "langspec #{label} must be an object")]}
    end
  end

  defp known_categories(categories, assets, file) do
    names = categories |> Enum.map(& &1["name"]) |> MapSet.new()

    case Enum.find(assets, &(not MapSet.member?(names, &1["category"]))) do
      nil -> :ok
      asset -> {:error, [error(file, "langspec asset #{label(asset)} is in an unknown category")]}
    end
  end

  defp category(%{"name" => name} = category, assets, file) when is_binary(name) do
    with {:ok, compiled} <- MAL.Fold.collect(Enum.map(assets, &asset(&1, name, file))) do
      {:ok, Language.category(name, compiled, info: meta(category), span: span(file))}
    end
  end

  defp category(_category, _assets, file) do
    {:error, [error(file, "langspec category name must be a string")]}
  end

  defp asset(spec, category, file) do
    name = spec["name"]

    cond do
      not is_binary(name) ->
        {:error, [error(file, "langspec asset name in category #{category} must be a string")]}

      not is_list(spec["attackSteps"]) ->
        {:error, [error(file, "langspec asset #{name} attackSteps must be a list")]}

      not is_list(spec["variables"] || []) ->
        {:error, [error(file, "langspec asset #{name} variables must be a list")]}

      true ->
        build_asset(spec, name, file)
    end
  end

  defp build_asset(spec, name, file) do
    with {:ok, steps} <- MAL.Fold.collect(Enum.map(spec["attackSteps"], &step(&1, name, file))),
         {:ok, lets} <-
           MAL.Fold.collect(Enum.map(spec["variables"] || [], &variable(&1, name, file))) do
      {:ok,
       Language.asset(name, steps,
         abstract: spec["isAbstract"] == true,
         parent: empty(spec["superAsset"]),
         info: meta(spec),
         lets: lets,
         span: span(file)
       )}
    end
  end

  defp variable(%{"name" => name, "stepExpression" => expr}, owner, file) when is_binary(name) do
    case asset_expr(expr) do
      {:ok, compiled} ->
        {:ok, %{name: name, expr: compiled, span: span(file), declared: true, owner: owner}}

      {:error, message} ->
        {:error, [error(file, "langspec asset #{owner} variable #{name} #{message}")]}
    end
  end

  defp variable(_spec, owner, file) do
    {:error, [error(file, "langspec asset #{owner} variable must name a step expression")]}
  end

  defp step(spec, asset, file) when is_map(spec) do
    name = spec["name"]

    if is_binary(name) do
      build_step(spec, asset, name, file)
    else
      {:error, [error(file, "langspec asset #{asset} attack step name must be a string")]}
    end
  end

  defp step(_spec, asset, file) do
    {:error, [error(file, "langspec asset #{asset} attack step must be an object")]}
  end

  defp build_step(spec, asset, name, file) do
    with {:ok, step_kind} <- kind(spec["type"], asset, name, file),
         {:ok, tags} <- tags(spec["tags"] || [], asset, name, file),
         {:ok, compiled_ttc} <- step_ttc(spec["ttc"], asset, name, file),
         {:ok, cia} <- cia(spec["risk"], asset, name, file),
         {:ok, reaches, append} <- reaches(spec["reaches"], asset, name, file),
         {:ok, preconditions} <- preconditions(spec["requires"], asset, name, file) do
      {:ok,
       Language.attack_step(name, step_kind, reaches,
         append: append,
         tags: tags,
         ttc: compiled_ttc,
         cia: cia,
         info: meta(spec),
         preconditions: preconditions,
         span: span(file)
       )}
    end
  end

  defp tags(tags, asset, name, file) when is_list(tags) do
    if Enum.all?(tags, &is_binary/1) do
      {:ok, tags}
    else
      {:error, [error(file, "langspec asset #{asset} attack step #{name} tags must be strings")]}
    end
  end

  defp tags(_tags, asset, name, file) do
    {:error, [error(file, "langspec asset #{asset} attack step #{name} tags must be a list")]}
  end

  defp step_ttc(nil, _asset, _name, _file), do: {:ok, nil}

  defp step_ttc(value, asset, name, file) when is_binary(value) or is_map(value) do
    case TTC.parse(value) do
      {:ok, compiled} ->
        {:ok, compiled}

      {:error, message} ->
        {:error, [error(file, "langspec asset #{asset} attack step #{name} #{message}")]}
    end
  end

  defp step_ttc(_value, asset, name, file) do
    {:error,
     [
       error(
         file,
         "langspec asset #{asset} attack step #{name} time-to-compromise must be an object or a string"
       )
     ]}
  end

  defp cia(nil, _asset, _name, _file), do: {:ok, nil}

  defp cia(%{"isConfidentiality" => c, "isIntegrity" => i, "isAvailability" => a}, _, _, _)
       when is_boolean(c) and is_boolean(i) and is_boolean(a) do
    {:ok, cia_letters([{"C", c}, {"I", i}, {"A", a}])}
  end

  defp cia(_risk, asset, name, file) do
    {:error,
     [error(file, "langspec asset #{asset} attack step #{name} risk must be an object or null")]}
  end

  defp cia_letters(flags) do
    case for {letter, true} <- flags, do: letter do
      [] -> nil
      letters -> Enum.join(letters, ", ")
    end
  end

  defp reaches(nil, _asset, _name, _file), do: {:ok, [], false}

  defp reaches(%{"overrides" => overrides, "stepExpressions" => exprs}, asset, name, file)
       when is_list(exprs) do
    case MAL.Fold.collect(Enum.map(exprs, &reach(&1, asset, name, file))) do
      {:ok, reaches} -> {:ok, reaches, overrides == false}
      {:error, errors} -> {:error, errors}
    end
  end

  defp reaches(_other, asset, name, file) do
    {:error,
     [
       error(
         file,
         "langspec asset #{asset} attack step #{name} reaches are not a step expression"
       )
     ]}
  end

  defp preconditions(nil, _asset, _name, _file), do: {:ok, []}

  defp preconditions(%{"stepExpressions" => exprs}, asset, name, file) when is_list(exprs) do
    MAL.Fold.collect(Enum.map(exprs, &precondition(&1, asset, name, file)))
  end

  defp preconditions(_other, asset, name, file) do
    {:error,
     [error(file, "langspec asset #{asset} attack step #{name} requires must be an object")]}
  end

  defp precondition(expr, asset, name, file) do
    case asset_expr(expr) do
      {:ok, compiled} -> {:ok, %{expr: compiled, span: span(file)}}
      {:error, message} -> {:error, [named(file, asset, name, message)]}
    end
  end

  defp reach(expr, asset, name, file) do
    case peel(expr) do
      {:ok, step, nil} ->
        {:ok, %Reach{step: step, span: span(file)}}

      {:ok, step, {:var, role}} ->
        {:ok, %Reach{step: step, role: role, span: span(file)}}

      {:ok, step, asset_expr} ->
        {:ok, %Reach{step: step, expr: asset_expr, span: span(file)}}

      {:error, message} ->
        {:error, [named(file, asset, name, message)]}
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
      {:ok, step, {set_op(type), left, right}}
    else
      {:ok, _other, _right} -> {:error, "langspec #{type} reaches do not share a step"}
      {:error, message} -> {:error, message}
    end
  end

  defp peel(%{"type" => type}), do: {:error, "langspec expression #{type} is not a reach"}
  defp peel(_other), do: {:error, "langspec expression is not an object"}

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

  defp association(%{"name" => name} = spec, file) when is_binary(name) do
    with {:ok, left} <-
           endpoint(
             spec["leftAsset"],
             spec["leftField"],
             spec["leftMultiplicity"],
             name,
             "left",
             file
           ),
         {:ok, right} <-
           endpoint(
             spec["rightAsset"],
             spec["rightField"],
             spec["rightMultiplicity"],
             name,
             "right",
             file
           ) do
      {:ok, Language.association(name, left, right, info: meta(spec), span: span(file))}
    end
  end

  defp association(spec, file) when is_map(spec) do
    {:error, [error(file, "langspec association name must be a string")]}
  end

  defp association(_spec, file) do
    {:error, [error(file, "langspec association must be an object")]}
  end

  defp endpoint(asset, role, %{"min" => min, "max" => max}, _name, _side, file)
       when is_binary(asset) and is_binary(role) and is_integer(min) and
              (is_integer(max) or is_nil(max)) do
    {:ok,
     Language.endpoint(asset, role, Language.cardinality(min, max, span: span(file)),
       span: span(file)
     )}
  end

  defp endpoint(_asset, _role, _multiplicity, name, side, file) do
    {:error, [error(file, "langspec association #{name} #{side} multiplicity must be an object")]}
  end

  defp kind("or", _asset, _name, _file), do: {:ok, :or}
  defp kind("and", _asset, _name, _file), do: {:ok, :and}
  defp kind("defense", _asset, _name, _file), do: {:ok, :defense}
  defp kind("exist", _asset, _name, _file), do: {:ok, :existence}
  defp kind("notExist", _asset, _name, _file), do: {:ok, :absence}

  defp kind(other, asset, name, file) do
    {:error,
     [
       error(
         file,
         "langspec asset #{asset} attack step #{name} type #{inspect(other)} is unsupported"
       )
     ]}
  end

  defp meta(%{"meta" => meta}) when is_map(meta), do: meta
  defp meta(_other), do: %{}

  defp empty(nil), do: nil
  defp empty(""), do: nil
  defp empty(name), do: name

  defp label(%{"name" => name}) when is_binary(name), do: name
  defp label(_asset), do: "(unnamed)"

  defp named(file, asset, name, message) do
    error(file, "langspec asset #{asset} attack step #{name}: #{message}")
  end

  defp span(file), do: %Span{file: file, line: nil, column: nil}

  defp error(file, message) do
    %Error{construct: "langspec", message: message, span: span(file)}
  end
end
