defmodule MAL.Language.Validator do
  @moduledoc false

  alias MAL.Language
  alias MAL.Language.Asset
  alias MAL.Language.Association
  alias MAL.Language.AttackStep
  alias MAL.Language.Define
  alias MAL.Language.Error
  alias MAL.Language.Expr
  alias MAL.Language.Reach
  alias MAL.Language.TTC.Rules

  @version_pattern ~r/^\d+\.\d+\.\d+/

  @doc """
  Returns the validation errors for `language`, or an empty list.

  ## Arguments

  `language` is a `MAL.Language` struct. Spans may be `nil`.

  ## Returns

  A list of `MAL.Language.Error` sorted with missing spans first, then
  by line and column. The list is empty when the language is accepted.
  Unsupported-syntax errors are not included. `MAL.Language.load_string/2`
  reports those and skips this check when any are present.

  ## Examples

      iex> errors = MAL.Language.Validator.validate(MAL.Language.new([], [], []))
      iex> Enum.map(errors, & &1.construct)
      ["define", "define"]

      iex> language =
      ...>   MAL.Language.new(
      ...>     [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      ...>     [],
      ...>     []
      ...>   )
      iex> MAL.Language.Validator.validate(language)
      []

  """
  @spec validate(Language.t()) :: [Error.t()]
  def validate(%Language{} = language) do
    {_defines, define_errors} = check_defines(language.defines)
    {assets, asset_errors} = check_assets(language)
    {fields, field_errors} = check_fields(language, assets)

    errors =
      define_errors ++
        asset_errors ++
        check_associations(language, assets) ++
        field_errors ++
        check_reaches(language, assets, fields) ++
        ttc_errors(language) ++
        name_errors(language)

    sort_errors(errors)
  end

  @doc """
  Resolves `role` on `asset` to `{target_asset, association}`.

  ## Arguments

  `asset` and `role` are binaries. `role` is the far field registered
  on `asset`: the bracket name on the other side of an association.
  The near role, the bracket name on `asset` itself, does not match.

  ## Returns

  `{target_asset, association}` for the first matching field in
  association order, or `nil`. `target_asset` is the asset named by
  the endpoint whose role equals `role`.

  ## Examples

      iex> left = MAL.Language.endpoint("A", "near", MAL.Language.cardinality(0, nil))
      iex> right = MAL.Language.endpoint("B", "far", MAL.Language.cardinality(0, nil))
      iex> language =
      ...>   MAL.Language.new(
      ...>     [],
      ...>     [],
      ...>     [MAL.Language.association("Rel", left, right)]
      ...>   )
      iex> {target, association} = MAL.Language.Validator.resolve_role(language, "A", "far")
      iex> {target, association.name}
      {"B", "Rel"}
      iex> MAL.Language.Validator.resolve_role(language, "A", "near")
      nil

  """
  @spec resolve_role(Language.t(), String.t(), String.t()) ::
          {String.t(), Association.t()} | nil
  def resolve_role(%Language{} = language, asset, role)
      when is_binary(asset) and is_binary(role) do
    language
    |> field_index()
    |> lookup(asset, role)
  end

  @doc """
  Resolves `role` using a `field_index/1` result.

  ## Arguments

  `index` is the map returned by `field_index/1`. `asset` and `role`
  are binaries. `role` is a far field on `asset`.

  ## Returns

  `{target_asset, association}` or `nil`.

  ## Examples

      iex> left = MAL.Language.endpoint("A", "near", MAL.Language.cardinality(0, nil))
      iex> right = MAL.Language.endpoint("B", "far", MAL.Language.cardinality(0, nil))
      iex> language = MAL.Language.new([], [], [MAL.Language.association("Rel", left, right)])
      iex> index = MAL.Language.Validator.field_index(language)
      iex> {target, _association} = MAL.Language.Validator.lookup(index, "B", "near")
      iex> target
      "A"
      iex> MAL.Language.Validator.lookup(index, "A", "missing")
      nil

  """
  @spec lookup(%{optional(String.t()) => [{String.t(), Association.t()}]}, String.t(), String.t()) ::
          {String.t(), Association.t()} | nil
  def lookup(index, asset, role) when is_map(index) and is_binary(asset) and is_binary(role) do
    index
    |> Map.get(asset, [])
    |> match_role(role)
  end

  @doc """
  Lists the far roles registered on each asset, in association order.

  ## Arguments

  `language` is a `MAL.Language` struct.

  ## Returns

  A map from asset name to a list of `{field, association}`. The field
  is the role on the other side. A self-association contributes both
  of its roles. The list follows association order.

  ## Examples

      iex> left = MAL.Language.endpoint("A", "near", MAL.Language.cardinality(0, nil))
      iex> right = MAL.Language.endpoint("B", "far", MAL.Language.cardinality(0, nil))
      iex> language = MAL.Language.new([], [], [MAL.Language.association("Rel", left, right)])
      iex> index = MAL.Language.Validator.field_index(language)
      iex> {hd(index["A"]) |> elem(0), hd(index["B"]) |> elem(0)}
      {"far", "near"}

  """
  @spec field_index(Language.t()) :: %{
          optional(String.t()) => [{String.t(), Association.t()}]
        }
  def field_index(%Language{} = language) do
    language.associations
    |> Enum.reduce(%{}, fn association, index ->
      index
      |> prepend_field(association.left.asset, association.right.role, association)
      |> prepend_field(association.right.asset, association.left.role, association)
    end)
    |> Map.new(fn {asset, fields} -> {asset, Enum.reverse(fields)} end)
    |> inherit_fields(language)
  end

  defp check_defines(defines) do
    {map, errors} =
      Enum.reduce(defines, {%{}, []}, fn %Define{} = define, {map, errors} ->
        cond do
          define.key in ["id", "version"] ->
            {Map.put(map, define.key, define), errors}

          Map.has_key?(map, define.key) ->
            prev = Map.fetch!(map, define.key)

            error =
              error(
                "define",
                "Define '#{define.key}' previously defined" <> at_line(prev.span, " at line "),
                define.span
              )

            {map, [error | errors]}

          true ->
            {Map.put(map, define.key, define), errors}
        end
      end)

    {map, Enum.reverse(errors) ++ required_define(map, "id") ++ required_define(map, "version")}
  end

  defp required_define(map, "id") do
    case Map.get(map, "id") do
      nil ->
        [error("define", ~s(Missing required define '#id: ""'), nil)]

      %Define{value: ""} ->
        [error("define", "Define 'id' cannot be empty", nil)]

      %Define{} ->
        []
    end
  end

  defp required_define(map, "version") do
    case Map.get(map, "version") do
      nil ->
        [error("define", ~s(Missing required define '#version: ""'), nil)]

      %Define{value: value} ->
        if Regex.match?(@version_pattern, value) do
          []
        else
          [
            error(
              "define",
              "Define 'version' must be valid semantic versioning without pre-release identifier and build metadata",
              nil
            )
          ]
        end
    end
  end

  defp check_assets(language) do
    Enum.reduce(Language.categories(language), {%{}, []}, &check_category/2)
  end

  defp check_category(category, {assets, errors}) do
    Enum.reduce(category.assets, {assets, errors}, &check_one_asset/2)
  end

  defp check_one_asset(asset, {assets, errors}) do
    case Map.get(assets, asset.name) do
      nil ->
        {Map.put(assets, asset.name, asset), errors ++ step_errors(asset) ++ let_dupes(asset)}

      %Asset{} = prev ->
        message = "Asset '#{asset.name}' previously defined" <> at_line(prev.span, " at ")
        {assets, [error("asset", message, asset.span) | errors]}
    end
  end

  defp step_errors(%Asset{} = asset) do
    {errors, _seen} =
      Enum.reduce(asset.steps, {[], %{}}, fn %AttackStep{} = step, {errors, seen} ->
        case Map.get(seen, step.name) do
          nil ->
            {errors, Map.put(seen, step.name, step)}

          %AttackStep{} = prev ->
            message =
              "Attack step '#{step.name}' previously defined" <> at_line(prev.span, " at ")

            {[error("attack_step", message, step.span) | errors], seen}
        end
      end)

    Enum.reverse(errors)
  end

  defp check_associations(language, assets) do
    Enum.flat_map(language.associations, fn %Association{} = association ->
      left = association.left.asset
      right = association.right.asset

      cond do
        not Map.has_key?(assets, left) ->
          [error("association", "Left asset '#{left}' is not defined", association.span)]

        not Map.has_key?(assets, right) ->
          [
            error(
              "association",
              "Right asset '#{left}' is not defined. The missing asset is '#{right}'.",
              association.span
            )
          ]

        true ->
          []
      end
    end)
  end

  defp check_fields(language, assets) do
    Enum.reduce(language.associations, {%{}, []}, fn association, {index, errors} ->
      {index, errors} =
        consider_field(
          index,
          errors,
          assets,
          association.left.asset,
          association.right.role,
          association
        )

      consider_field(
        index,
        errors,
        assets,
        association.right.asset,
        association.left.role,
        association
      )
    end)
    |> then(fn {index, errors} ->
      index = Map.new(index, fn {asset, fields} -> {asset, Enum.reverse(fields)} end)
      {inherit_fields(index, assets), Enum.reverse(errors)}
    end)
  end

  defp inherit_fields(index, %Language{} = language) do
    assets = Map.new(Language.assets(language), &{&1.name, &1})
    inherit_fields(index, assets)
  end

  defp inherit_fields(index, assets) when is_map(assets) do
    names = MapSet.union(MapSet.new(Map.keys(index)), MapSet.new(Map.keys(assets)))

    Map.new(names, fn name -> {name, collect_fields(index, assets, name)} end)
  end

  defp collect_fields(index, assets, name) do
    own = Map.get(index, name, [])

    case assets[name] do
      %{parent: parent} when is_binary(parent) ->
        own ++ collect_fields(index, assets, parent)

      _other ->
        own
    end
  end

  defp consider_field(index, errors, assets, asset, field, association) do
    if Map.has_key?(assets, asset) do
      classify_field(index, errors, assets, asset, field, association)
    else
      {index, errors}
    end
  end

  defp classify_field(index, errors, assets, asset, field, association) do
    fields = Map.get(index, asset, [])

    cond do
      previous = previous_field(fields, field) ->
        message =
          "Field #{asset}.#{field} previously defined" <> at_line(previous.span, " at ")

        {index, [error("field", message, association.span) | errors]}

      step = step_named(assets, asset, field) ->
        message =
          "Field #{field} previously defined as an attack step" <> at_line(step.span, " at ")

        {index, [error("field", message, association.span) | errors]}

      true ->
        updated = Map.update(index, asset, [{field, association}], &[{field, association} | &1])
        {updated, errors}
    end
  end

  defp previous_field(fields, field) do
    Enum.find_value(fields, fn
      {^field, association} -> association
      {_name, _association} -> nil
    end)
  end

  defp prepend_field(index, asset, field, association) do
    Map.update(index, asset, [{field, association}], &[{field, association} | &1])
  end

  defp check_reaches(language, assets, fields) do
    language
    |> Language.assets()
    |> Enum.uniq_by(& &1.name)
    |> Enum.flat_map(&reach_errors(assets, fields, &1))
  end

  defp reach_errors(assets, fields, asset) do
    let_errors(assets, fields, asset) ++
      Enum.flat_map(asset.steps, fn step ->
        Enum.flat_map(step.reaches, &check_reach(assets, fields, asset, step, &1)) ++
          precondition_errors(assets, fields, asset, step)
      end)
  end

  defp check_reach(assets, fields, asset, _step, %Reach{expr: expr, step: target} = reach)
       when not is_nil(expr) do
    case Expr.check(expr, asset.name, target, assets, fields) do
      :ok -> []
      {:error, message} -> [error(reach_construct(message), message, reach.span)]
    end
  end

  defp check_reach(
         assets,
         _fields,
         asset,
         _step,
         %Reach{role: nil, expr: nil, step: target} = reach
       ) do
    if step_named(assets, asset.name, target) do
      []
    else
      [missing_step(asset.name, target, reach.span)]
    end
  end

  defp check_reach(
         assets,
         fields,
         asset,
         step,
         %Reach{role: role, expr: nil, step: target} = reach
       ) do
    case match_role(Map.get(fields, asset.name, []), role) do
      nil ->
        suffix =
          case step.span do
            %{line: line} ->
              "\nLine #{line}: All expressions in reaches ('->') must point to a valid attack step"

            _ ->
              ""
          end

        message = "Field '#{role}' not defined for asset '#{asset.name}'" <> suffix

        [error("field", message, reach.span)]

      {target_asset, _association} ->
        if step_named(assets, target_asset, target) do
          []
        else
          [missing_step(target_asset, target, reach.span)]
        end
    end
  end

  defp match_role(entries, role) do
    Enum.find_value(entries, fn
      {^role, association} -> {target_asset(association, role), association}
      {_field, _association} -> nil
    end)
  end

  defp target_asset(association, role) do
    if association.left.role == role do
      association.left.asset
    else
      association.right.asset
    end
  end

  defp step_named(assets, asset_name, step_name) do
    case Map.get(assets, asset_name) do
      %Asset{steps: steps} -> Enum.find(steps, &(&1.name == step_name))
      nil -> nil
    end
  end

  defp precondition_errors(assets, fields, asset, step) do
    Enum.flat_map(step.preconditions, fn %{expr: expr, span: span} ->
      case Expr.types_of(expr, asset.name, assets, fields) do
        {:ok, _types} -> []
        {:error, message} -> [error("precondition", message, span || step.span)]
      end
    end)
  end

  defp let_errors(assets, fields, asset) do
    Enum.flat_map(asset.lets, fn let ->
      case Expr.types_of(let.expr, asset.name, assets, fields) do
        {:ok, _types} -> []
        {:error, message} -> [error("let", message, let.span)]
      end
    end)
  end

  defp let_dupes(%Asset{} = asset) do
    {errors, _seen} =
      Enum.reduce(asset.lets, {[], %{}}, fn let, {errors, seen} ->
        case Map.get(seen, let.name) do
          nil ->
            {errors, Map.put(seen, let.name, let)}

          prev ->
            message = "Let '#{let.name}' previously defined" <> at_line(prev.span, " at ")
            {[error("let", message, let.span) | errors], seen}
        end
      end)

    Enum.reverse(errors)
  end

  defp reach_construct("Field" <> _rest), do: "field"
  defp reach_construct("Attack step" <> _rest), do: "attack_step"
  defp reach_construct(_message), do: "reach"

  defp missing_step(asset, step, span) do
    error(
      "attack_step",
      "Attack step '#{step}' not defined for asset '#{asset}'",
      span
    )
  end

  defp name_errors(language) do
    define_names =
      Enum.flat_map(language.defines, fn define ->
        name_error(define.key, define.span)
      end)

    asset_names =
      Enum.flat_map(Language.assets(language), fn asset ->
        name_error(asset.name, asset.span) ++
          Enum.flat_map(asset.steps, fn step ->
            name_error(step.name, step.span) ++
              Enum.flat_map(step.reaches, fn reach ->
                name_error(reach.role, reach.span) ++ name_error(reach.step, reach.span)
              end)
          end)
      end)

    association_names =
      Enum.flat_map(language.associations, fn association ->
        name_error(association.name, association.span) ++
          endpoint_names(association.left) ++ endpoint_names(association.right)
      end)

    define_names ++ asset_names ++ association_names
  end

  defp endpoint_names(endpoint) do
    name_error(endpoint.asset, endpoint.span) ++ name_error(endpoint.role, endpoint.span)
  end

  defp name_error(nil, _span), do: []

  defp name_error(name, span) do
    if Regex.match?(~r/\A[A-Za-z0-9_]+\z/, name) do
      []
    else
      [error("name", "invalid MAL name: #{inspect(name)}", span)]
    end
  end

  defp at_line(%{line: line}, prefix), do: prefix <> to_string(line)
  defp at_line(_span, _prefix), do: ""

  defp sort_errors(errors) do
    Enum.sort_by(errors, fn
      %Error{span: nil} -> {0, 0, 0}
      %Error{span: span} -> {1, span.line, span.column || 0}
    end)
  end

  defp ttc_errors(language) do
    Enum.flat_map(Language.assets(language), fn asset ->
      Enum.flat_map(asset.steps, &ttc_error(asset.name, &1))
    end)
  end

  defp ttc_error(asset, step) do
    case Rules.reject(step.kind, step.ttc, asset, step.name) do
      nil -> []
      message -> [error("ttc", message, step.span)]
    end
  end

  defp error(construct, message, span) do
    %Error{construct: construct, message: message, span: span}
  end
end
