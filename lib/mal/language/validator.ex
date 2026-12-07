defmodule MAL.Language.Validator do
  @moduledoc """
  Checks a parsed language against the mal-toolbox 2.11.0 rules used
  for this subset.

  Messages match the compiler text. Line numbers in those messages are
  1-based. mal-toolbox prints the 0-based tree-sitter row, so a
  diagnostic that names a line differs by one from the Python tool.
  The right-asset failure repeats the left asset's name, which is what
  mal-toolbox 2.11.0 raises.
  """

  alias MAL.Language
  alias MAL.Language.Asset
  alias MAL.Language.Association
  alias MAL.Language.AttackStep
  alias MAL.Language.Define
  alias MAL.Language.Error
  alias MAL.Language.Reach

  @version_pattern ~r/^\d+\.\d+\.\d+/

  @doc """
  Returns the validation errors for `language`, or an empty list.

  Unsupported-syntax errors are not included; `MAL.Language.Parser`
  reports those separately.
  """
  @spec validate(Language.t()) :: [Error.t()]
  def validate(%Language{} = language) do
    {defines, define_errors} = check_defines(language.defines)
    {assets, asset_errors} = check_assets(language)
    {fields, field_errors} = check_fields(language, assets)

    define_errors ++
      asset_errors ++
      check_associations(language, assets) ++
      field_errors ++
      check_reaches(language, assets, fields, defines)
  end

  @doc """
  Resolves `role` on `asset` to `{target_asset, association}`.

  Associations are tried in source order. The first one whose left or
  right role equals `role` wins, which is the mal-toolbox field walk.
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

  The list entry is `{field, association}`. A self-association contributes
  both of its far roles.
  """
  @spec field_index(Language.t()) :: %{
          optional(String.t()) => [{String.t(), Association.t()}]
        }
  def field_index(%Language{} = language) do
    names = language |> Language.assets() |> Enum.map(& &1.name)

    Enum.reduce(names, %{}, fn asset, index ->
      Enum.reduce(language.associations, index, fn association, index ->
        index
        |> add_field(asset, association.left.asset, association.right.role, association)
        |> add_field(asset, association.right.asset, association.left.role, association)
      end)
    end)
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
                "Define '#{define.key}' previously defined at line #{prev.span.line}",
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
        {Map.put(assets, asset.name, asset), errors ++ step_errors(asset)}

      %Asset{} = prev ->
        message = "Asset '#{asset.name}' previously defined at #{prev.span.line}"
        {assets, errors ++ [error("asset", message, asset.span)]}
    end
  end

  defp step_errors(%Asset{} = asset) do
    {errors, _seen} =
      Enum.reduce(asset.steps, {[], %{}}, fn %AttackStep{} = step, {errors, seen} ->
        case Map.get(seen, step.name) do
          nil ->
            {errors, Map.put(seen, step.name, step)}

          %AttackStep{} = prev ->
            message = "Attack step '#{step.name}' previously defined at #{prev.span.line}"
            {errors ++ [error("attack_step", message, step.span)], seen}
        end
      end)

    errors
  end

  defp check_associations(language, assets) do
    Enum.flat_map(language.associations, fn %Association{} = association ->
      left = association.left.asset
      right = association.right.asset

      cond do
        not Map.has_key?(assets, left) ->
          [error("association", "Left asset '#{left}' is not defined", association.span)]

        not Map.has_key?(assets, right) ->
          [error("association", "Right asset '#{left}' is not defined", association.span)]

        true ->
          []
      end
    end)
  end

  defp check_fields(language, assets) do
    names = language |> Language.assets() |> Enum.map(& &1.name)

    Enum.reduce(names, {%{}, []}, fn asset, {index, errors} ->
      Enum.reduce(language.associations, {index, errors}, fn association, {index, errors} ->
        {index, errors} =
          add_checked_field(
            index,
            errors,
            assets,
            asset,
            association.left.asset,
            association.right.role,
            association
          )

        add_checked_field(
          index,
          errors,
          assets,
          asset,
          association.right.asset,
          association.left.role,
          association
        )
      end)
    end)
  end

  defp add_checked_field(index, errors, assets, asset, endpoint, field, association) do
    if endpoint == asset and Map.has_key?(assets, asset) do
      classify_field(index, errors, assets, asset, field, association)
    else
      {index, errors}
    end
  end

  defp classify_field(index, errors, assets, asset, field, association) do
    fields = Map.get(index, asset, [])

    cond do
      previous = previous_field(fields, field) ->
        message = "Field #{asset}.#{field} previously defined at #{previous.span.line}"
        {index, errors ++ [error("field", message, association.span)]}

      step = step_named(assets, asset, field) ->
        message = "Field #{field} previously defined as an attack step at #{step.span.line}"
        {index, errors ++ [error("field", message, association.span)]}

      true ->
        updated =
          Map.update(index, asset, [{field, association}], &(&1 ++ [{field, association}]))

        {updated, errors}
    end
  end

  defp previous_field(fields, field) do
    Enum.find_value(fields, fn
      {^field, association} -> association
      {_name, _association} -> nil
    end)
  end

  defp add_field(index, asset, endpoint, field, association) do
    if endpoint == asset do
      Map.update(index, asset, [{field, association}], &(&1 ++ [{field, association}]))
    else
      index
    end
  end

  defp check_reaches(_language, assets, fields, _defines) do
    Enum.flat_map(assets, fn {_name, asset} ->
      reach_errors(assets, fields, asset)
    end)
  end

  defp reach_errors(assets, fields, asset) do
    Enum.flat_map(asset.steps, fn step ->
      Enum.flat_map(step.reaches, &check_reach(assets, fields, asset, step, &1))
    end)
  end

  defp check_reach(assets, _fields, asset, _step, %Reach{role: nil, step: target} = reach) do
    if step_named(assets, asset.name, target) do
      []
    else
      [missing_step(asset.name, target, reach.span)]
    end
  end

  defp check_reach(assets, fields, asset, step, %Reach{role: role, step: target} = reach) do
    case match_role(Map.get(fields, asset.name, []), role) do
      nil ->
        message =
          "Field '#{role}' not defined for asset '#{asset.name}'\n" <>
            "Line #{step.span.line}: All expressions in reaches ('->') must point to a valid attack step"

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
    Enum.find_value(entries, fn {_field, association} ->
      cond do
        role == association.left.role -> {association.left.asset, association}
        role == association.right.role -> {association.right.asset, association}
        true -> nil
      end
    end)
  end

  defp step_named(assets, asset_name, step_name) do
    case Map.get(assets, asset_name) do
      %Asset{steps: steps} -> Enum.find(steps, &(&1.name == step_name))
      nil -> nil
    end
  end

  defp missing_step(asset, step, span) do
    error(
      "attack_step",
      "Attack step '#{step}' not defined for asset '#{asset}'",
      span
    )
  end

  defp error(construct, message, span) do
    %Error{construct: construct, message: message, span: span}
  end
end
