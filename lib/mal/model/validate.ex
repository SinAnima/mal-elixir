defmodule MAL.Model.Validate do
  @moduledoc false

  alias MAL.Language
  alias MAL.Language.TTC
  alias MAL.Language.Validator
  alias MAL.Model.Error

  @doc false
  @spec validate(MAL.Model.t(), Language.t()) :: {:ok, MAL.Model.t()} | {:error, [Error.t()]}
  def validate(model, language) do
    index = Validator.field_index(language)
    by_id = Map.new(model.assets, &{&1.id, &1})

    errors =
      id_errors(model.assets, "asset") ++
        id_errors(model.attackers, "attacker") ++
        metadata_errors(model.metadata, language) ++
        Enum.flat_map(model.assets, &asset_errors(&1, by_id, language, index)) ++
        Enum.flat_map(model.attackers, &attacker_errors(&1, by_id, language))

    case errors do
      [] -> {:ok, model}
      _ -> {:error, errors}
    end
  end

  defp asset_errors(asset, by_id, language, index) do
    case Language.fetch_asset(language, asset.type) do
      :error ->
        [error("asset", "Asset #{asset.id} type '#{asset.type}' is not defined.", asset.id)]

      {:ok, spec} ->
        abstract_errors(asset, spec) ++
          link_errors(asset, by_id, language, index) ++
          cardinality_errors(asset, language, index) ++
          defense_errors(asset, language)
    end
  end

  defp abstract_errors(asset, %{abstract: true}) do
    [error("asset", "Asset #{asset.id} type '#{asset.type}' is abstract.", asset.id)]
  end

  defp abstract_errors(_asset, _spec), do: []

  defp link_errors(asset, by_id, language, index) do
    Enum.flat_map(asset.associations, fn {role, links} ->
      role_errors(asset, role, links, by_id, language, index)
    end)
  end

  defp role_errors(asset, role, links, by_id, language, index) do
    candidates = Enum.filter(fields(index, asset.type), fn {field, _assoc} -> field == role end)

    if candidates == [] do
      [
        error(
          "field",
          "Asset #{asset.id} role '#{role}' is not a field of '#{asset.type}'.",
          asset.id
        )
      ]
    else
      duplicate_errors(asset, role, links) ++
        Enum.flat_map(links, &one_link(asset, role, &1, candidates, by_id, language))
    end
  end

  defp one_link(asset, role, link, candidates, by_id, language) do
    case Map.fetch(by_id, link.id) do
      :error ->
        [
          error(
            "asset",
            "Asset #{asset.id} role '#{role}' links to missing asset #{link.id}.",
            asset.id
          )
        ]

      {:ok, target} ->
        name_errors(asset, role, link, target) ++
          endpoint_errors(asset, role, link, target, candidates, by_id, language)
    end
  end

  defp name_errors(_asset, _role, %{name: name}, %{name: name}), do: []

  defp name_errors(asset, role, link, target) do
    [
      error(
        "asset",
        "Asset #{asset.id} role '#{role}' names asset #{link.id} as '#{link.name}', which is '#{target.name}'.",
        asset.id
      )
    ]
  end

  defp endpoint_errors(asset, role, link, target, candidates, by_id, language) do
    case Enum.find_value(candidates, &matching_end(&1, asset.type, target.type, language)) do
      nil ->
        [error("field", expected_type(asset, role, target, candidates, language), asset.id)]

      {_far, near} ->
        inverse_errors(asset, role, link, target, near.role, by_id)
    end
  end

  defp matching_end({role, assoc}, source_type, target_type, language) do
    case far_end(assoc, source_type, role, language) do
      {:ok, far, near} ->
        if of_type?(language, target_type, far.asset), do: {far, near}

      :error ->
        nil
    end
  end

  defp far_end(assoc, source_type, role, language) do
    left = assoc.left
    right = assoc.right

    cond do
      right.role == role and of_type?(language, source_type, left.asset) ->
        {:ok, right, left}

      left.role == role and of_type?(language, source_type, right.asset) ->
        {:ok, left, right}

      true ->
        :error
    end
  end

  defp inverse_errors(asset, role, link, target, inverse, by_id) do
    back = get_in(by_id, [link.id, Access.key(:associations), inverse]) || []

    if Enum.any?(back, &(&1.id == asset.id)) do
      []
    else
      [
        error(
          "field",
          "Asset #{asset.id} role '#{role}' links to #{link.id}, but asset #{target.id} has no inverse role '#{inverse}' back to #{asset.id}.",
          asset.id
        )
      ]
    end
  end

  defp expected_type(asset, role, target, candidates, language) do
    expected =
      candidates
      |> Enum.flat_map(fn {field, assoc} ->
        case far_end(assoc, asset.type, field, language) do
          {:ok, far, _near} -> [far.asset]
          :error -> []
        end
      end)
      |> Enum.uniq()
      |> Enum.join(", ")

    "Asset #{asset.id} role '#{role}' links to asset #{target.id} of type '#{target.type}', expected '#{expected}'."
  end

  defp duplicate_errors(asset, role, links) do
    links
    |> Enum.frequencies_by(& &1.id)
    |> Enum.flat_map(fn
      {_id, 1} ->
        []

      {id, _count} ->
        [
          error(
            "field",
            "Asset #{asset.id} role '#{role}' links to asset #{id} more than once.",
            asset.id
          )
        ]
    end)
  end

  defp cardinality_errors(asset, language, index) do
    index
    |> fields(asset.type)
    |> Enum.flat_map(fn {role, assoc} ->
      case far_end(assoc, asset.type, role, language) do
        {:ok, far, _near} ->
          count_error(asset, role, far.cardinality, link_count(asset, role))

        :error ->
          []
      end
    end)
  end

  defp count_error(asset, role, card, count) do
    cond do
      count < card.min ->
        [
          error(
            "cardinality",
            "Asset #{asset.id} role '#{role}' has #{count} links, minimum is #{card.min}.",
            asset.id
          )
        ]

      is_integer(card.max) and count > card.max ->
        [
          error(
            "cardinality",
            "Asset #{asset.id} role '#{role}' has #{count} links, maximum is #{card.max}.",
            asset.id
          )
        ]

      true ->
        []
    end
  end

  defp link_count(asset, role) do
    asset.associations |> Map.get(role, []) |> length()
  end

  defp defense_errors(asset, language) do
    Enum.flat_map(asset.defenses, fn {name, value} ->
      case find_step(language, asset.type, name) do
        {:ok, %{kind: :defense}} ->
          range_error(asset, name, value)

        {:ok, _step} ->
          [
            error(
              "defense",
              "Asset #{asset.id} defense '#{name}' is not a defense of '#{asset.type}'.",
              asset.id
            )
          ]

        :error ->
          [
            error(
              "defense",
              "Asset #{asset.id} defense '#{name}' is not defined on '#{asset.type}'.",
              asset.id
            )
          ]
      end
    end) ++ ttc_errors(asset, language, asset.type, %{})
  end

  defp range_error(_asset, _name, value) when is_number(value) and value >= 0.0 and value <= 1.0,
    do: []

  defp range_error(asset, name, value) do
    [
      error(
        "defense",
        "Asset #{asset.id} defense '#{name}' must be between 0.0 and 1.0, got #{inspect(value)}.",
        asset.id,
        name
      )
    ]
  end

  defp ttc_form(asset, name, ttc) do
    cond do
      Map.has_key?(asset.defenses, name) ->
        []

      TTC.enabled?(ttc) or TTC.disabled?(ttc) ->
        []

      true ->
        [
          error(
            "defense",
            "Asset #{asset.id} defense '#{name}' has unsupported time-to-compromise #{inspect(ttc)}.",
            asset.id,
            name
          )
        ]
    end
  end

  defp ttc_errors(_asset, _language, nil, _seen), do: []
  defp ttc_errors(_asset, _language, type, seen) when is_map_key(seen, type), do: []

  defp ttc_errors(asset, language, type, seen) do
    case Language.fetch_asset(language, type) do
      {:ok, spec} ->
        own =
          Enum.flat_map(spec.steps, fn
            %{kind: :defense, name: name, ttc: ttc} -> ttc_form(asset, name, ttc)
            _step -> []
          end)

        own ++ ttc_errors(asset, language, spec.parent, Map.put(seen, type, true))

      :error ->
        []
    end
  end

  defp attacker_errors(attacker, by_id, language) do
    Enum.flat_map(attacker.entry_points, &entry_errors(attacker, &1, by_id, language))
  end

  defp entry_errors(attacker, point, by_id, language) do
    case Map.fetch(by_id, point.asset_id) do
      :error ->
        [
          error(
            "entry_point",
            "Attacker #{attacker.id} entry point '#{point.name}' names missing asset #{point.asset_id}.",
            attacker.id
          )
        ]

      {:ok, asset} ->
        Enum.flat_map(point.steps, &step_error(attacker, point, asset, &1, language))
    end
  end

  defp step_error(attacker, point, asset, step, language) do
    case find_step(language, asset.type, step) do
      {:ok, _found} ->
        []

      :error ->
        [
          error(
            "attack_step",
            "Attacker #{attacker.id} entry point '#{point.name}' on asset #{asset.id} step '#{step}' is not defined.",
            attacker.id,
            step
          )
        ]
    end
  end

  defp metadata_errors(metadata, language) do
    define_error(language, "id", metadata.lang_id, "langID") ++
      define_error(language, "version", metadata.lang_version, "langVersion")
  end

  defp define_error(language, key, value, label) do
    case Language.fetch_define(language, key) do
      {:ok, ^value} ->
        []

      {:ok, expected} ->
        [
          error(
            "metadata",
            "#{label} '#{value}' does not match language #{key} '#{expected}'.",
            nil
          )
        ]

      :error ->
        []
    end
  end

  defp find_step(language, type, name), do: find_step(language, type, name, %{})

  defp find_step(_language, type, _name, seen) when is_map_key(seen, type), do: :error

  defp find_step(language, type, name, seen) do
    case Language.fetch_asset(language, type) do
      {:ok, asset} ->
        case Enum.find(asset.steps, &(&1.name == name)) do
          nil -> find_parent_step(language, asset.parent, name, Map.put(seen, type, true))
          step -> {:ok, step}
        end

      :error ->
        :error
    end
  end

  defp find_parent_step(_language, nil, _name, _seen), do: :error
  defp find_parent_step(language, parent, name, seen), do: find_step(language, parent, name, seen)

  defp of_type?(_language, type, type), do: true
  defp of_type?(language, type, expected), do: ancestor?(language, type, expected, %{})

  defp ancestor?(_language, type, _expected, seen) when is_map_key(seen, type), do: false

  defp ancestor?(language, type, expected, seen) do
    case Language.fetch_asset(language, type) do
      {:ok, %{parent: parent}} when is_binary(parent) ->
        parent == expected or ancestor?(language, parent, expected, Map.put(seen, type, true))

      _ ->
        false
    end
  end

  defp fields(index, type), do: Map.get(index, type, [])

  defp id_errors(items, label) do
    items
    |> Enum.frequencies_by(& &1.id)
    |> Enum.flat_map(fn
      {_id, 1} -> []
      {id, _count} -> [error(label, "Duplicate #{label} id #{id}.", id)]
    end)
    |> Enum.sort_by(& &1.asset_id)
  end

  defp error(construct, message, asset_id, step \\ nil) do
    %Error{construct: construct, message: message, asset_id: asset_id, step: step}
  end
end
