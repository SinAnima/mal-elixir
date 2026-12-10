defmodule MAL.ThreatModel.Encode do
  @moduledoc false

  alias MAL.ThreatModel.Data
  alias MAL.ThreatModel.Element
  alias MAL.ThreatModel.Schema

  @doc false
  @spec to_map(map()) :: map()
  def to_map(model) do
    %{
      "name" => model.name,
      "description" => model.description,
      "isOrdered" => model.is_ordered,
      "onDuplicates" => duplicate_name(model.on_duplicates),
      "mergeResponses" => model.merge_responses,
      "ignoreUnused" => model.ignore_unused,
      "assumptions" => Enum.map(model.assumptions, &assumption/1),
      "boundaries" =>
        model.nodes |> Enum.filter(&(&1.kind == :boundary)) |> Enum.map(&boundary(&1, model)),
      "data" => Enum.map(model.data, &datum/1),
      "elements" =>
        model.nodes
        |> Enum.reject(&(&1.kind in [:boundary, :dataflow]))
        |> Enum.map(&element(&1, model)),
      "flows" => model.nodes |> Enum.filter(&(&1.kind == :dataflow)) |> Enum.map(&flow(&1, model))
    }
  end

  @doc false
  @spec to_json(map()) :: String.t()
  def to_json(model), do: model |> to_map() |> Jason.encode!(pretty: true)

  defp boundary(node, model) do
    %{"name" => node.name}
    |> maybe("inBoundary", name_of(model, node.in_boundary))
    |> maybe("levels", levels(node))
  end

  defp element(node, model) do
    %{"__class__" => Schema.class_name(node.kind), "name" => node.name}
    |> Map.merge(node.attrs)
    |> maybe("inBoundary", name_of(model, node.in_boundary))
    |> maybe("inScope", node.in_scope)
    |> maybe("levels", levels(node))
    |> maybe("sourceFiles", node.source_files)
    |> maybe("controls", controls(node))
    |> maybe("data", data_names(model, node.data_ids))
    |> maybe("assumptions", Enum.map(node.assumptions, &assumption/1))
    |> maybe("overrides", Enum.map(node.overrides, &override/1))
  end

  defp flow(node, model) do
    %{
      "name" => node.name,
      "source" => name_of(model, node.source_id),
      "sink" => name_of(model, node.sink_id)
    }
    |> Map.merge(node.attrs)
    |> maybe("data", data_names(model, node.data_ids))
    |> maybe("isResponse", node.is_response)
    |> maybe("responseTo", name_of(model, node.response_to_id))
    |> maybe("response", name_of(model, node.response_id))
    |> maybe("order", if(node.order == -1, do: nil, else: node.order))
    |> maybe("controls", controls(node))
    |> maybe("note", Map.get(node.attrs, "note"))
  end

  defp datum(%Data{} = data) do
    %{
      "name" => data.name,
      "description" => data.description,
      "format" => data.format,
      "classification" => member(data.classification),
      "isPII" => data.is_pii,
      "isCredentials" => data.is_credentials,
      "credentialsLife" => member(data.credentials_life),
      "isStored" => data.is_stored,
      "isDestEncryptedAtRest" => data.is_dest_encrypted_at_rest,
      "isSourceEncryptedAtRest" => data.is_source_encrypted_at_rest
    }
    |> maybe("lifetime", member(data.lifetime))
  end

  defp assumption(item),
    do: %{"name" => item.name, "exclude" => item.exclude, "description" => item.description}

  defp override(item), do: Map.put(item.set, "threat_id", item.threat_id)

  defp controls(%Element{controls: controls}) when controls == %{}, do: nil
  defp controls(%Element{controls: controls}), do: controls

  defp levels(%Element{levels: nil}), do: nil
  defp levels(%Element{levels: levels}), do: levels |> MapSet.to_list() |> Enum.sort()

  defp data_names(_model, []), do: nil

  defp data_names(model, ids) do
    Enum.map(ids, fn
      {:ref, name} ->
        name

      id ->
        case Enum.find(model.data, &(&1.id == id)) do
          nil -> nil
          data -> data.name
        end
    end)
  end

  defp name_of(_model, nil), do: nil
  defp name_of(_model, {:ref, name}), do: name

  defp name_of(model, id) do
    case Enum.find(model.nodes, &(&1.id == id)) do
      nil -> nil
      node -> node.name
    end
  end

  defp member(nil), do: nil
  defp member({:enum, _enum, member}), do: member
  defp member(other), do: other

  defp maybe(map, _key, nil), do: map
  defp maybe(map, _key, []), do: map
  defp maybe(map, _key, false), do: map
  defp maybe(map, key, value), do: Map.put(map, key, value)

  defp duplicate_name(:ignore), do: "IGNORE"
  defp duplicate_name(:restrict), do: "RESTRICT"
  defp duplicate_name(_other), do: "NO_ACTION"
end
