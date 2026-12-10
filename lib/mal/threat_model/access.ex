defmodule MAL.ThreatModel.Access do
  @moduledoc false

  alias MAL.ThreatModel.Data
  alias MAL.ThreatModel.Element
  alias MAL.ThreatModel.Schema

  @doc false
  @spec get(map(), Element.t() | Data.t(), String.t()) :: {:ok, term()} | {:error, String.t()}
  def get(_model, %Element{} = element, "name"), do: {:ok, element.name}
  def get(_model, %Element{} = element, "inScope"), do: {:ok, element.in_scope}
  def get(_model, %Element{} = element, "levels"), do: {:ok, levels(element)}
  def get(_model, %Element{} = element, "sourceFiles"), do: {:ok, element.source_files}
  def get(_model, %Element{} = element, "assumptions"), do: {:ok, element.assumptions}
  def get(_model, %Element{} = element, "overrides"), do: {:ok, element.overrides}
  def get(_model, %Element{} = element, "isResponse"), do: {:ok, element.is_response}
  def get(_model, %Element{} = element, "order"), do: {:ok, element.order}
  def get(_model, %Element{} = element, "controls"), do: {:ok, merged_controls(element)}

  def get(model, %Element{} = element, "inBoundary") do
    fetch_optional(model, element.in_boundary, "inBoundary")
  end

  def get(model, %Element{} = element, "data") do
    map_ids(model, element.data_ids, &fetch_data/2, "data")
  end

  def get(model, %Element{} = element, "inputs") do
    map_ids(model, element.input_ids, &fetch_node/2, "inputs")
  end

  def get(model, %Element{} = element, "outputs") do
    map_ids(model, element.output_ids, &fetch_node/2, "outputs")
  end

  def get(model, %Element{} = element, "source"),
    do: fetch_optional(model, element.source_id, "source")

  def get(model, %Element{} = element, "sink"), do: fetch_optional(model, element.sink_id, "sink")

  def get(model, %Element{} = element, "response"),
    do: fetch_optional(model, element.response_id, "response")

  def get(model, %Element{} = element, "responseTo"),
    do: fetch_optional(model, element.response_to_id, "responseTo")

  def get(_model, %Element{} = element, name) do
    cond do
      Map.has_key?(element.attrs, name) ->
        {:ok, Map.fetch!(element.attrs, name)}

      Map.has_key?(Schema.defaults(element.kind), name) ->
        {:ok, Schema.default(element.kind, name)}

      Schema.control?(name) ->
        {:ok, control(element, name)}

      true ->
        {:error, "unknown attribute #{name} on #{Schema.class_name(element.kind)}"}
    end
  end

  def get(_model, %Data{} = data, "name"), do: {:ok, data.name}
  def get(_model, %Data{} = data, "description"), do: {:ok, data.description}
  def get(_model, %Data{} = data, "format"), do: {:ok, data.format}
  def get(_model, %Data{} = data, "classification"), do: {:ok, data.classification}
  def get(_model, %Data{} = data, "isPII"), do: {:ok, data.is_pii}
  def get(_model, %Data{} = data, "isCredentials"), do: {:ok, data.is_credentials}
  def get(_model, %Data{} = data, "credentialsLife"), do: {:ok, data.credentials_life}
  def get(_model, %Data{} = data, "isStored"), do: {:ok, data.is_stored}

  def get(_model, %Data{} = data, "isDestEncryptedAtRest"),
    do: {:ok, data.is_dest_encrypted_at_rest}

  def get(_model, %Data{} = data, "isSourceEncryptedAtRest"),
    do: {:ok, data.is_source_encrypted_at_rest}

  def get(_model, %Data{} = data, "lifetime"), do: {:ok, data.lifetime}
  def get(_model, %Data{}, name), do: {:error, "unknown attribute #{name} on Data"}

  def get(_model, map, name) when is_map(map) and not is_struct(map) do
    case Map.fetch(map, name) do
      {:ok, value} -> {:ok, value}
      :error -> {:error, "unknown attribute #{name}"}
    end
  end

  def get(_model, _object, name), do: {:error, "unknown attribute #{name}"}

  @doc false
  @spec merged_controls(Element.t()) :: map()
  def merged_controls(element), do: Map.merge(Schema.controls(), element.controls)

  @doc false
  @spec levels(Element.t()) :: MapSet.t()
  def levels(%Element{levels: nil}), do: MapSet.new([0])
  def levels(%Element{levels: levels}), do: levels

  @doc false
  @spec put_attr(Element.t(), String.t(), term()) :: Element.t()
  def put_attr(element, name, value), do: %{element | attrs: Map.put(element.attrs, name, value)}

  @doc false
  @spec put_control(Element.t(), String.t(), term()) :: Element.t()
  def put_control(element, name, value),
    do: %{element | controls: Map.put(element.controls, name, value)}

  defp control(element, name), do: Map.get(merged_controls(element), name)

  defp fetch_optional(_model, nil, _label), do: {:ok, nil}

  defp fetch_optional(model, id, label) when is_integer(id) do
    case fetch_node(model, id) do
      {:ok, node} -> {:ok, node}
      :error -> {:error, "missing #{label} #{id}"}
    end
  end

  defp fetch_optional(_model, {:ref, name}, label), do: {:error, "unresolved #{label} #{name}"}

  defp map_ids(model, ids, fetch, label) do
    case MAL.Fold.reduce(ids, [], &collect_id(&1, &2, model, fetch, label)) do
      {:ok, items} -> {:ok, Enum.reverse(items)}
      {:error, message} -> {:error, message}
    end
  end

  defp collect_id(id, acc, model, fetch, label) do
    case fetch.(model, id) do
      {:ok, item} -> {:ok, [item | acc]}
      :error -> {:error, "missing #{label} #{inspect(id)}"}
    end
  end

  defp fetch_node(model, id) do
    case Map.fetch(model.index, id) do
      {:ok, node} -> {:ok, node}
      :error -> :error
    end
  end

  defp fetch_data(model, id) do
    case Map.fetch(model.data_index, id) do
      {:ok, data} -> {:ok, data}
      :error -> :error
    end
  end
end
