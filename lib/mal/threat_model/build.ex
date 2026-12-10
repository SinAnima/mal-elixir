defmodule MAL.ThreatModel.Build do
  @moduledoc false

  alias MAL.Threat.Error
  alias MAL.ThreatModel.Cast
  alias MAL.ThreatModel.Data
  alias MAL.ThreatModel.Element
  alias MAL.ThreatModel.Store

  @doc false
  @spec new(keyword()) :: map()
  def new(opts) do
    opts = Map.new(opts)
    assumptions = opts |> Map.get(:assumptions, []) |> List.wrap()

    {assumptions, errors} =
      Enum.reduce(assumptions, {[], []}, fn item, {items, errors} ->
        case Cast.assumption(item) do
          {:ok, assumption} -> {[assumption | items], errors}
          {:error, message} -> {items, [error("element", message) | errors]}
        end
      end)

    model = %{
      __struct__: MAL.ThreatModel,
      name: Map.get(opts, :name),
      description: Map.get(opts, :description, ""),
      is_ordered: Map.get(opts, :is_ordered, false) || Map.get(opts, :ordered, false),
      merge_responses: Map.get(opts, :merge_responses, false),
      ignore_unused: Map.get(opts, :ignore_unused, false),
      on_duplicates: duplicates(Map.get(opts, :on_duplicates, :no_action)),
      colormap: Map.get(opts, :colormap, false),
      assumptions: Enum.reverse(assumptions),
      nodes: [],
      data: [],
      errors: Enum.reverse(errors),
      next_id: 1,
      flow_ids: nil,
      active_ids: nil,
      prepared: false,
      index: %{},
      data_index: %{}
    }

    if is_binary(model.name),
      do: model,
      else: add_error(model, error("element", "threat model name is required"))
  end

  @doc false
  @spec add(map(), atom(), String.t(), keyword() | map()) :: map()
  def add(model, kind, name, opts) when is_binary(name) do
    {fields, errors} = Cast.apply_options(kind, opts, [])
    {id, model} = take_id(model)
    levels = Map.get(fields, :levels)

    node = %Element{
      id: id,
      kind: kind,
      name: name,
      in_scope: Map.get(fields, :in_scope, true),
      levels: levels,
      in_boundary: Map.get(fields, :in_boundary),
      controls: Map.get(fields, :controls, %{}),
      assumptions: Map.get(fields, :assumptions, []),
      overrides: Map.get(fields, :overrides, []),
      source_files: Map.get(fields, :source_files, []),
      attrs: Map.get(fields, :attrs, %{}),
      data_ids: Map.get(fields, :data_ids, []),
      source_id: Map.get(fields, :source_id),
      sink_id: Map.get(fields, :sink_id),
      response_to_id: Map.get(fields, :response_to_id),
      response_id: Map.get(fields, :response_id),
      is_response: Map.get(fields, :is_response, false),
      order: Map.get(fields, :order, -1)
    }

    model
    |> Map.update!(:nodes, &(&1 ++ [node]))
    |> Map.update!(:errors, &(errors ++ &1))
    |> Store.reindex()
  end

  @doc false
  @spec add_data(map(), String.t(), keyword() | map()) :: map()
  def add_data(model, name, opts) when is_binary(name) do
    {fields, errors} = Cast.data_options(opts)
    {id, model} = take_id(model)

    data = %Data{
      id: id,
      name: name,
      description: Map.get(fields, :description, ""),
      format: Map.get(fields, :format, ""),
      classification: Map.get(fields, :classification, {:enum, "Classification", "UNKNOWN"}),
      is_pii: Map.get(fields, :is_pii, false),
      is_credentials: Map.get(fields, :is_credentials, false),
      credentials_life: Map.get(fields, :credentials_life, {:enum, "Lifetime", "NONE"}),
      is_stored: Map.get(fields, :is_stored, false),
      is_dest_encrypted_at_rest: Map.get(fields, :is_dest_encrypted_at_rest, false),
      is_source_encrypted_at_rest: Map.get(fields, :is_source_encrypted_at_rest, false),
      lifetime: Map.get(fields, :lifetime)
    }

    model
    |> Map.update!(:data, &(&1 ++ [data]))
    |> Map.update!(:errors, &(errors ++ &1))
    |> Store.reindex()
  end

  @doc false
  @spec req_reply(map(), String.t(), String.t(), String.t(), keyword()) :: map()
  def req_reply(model, source, sink, name, opts) do
    reply_name = Keyword.get(opts, :reply_name, "Reply to " <> name)

    model =
      add(
        model,
        :dataflow,
        name,
        [source: source, sink: sink] ++ Keyword.drop(opts, [:reply_name])
      )

    request = List.last(model.nodes)

    model =
      add(model, :dataflow, reply_name,
        source: sink,
        sink: source,
        response_to: request.id,
        is_response: true
      )

    reply = List.last(model.nodes)
    request = %{request | response_id: reply.id}
    Store.put_node(model, request)
  end

  @doc false
  @spec reply(map(), String.t(), keyword()) :: map()
  def reply(model, request_name, opts) do
    case first_named(model.nodes, request_name) do
      nil ->
        add_error(model, error("flow", "no flow named #{request_name}"))

      request ->
        name = Keyword.get(opts, :name, "Reply to " <> request.name)
        source = name_of(model, request.sink_id) || request.sink_id
        sink = name_of(model, request.source_id) || request.source_id

        model =
          add(
            model,
            :dataflow,
            name,
            [source: source, sink: sink, response_to: request.id, is_response: true] ++ opts
          )

        reply = List.last(model.nodes)
        Store.put_node(model, %{request | response_id: reply.id})
    end
  end

  @doc false
  @spec validate(map()) :: {:ok, map()} | {:error, [Error.t()]}
  def validate(model) do
    model = resolve(model)

    errors =
      model.errors
      |> Kernel.++(missing_name(model))
      |> Kernel.++(missing_ends(model))
      |> Enum.reverse()
      |> Enum.uniq_by(&{&1.construct, &1.message, &1.element_id, &1.sid})

    if errors == [] do
      {:ok, %{model | errors: [], prepared: false}}
    else
      {:error, errors}
    end
  end

  defp resolve(model) do
    nodes = first_index(model.nodes)
    data = first_index(model.data)

    {nodes, errors} =
      Enum.map_reduce(model.nodes, model.errors, fn node, errors ->
        {node, errors} = resolve_ref(node, :in_boundary, nodes, errors, "boundary")
        {node, errors} = resolve_ref(node, :source_id, nodes, errors, "flow")
        {node, errors} = resolve_ref(node, :sink_id, nodes, errors, "flow")
        {node, errors} = resolve_ref(node, :response_to_id, nodes, errors, "flow")
        {node, errors} = resolve_ref(node, :response_id, nodes, errors, "flow")
        {ids, errors} = resolve_list(node.data_ids, data, errors, "data")
        {%{node | data_ids: ids}, errors}
      end)

    Store.reindex(%{model | nodes: nodes, errors: errors})
  end

  defp resolve_ref(node, field, index, errors, construct) do
    case Map.fetch!(node, field) do
      {:ref, name} ->
        case Map.fetch(index, name) do
          {:ok, id} -> {Map.put(node, field, id), errors}
          :error -> {Map.put(node, field, nil), [missing(construct, name, node.id) | errors]}
        end

      _other ->
        {node, errors}
    end
  end

  defp resolve_list(ids, index, errors, construct) do
    Enum.map_reduce(ids, errors, fn
      {:ref, name}, errors ->
        case Map.fetch(index, name) do
          {:ok, id} -> {id, errors}
          :error -> {nil, [missing(construct, name, nil) | errors]}
        end

      id, errors ->
        {id, errors}
    end)
    |> then(fn {ids, errors} -> {Enum.reject(ids, &is_nil/1), errors} end)
  end

  defp missing_name(model) do
    if is_binary(model.name), do: [], else: [error("element", "threat model name is required")]
  end

  defp missing_ends(model) do
    ids = MapSet.new(model.nodes, & &1.id)

    Enum.flat_map(model.nodes, fn
      %Element{kind: :dataflow} = flow ->
        []
        |> require_end(ids, flow.source_id, "source", flow)
        |> require_end(ids, flow.sink_id, "sink", flow)
        |> require_optional(ids, flow.response_to_id, "responseTo", flow)
        |> require_optional(ids, flow.response_id, "response", flow)

      _node ->
        []
    end)
  end

  defp require_end(errors, ids, id, label, flow) do
    if is_integer(id) and MapSet.member?(ids, id) do
      errors
    else
      [error("flow", "flow #{flow.name} is missing #{label}", flow.id) | errors]
    end
  end

  defp require_optional(errors, _ids, nil, _label, _flow), do: errors

  defp require_optional(errors, ids, id, label, flow),
    do: require_end(errors, ids, id, label, flow)

  defp first_index(items) do
    Enum.reduce(items, %{}, fn item, acc ->
      Map.put_new(acc, item.name, item.id)
    end)
  end

  defp first_named(items, name), do: Enum.find(items, &(&1.name == name))

  defp name_of(_model, {:ref, name}), do: name

  defp name_of(model, id) when is_integer(id) do
    case Enum.find(model.nodes, &(&1.id == id)) do
      nil -> nil
      node -> node.name
    end
  end

  defp name_of(_model, _id), do: nil

  defp take_id(model), do: {model.next_id, %{model | next_id: model.next_id + 1}}

  defp duplicates(:ignore), do: :ignore
  defp duplicates(:restrict), do: :restrict
  defp duplicates(:no_action), do: :no_action
  defp duplicates("IGNORE"), do: :ignore
  defp duplicates("RESTRICT"), do: :restrict
  defp duplicates("NO_ACTION"), do: :no_action
  defp duplicates(other), do: other

  defp missing(construct, name, id) do
    %Error{construct: construct, message: "missing #{construct} #{name}", element_id: id}
  end

  defp error(construct, message, id \\ nil),
    do: %Error{construct: construct, message: message, element_id: id}

  defp add_error(model, error), do: %{model | errors: model.errors ++ [error]}
end
