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

    {flags, errors} = flags(opts, errors)
    {duplicates, errors} = duplicates(Map.get(opts, :on_duplicates, :no_action), errors)

    model = %{
      __struct__: MAL.ThreatModel,
      name: Map.get(opts, :name),
      description: Map.get(opts, :description, ""),
      is_ordered: flags.is_ordered,
      merge_responses: flags.merge_responses,
      ignore_unused: flags.ignore_unused,
      on_duplicates: duplicates,
      colormap: flags.colormap,
      assumptions: Enum.reverse(assumptions),
      nodes: [],
      data: [],
      errors: Enum.reverse(errors),
      next_id: 1,
      flow_ids: nil,
      active_ids: nil,
      prepared: false,
      index: %{},
      data_index: %{},
      reversed: false,
      stale: false,
      name_resolution: Map.get(opts, :name_resolution, :strict)
    }

    if is_binary(model.name),
      do: model,
      else: add_error(model, error("element", "threat model name is required"))
  end

  @doc false
  @spec add(map(), atom(), String.t(), keyword() | map()) :: map()
  def add(model, kind, name, opts) when is_binary(name) do
    model = Store.touch(model)
    {id, model} = take_id(model)
    {fields, errors} = Cast.apply_options(kind, opts, [], id)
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

    %{
      model
      | nodes: [node | model.nodes],
        index: Map.put(model.index, id, node),
        errors: errors ++ model.errors
    }
  end

  @doc false
  @spec add_data(map(), String.t(), keyword() | map()) :: map()
  def add_data(model, name, opts) when is_binary(name) do
    model = Store.touch(model)
    {id, model} = take_id(model)
    {fields, errors} = Cast.data_options(opts, id)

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

    %{
      model
      | data: [data | model.data],
        data_index: Map.put(model.data_index, id, data),
        errors: errors ++ model.errors
    }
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

    request = hd(model.nodes)

    model =
      add(model, :dataflow, reply_name,
        source: sink,
        sink: source,
        response_to: request.id,
        is_response: true
      )

    reply = hd(model.nodes)
    request = %{request | response_id: reply.id}
    model |> Store.put_node(request) |> Store.refresh()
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

        reply = hd(model.nodes)
        model |> Store.put_node(%{request | response_id: reply.id}) |> Store.refresh()
    end
  end

  @doc false
  @spec validate(map()) :: {:ok, map()} | {:error, [Error.t()]}
  def validate(model) do
    model = model |> Store.ordered() |> resolve()

    errors =
      model.errors
      |> Kernel.++(missing_name(model))
      |> Kernel.++(missing_ends(model))
      |> Kernel.++(kind_errors(model))
      |> Enum.reverse()
      |> Enum.uniq_by(&{&1.construct, &1.message, &1.element_id, &1.sid})

    if errors == [] do
      {:ok, %{model | errors: [], prepared: false}}
    else
      {:error, errors}
    end
  end

  defp resolve(model) do
    nodes = name_index(model.nodes)
    data = name_index(model.data)

    {nodes, errors} =
      Enum.map_reduce(model.nodes, model.errors, fn node, errors ->
        {node, errors} =
          resolve_ref(node, :in_boundary, nodes, errors, "boundary", model.name_resolution)

        {node, errors} =
          resolve_ref(node, :source_id, nodes, errors, "flow", model.name_resolution)

        {node, errors} =
          resolve_ref(node, :sink_id, nodes, errors, "flow", model.name_resolution)

        {node, errors} =
          resolve_ref(node, :response_to_id, nodes, errors, "flow", model.name_resolution)

        {node, errors} =
          resolve_ref(node, :response_id, nodes, errors, "flow", model.name_resolution)

        {ids, errors} = resolve_list(node, node.data_ids, data, errors, model.name_resolution)
        {%{node | data_ids: ids}, errors}
      end)

    Store.reindex(%{model | nodes: nodes, errors: errors})
  end

  defp resolve_ref(node, field, index, errors, construct, policy) do
    case Map.fetch!(node, field) do
      {:ref, name} ->
        bind_name(node, field, index, name, errors, construct, policy)

      _other ->
        {node, errors}
    end
  end

  defp bind_name(node, field, index, name, errors, construct, policy) do
    case Map.get(index, name, []) do
      [] ->
        {Map.put(node, field, :unresolved), [missing(construct, name, node.id) | errors]}

      [id] ->
        {Map.put(node, field, id), errors}

      ids ->
        bind_many(node, field, name, ids, errors, construct, policy)
    end
  end

  defp bind_many(node, field, _name, ids, errors, _construct, :last) do
    {Map.put(node, field, List.last(ids)), errors}
  end

  defp bind_many(node, field, name, ids, errors, construct, :strict) do
    listed = Enum.join(ids, " and ")
    message = "name #{name} is used by ids #{listed}"
    {Map.put(node, field, :unresolved), [error(construct, message, node.id) | errors]}
  end

  defp resolve_list(node, ids, index, errors, policy) do
    {ids, errors} =
      Enum.map_reduce(ids, errors, fn
        {:ref, name}, errors ->
          bind_data(node, index, name, errors, policy)

        id, errors ->
          {id, errors}
      end)

    {Enum.reject(ids, &is_nil/1), errors}
  end

  defp bind_data(node, index, name, errors, policy) do
    case Map.get(index, name, []) do
      [] ->
        {nil, [missing("data", name, node.id) | errors]}

      [id] ->
        {id, errors}

      ids when policy == :last ->
        {List.last(ids), errors}

      ids ->
        listed = Enum.join(ids, " and ")
        {nil, [error("data", "name #{name} is used by ids #{listed}", node.id) | errors]}
    end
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

  # A name that did not resolve already has its own error.
  defp require_end(errors, _ids, :unresolved, _label, _flow), do: errors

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

  defp kind_errors(model) do
    by_id = Map.new(model.nodes, &{&1.id, &1})

    Enum.flat_map(model.nodes, fn node ->
      []
      |> boundary_kind(node, by_id)
      |> flow_kinds(node, by_id)
    end)
  end

  defp boundary_kind(errors, %Element{in_boundary: id} = node, by_id) when is_integer(id) do
    case Map.get(by_id, id) do
      %Element{kind: :boundary} ->
        errors

      _other ->
        [error("boundary", "inBoundary of #{node.name} is not a boundary", node.id) | errors]
    end
  end

  defp boundary_kind(errors, _node, _by_id), do: errors

  defp flow_kinds(errors, %Element{kind: :dataflow} = flow, by_id) do
    errors
    |> element_end(flow, flow.source_id, by_id, "source")
    |> element_end(flow, flow.sink_id, by_id, "sink")
    |> flow_end(flow, flow.response_to_id, by_id, "responseTo")
    |> flow_end(flow, flow.response_id, by_id, "response")
  end

  defp flow_kinds(errors, _node, _by_id), do: errors

  defp element_end(errors, _flow, nil, _by_id, _label), do: errors

  defp element_end(errors, flow, id, by_id, label) do
    case Map.get(by_id, id) do
      %Element{kind: kind} when kind not in [:dataflow, :boundary] ->
        errors

      nil ->
        errors

      _other ->
        [error("flow", "flow #{flow.name} #{label} is not an element", flow.id) | errors]
    end
  end

  defp flow_end(errors, _flow, nil, _by_id, _label), do: errors

  defp flow_end(errors, flow, id, by_id, label) do
    case Map.get(by_id, id) do
      %Element{kind: :dataflow} ->
        errors

      nil ->
        errors

      _other ->
        [error("flow", "flow #{flow.name} #{label} is not a flow", flow.id) | errors]
    end
  end

  defp name_index(items) do
    Enum.reduce(items, %{}, fn item, acc ->
      Map.update(acc, item.name, [item.id], &(&1 ++ [item.id]))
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

  defp duplicates(:ignore, errors), do: {:ignore, errors}
  defp duplicates(:restrict, errors), do: {:restrict, errors}
  defp duplicates(:no_action, errors), do: {:no_action, errors}
  defp duplicates("IGNORE", errors), do: {:ignore, errors}
  defp duplicates("RESTRICT", errors), do: {:restrict, errors}
  defp duplicates("NO_ACTION", errors), do: {:no_action, errors}

  defp duplicates(other, errors) do
    {:no_action, [error("element", "unknown onDuplicates value #{inspect(other)}") | errors]}
  end

  defp flags(opts, errors) do
    {is_ordered, errors} = boolean(opts, :is_ordered, false, errors)
    {ordered, errors} = boolean_alias(opts, :ordered, false, errors)
    {merge, errors} = boolean(opts, :merge_responses, false, errors)
    {ignore, errors} = boolean(opts, :ignore_unused, false, errors)
    {color, errors} = boolean(opts, :colormap, false, errors)

    {%{
       is_ordered: is_ordered or ordered,
       merge_responses: merge,
       ignore_unused: ignore,
       colormap: color
     }, errors}
  end

  defp boolean(opts, key, default, errors) do
    case Map.get(opts, key, default) do
      value when is_boolean(value) ->
        {value, errors}

      other ->
        {default, [error("element", "#{key} must be a boolean, got #{inspect(other)}") | errors]}
    end
  end

  defp boolean_alias(opts, key, current, errors) do
    if Map.has_key?(opts, key) do
      boolean(opts, key, current, errors)
    else
      {current, errors}
    end
  end

  defp missing(construct, name, id) do
    %Error{construct: construct, message: "missing #{construct} #{name}", element_id: id}
  end

  defp error(construct, message, id \\ nil),
    do: %Error{construct: construct, message: message, element_id: id}

  defp add_error(model, error), do: %{model | errors: model.errors ++ [error]}
end
