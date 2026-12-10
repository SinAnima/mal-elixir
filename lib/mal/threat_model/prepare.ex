defmodule MAL.ThreatModel.Prepare do
  @moduledoc false

  alias MAL.Threat.Error
  alias MAL.ThreatModel.Access
  alias MAL.ThreatModel.Element
  alias MAL.ThreatModel.Schema
  alias MAL.ThreatModel.Store

  @ignored ~w(name note order response responseTo controls uuid)

  @doc false
  @spec prepare(map()) :: {:ok, map()} | {:error, [Error.t()]}
  def prepare(model) do
    model = reset(model)
    flows = flow_nodes(model)

    with :ok <- boundaries(model),
         :ok <- override_ids(model) do
      ordered = sort_flows(model, flows)
      linked = match_responses(model, ordered)

      case duplicates(model, linked) do
        {:ok, model} ->
          flows = Enum.map(linked, &Store.node(model, &1.id))
          {:ok, finish(model, flows)}

        {:error, errors} ->
          {:error, errors}
      end
    end
  end

  defp reset(model) do
    nodes =
      Enum.map(model.nodes, fn node ->
        %{node | input_ids: [], output_ids: [], is_drawn: false, severity: 0, findings: []}
      end)

    data = Enum.map(model.data, &%{&1 | carried_by: [], processed_by: []})
    Store.reindex(%{model | nodes: nodes, data: data, prepared: false})
  end

  defp finish(model, flows) do
    model = Enum.reduce(flows, model, &defaults(&2, &1))
    model = model |> finalize_data() |> Store.ordered()
    active = active_ids(model)
    %{model | flow_ids: Enum.map(flows, & &1.id), active_ids: active, prepared: true}
  end

  defp duplicate_override(node) do
    {sid, _count} =
      node.overrides
      |> Enum.frequencies_by(& &1.threat_id)
      |> Enum.find(fn {_sid, count} -> count > 1 end)

    "Finding #{sid} have more than one override in #{node.name}"
  end

  defp flow_nodes(model), do: Enum.filter(model.nodes, &(&1.kind == :dataflow))

  defp sort_flows(model, flows) do
    ordered = Enum.sort_by(flows, & &1.order)

    if model.is_ordered do
      number(ordered, 1)
    else
      ordered
    end
  end

  defp number([], _n), do: []

  defp number([%Element{order: order} = flow | rest], _n) when order != -1 do
    [flow | rest]
  end

  defp number([flow | rest], n) do
    [%{flow | order: n} | number(rest, n + 1)]
  end

  defp match_responses(_model, flows) do
    by_id = Map.new(flows, &{&1.id, &1})
    by_id = Enum.reduce(flows, by_id, &link_declared/2)
    flows = Enum.map(flows, &Map.fetch!(by_id, &1.id))
    index = Enum.group_by(flows, &{&1.source_id, &1.sink_id})
    by_id = Enum.reduce(flows, by_id, &link_only_reverse(&1, &2, index))
    Enum.map(flows, &Map.fetch!(by_id, &1.id))
  end

  defp link_declared(flow, acc) do
    acc =
      if is_integer(flow.response_to_id) do
        acc
        |> Map.update!(flow.id, &%{&1 | is_response: true})
        |> Map.update!(flow.response_to_id, &put_response(&1, flow.id))
      else
        acc
      end

    if is_integer(flow.response_id) do
      Map.update!(acc, flow.response_id, &mark_response(&1, flow.id))
    else
      acc
    end
  end

  defp mark_response(response, flow_id) do
    response = %{response | is_response: true}
    if is_nil(response.response_to_id), do: %{response | response_to_id: flow_id}, else: response
  end

  defp link_only_reverse(flow, acc, index) do
    current = Map.fetch!(acc, flow.id)
    reverse = Map.get(index, {current.sink_id, current.source_id}, [])

    if current.is_response and is_nil(current.response_to_id) and length(reverse) == 1 do
      [request] = reverse
      link_reverse(acc, current, request)
    else
      acc
    end
  end

  defp link_reverse(acc, current, request) do
    acc
    |> Map.put(current.id, %{current | response_to_id: request.id})
    |> Map.update!(request.id, &put_response(&1, current.id))
  end

  defp put_response(request, id) do
    if is_nil(request.response_id), do: %{request | response_id: id}, else: request
  end

  defp duplicates(model, flows) do
    if model.on_duplicates == :no_action do
      {:ok, write_flows(model, flows)}
    else
      compare_groups(model, flows)
    end
  end

  defp compare_groups(model, flows) do
    groups = Enum.group_by(flows, &{&1.source_id, &1.sink_id})

    MAL.Fold.reduce(groups, flows, fn {_key, group}, flows ->
      case pair(model, group) do
        :ok -> {:ok, flows}
        {:ignore, ids} -> {:ok, mark_drawn(flows, ids)}
        {:error, error} -> {:error, [error]}
      end
    end)
    |> case do
      {:ok, flows} -> {:ok, write_flows(model, flows)}
      {:error, errors} -> {:error, errors}
    end
  end

  defp pair(model, group) do
    group
    |> combinations()
    |> Enum.reduce_while(:ok, fn {left, right}, acc ->
      if fingerprint(model, left) == fingerprint(model, right) and
           controls(left) == controls(right) do
        mark_duplicate(model, left, right, acc)
      else
        {:cont, acc}
      end
    end)
  end

  defp mark_duplicate(model, left, right, :ok) do
    if model.on_duplicates == :ignore do
      {:cont, {:ignore, [right.id]}}
    else
      {:halt, {:error, duplicate_error(model, left, right)}}
    end
  end

  defp mark_duplicate(model, _left, right, {:ignore, ids}) do
    if model.on_duplicates == :ignore do
      {:cont, {:ignore, [right.id | ids]}}
    else
      {:cont, {:ignore, ids}}
    end
  end

  defp combinations(group) do
    group
    |> Enum.with_index()
    |> Enum.flat_map(fn {left, index} ->
      group |> Enum.drop(index + 1) |> Enum.map(&{left, &1})
    end)
  end

  defp mark_drawn(flows, ids) do
    Enum.map(flows, fn flow ->
      if flow.id in ids, do: %{flow | is_drawn: true}, else: flow
    end)
  end

  defp fingerprint(model, flow) do
    defaults = Schema.defaults(:dataflow) |> Map.merge(Schema.defaults(:element))

    explicit =
      defaults
      |> Map.merge(flow.attrs)
      |> Map.put("isResponse", flow.is_response)
      |> Map.put("order", flow.order)
      |> Map.put("note", Map.get(flow.attrs, "note", ""))
      |> Map.drop(@ignored)

    %{
      source: flow.source_id,
      sink: flow.sink_id,
      data: MapSet.new(flow.data_ids),
      levels: Access.levels(flow),
      in_scope: flow.in_scope,
      in_boundary: flow.in_boundary,
      source_files: flow.source_files,
      attrs: explicit,
      description: Map.get(flow.attrs, "description", ""),
      max:
        Map.get(flow.attrs, "maxClassification", Schema.default(:element, "maxClassification")),
      min: Map.get(flow.attrs, "minTLSVersion", Schema.default(:element, "minTLSVersion")),
      source_name: source_name(model, flow)
    }
  end

  defp source_name(model, flow) do
    case Map.fetch(model.index, flow.source_id) do
      {:ok, source} -> {source.kind, source.name}
      :error -> nil
    end
  end

  defp controls(flow), do: Access.merged_controls(flow)

  defp duplicate_error(model, left, right) do
    source = Map.get(model.index, left.source_id)
    sink = Map.get(model.index, left.sink_id)

    %Error{
      construct: "duplicate",
      message:
        "Duplicate Dataflow found between #{label(source)} and #{label(sink)}: " <>
          "Dataflow(#{left.name}) is same as Dataflow(#{right.name})",
      element_id: right.id
    }
  end

  defp label(nil), do: "missing"

  defp label(element) do
    "#{Schema.class_name(element.kind)}(#{element.name})"
  end

  defp write_flows(model, flows) do
    Enum.reduce(flows, model, fn flow, model -> Store.put_node(model, flow) end)
  end

  defp defaults(model, flow) do
    flow = Store.node(model, flow.id)
    model = inherit_data(model, flow)
    flow = Store.node(model, flow.id)
    flow = sync_levels(model, flow)
    flow = merge_overrides(model, flow)
    model = Store.put_node(model, flow)
    flow = Store.node(model, flow.id)

    if flow.is_response do
      response_defaults(model, flow)
    else
      model
      |> forward_defaults(flow)
      |> enrich(flow)
      |> remember_ends(flow)
    end
  end

  defp inherit_data(model, flow) do
    source = Store.node(model, flow.source_id)
    ids = Enum.uniq(flow.data_ids ++ source.data_ids)
    Store.put_node(model, %{flow | data_ids: ids})
  end

  defp sync_levels(model, flow) do
    source = Store.node(model, flow.source_id)
    sink = Store.node(model, flow.sink_id)
    shared = MapSet.intersection(Access.levels(source), Access.levels(sink))

    if MapSet.size(shared) == 0 do
      %{flow | levels: Access.levels(flow)}
    else
      %{flow | levels: shared}
    end
  end

  defp merge_overrides(model, flow) do
    sink = Store.node(model, flow.sink_id)
    source = Store.node(model, flow.source_id)
    combined = sink.overrides
    ids = MapSet.new(combined, & &1.threat_id)

    extra =
      Enum.reject(source.overrides, fn override ->
        MapSet.member?(ids, override.threat_id)
      end)

    %{flow | overrides: combined ++ extra}
  end

  defp response_defaults(model, flow) do
    source = Store.node(model, flow.source_id)
    protocol = Map.get(source.attrs, "protocol", "")
    port = Map.get(source.attrs, "port", -1)
    encrypted = control_value(source, "isEncrypted")

    flow =
      flow
      |> Access.put_attr("protocol", protocol)
      |> Access.put_attr("srcPort", port)
      |> Access.put_control("isEncrypted", encrypted)

    Store.put_node(model, flow)
  end

  defp forward_defaults(model, flow) do
    source = Store.node(model, flow.source_id)
    sink = Store.node(model, flow.sink_id)
    protocol = Map.get(sink.attrs, "protocol", "")
    port = Map.get(sink.attrs, "port", -1)

    flow =
      flow
      |> Access.put_attr("protocol", protocol)
      |> Access.put_attr("dstPort", port)
      |> Access.put_control("isEncrypted", control_value(sink, "isEncrypted"))
      |> Access.put_control(
        "authenticatesDestination",
        control_value(source, "authenticatesDestination")
      )
      |> Access.put_control(
        "checksDestinationRevocation",
        control_value(source, "checksDestinationRevocation")
      )

    Store.put_node(model, flow)
  end

  defp enrich(model, flow) do
    flow = Store.node(model, flow.id)
    source = Store.node(model, flow.source_id)
    sink = Store.node(model, flow.sink_id)

    Enum.reduce(flow.data_ids, model, fn id, model ->
      data = Store.data(model, id)
      data = stored(data, source, sink)
      data = credentials(data)
      Store.put_data(model, data)
    end)
  end

  defp stored(data, source, sink) do
    if data.is_stored do
      %{
        data
        | is_dest_encrypted_at_rest: control_value(sink, "isEncryptedAtRest"),
          is_source_encrypted_at_rest: control_value(source, "isEncryptedAtRest")
      }
    else
      data
    end
  end

  defp credentials(data) do
    none = {:enum, "Lifetime", "NONE"}

    data =
      if data.credentials_life != none and not data.is_credentials do
        %{data | is_credentials: true}
      else
        data
      end

    if data.is_credentials and data.credentials_life == none do
      %{data | credentials_life: {:enum, "Lifetime", "UNKNOWN"}}
    else
      data
    end
  end

  defp remember_ends(model, flow) do
    flow = Store.node(model, flow.id)
    sink = Store.node(model, flow.sink_id)
    source = Store.node(model, flow.source_id)
    sink = %{sink | input_ids: sink.input_ids ++ [flow.id]}
    source = %{source | output_ids: source.output_ids ++ [flow.id]}

    model
    |> Store.put_node(sink)
    |> Store.put_node(source)
    |> index_data(flow)
  end

  defp index_data(model, flow) do
    Enum.reduce(flow.data_ids, model, fn id, model ->
      data = Store.data(model, id)
      carried = Enum.uniq(data.carried_by ++ [flow.id])
      processed = Enum.uniq(data.processed_by ++ [flow.source_id, flow.sink_id])
      Store.put_data(model, %{data | carried_by: carried, processed_by: processed})
    end)
  end

  defp finalize_data(model) do
    Enum.reduce(model.data, model, fn listed, model ->
      data = Store.data(model, listed.id)

      carried =
        data.carried_by
        |> Enum.map(&Store.node(model, &1))
        |> Enum.sort_by(& &1.name)
        |> Enum.map(& &1.id)

      processed =
        data.processed_by
        |> Enum.map(&Store.node(model, &1))
        |> Enum.sort_by(& &1.name)
        |> Enum.map(& &1.id)

      Store.put_data(model, %{data | carried_by: carried, processed_by: processed})
    end)
  end

  defp control_value(element, name), do: Map.get(Access.merged_controls(element), name)

  defp active_ids(model) do
    if model.ignore_unused do
      used = used_ids(model)
      model.nodes |> Enum.filter(&(&1.id in used)) |> sort_elements(model) |> Enum.map(& &1.id)
    else
      Enum.map(model.nodes, & &1.id)
    end
  end

  defp used_ids(model) do
    Enum.reduce(flow_nodes(model), MapSet.new(), fn flow, acc ->
      acc
      |> MapSet.put(flow.id)
      |> MapSet.put(flow.source_id)
      |> MapSet.put(flow.sink_id)
      |> boundary_chain(model, flow.source_id)
      |> boundary_chain(model, flow.sink_id)
    end)
  end

  defp boundary_chain(acc, model, id) do
    case Map.fetch(model.index, id) do
      {:ok, %{in_boundary: boundary}} when is_integer(boundary) ->
        walk_boundary(acc, model, boundary, MapSet.new())

      _ ->
        acc
    end
  end

  defp walk_boundary(acc, _model, nil, _seen), do: acc

  defp walk_boundary(acc, model, id, seen) do
    if MapSet.member?(seen, id) do
      acc
    else
      node = Store.node(model, id)
      acc = MapSet.put(acc, id)
      walk_boundary(acc, model, node.in_boundary, MapSet.put(seen, id))
    end
  end

  defp sort_elements(nodes, model) do
    flows = flow_nodes(model)

    orders =
      flows
      |> Enum.group_by(& &1.source_id)
      |> Map.new(fn {id, items} -> {id, Enum.min(Enum.map(items, & &1.order))} end)

    m = if orders == %{}, do: 0, else: Enum.max(Map.values(orders)) + 1

    Enum.sort_by(nodes, fn node ->
      {Map.get(orders, node.id, m), Schema.class_name(node.kind), node.order, node.name, node.id}
    end)
  end

  defp boundaries(model) do
    Enum.reduce_while(model.nodes, :ok, fn
      %Element{kind: :boundary} = boundary, :ok ->
        case parents(model, boundary, MapSet.new()) do
          {:ok, _names} -> {:cont, :ok}
          {:error, error} -> {:halt, {:error, [error]}}
        end

      _node, :ok ->
        {:cont, :ok}
    end)
  end

  @doc false
  @spec parents(map(), Element.t(), MapSet.t()) :: {:ok, [Element.t()]} | {:error, Error.t()}
  def parents(model, element, seen) do
    seen = MapSet.put(seen, element.id)

    case element.in_boundary do
      nil ->
        {:ok, []}

      id ->
        parent_step(model, id, seen)
    end
  end

  defp parent_step(model, id, seen) do
    if MapSet.member?(seen, id) do
      cycle_error(model, id)
    else
      append_parent(model, id, seen)
    end
  end

  defp cycle_error(model, id) do
    parent = Map.get(model.index, id)

    {:error,
     %Error{
       construct: "boundary",
       message: "Cyclic trust boundary hierarchy at #{inspect(parent && parent.name)}",
       element_id: id
     }}
  end

  defp append_parent(model, id, seen) do
    parent = Store.node(model, id)

    case parents(model, parent, seen) do
      {:ok, rest} -> {:ok, [parent | rest]}
      {:error, error} -> {:error, error}
    end
  end

  defp override_ids(model) do
    Enum.reduce_while(model.nodes, :ok, fn node, :ok ->
      ids = Enum.map(node.overrides, & &1.threat_id)

      if length(ids) == length(Enum.uniq(ids)) do
        {:cont, :ok}
      else
        {:halt,
         {:error,
          [
            %Error{
              construct: "element",
              message: duplicate_override(node),
              element_id: node.id
            }
          ]}}
      end
    end)
  end
end
