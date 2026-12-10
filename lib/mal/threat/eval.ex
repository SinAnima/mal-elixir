defmodule MAL.Threat.Eval do
  @moduledoc false

  alias MAL.Threat.Error
  alias MAL.Threat.Finding
  alias MAL.ThreatModel.Access
  alias MAL.ThreatModel.Element
  alias MAL.ThreatModel.Schema
  alias MAL.ThreatModel.Store

  @severity %{
    "very high" => 5,
    "critical" => 5,
    "high" => 4,
    "medium" => 3,
    "low" => 2,
    "very low" => 1,
    "info" => 0
  }

  @doc false
  @spec run(map(), [map()], keyword()) :: {:ok, map()} | {:error, [Error.t()]}
  def run(model, rules, opts) do
    max_elements = Keyword.get(opts, :max_elements, 10_000)
    max_findings = Keyword.get(opts, :max_findings, 10_000)
    excluded = MapSet.new(Keyword.get(opts, :exclude, []))

    rules =
      if Keyword.get(opts, :include_deprecated, false),
        do: rules,
        else: Enum.reject(rules, &is_binary(&1.deprecated))

    if length(model.nodes) > max_elements do
      {:error, [%Error{construct: "limit", message: "element limit #{max_elements} exceeded"}]}
    else
      walk(model, rules, excluded, max_findings)
    end
  end

  defp walk(model, rules, excluded, max_findings) do
    ids = model.active_ids || Enum.map(model.nodes, & &1.id)

    Enum.reduce_while(ids, {:ok, [], [], [], 0, 0, model}, fn id,
                                                              {:ok, open, dropped, incomplete,
                                                               open_n, drop_n, model} ->
      element = Store.node(model, id)

      if element.in_scope do
        judge(model, element, rules, %{
          excluded: excluded,
          max_findings: max_findings,
          open: open,
          dropped: dropped,
          incomplete: incomplete,
          open_n: open_n,
          drop_n: drop_n
        })
      else
        {:cont,
         {:ok, open, dropped, incomplete, open_n, drop_n,
          Store.put_node(model, %{element | findings: []})}}
      end
    end)
    |> case do
      {:ok, open, dropped, incomplete, _open_n, _drop_n, model} ->
        {:ok, %{findings: open, excluded: dropped, incomplete: incomplete, model: model}}

      {:error, errors} ->
        {:error, errors}
    end
  end

  defp judge(model, element, rules, counts) do
    force = force_ids(model, element)

    initial = %{
      open: counts.open,
      dropped: counts.dropped,
      incomplete: counts.incomplete,
      open_n: counts.open_n,
      drop_n: counts.drop_n,
      element: element
    }

    rules
    |> Enum.reduce_while({:cont, initial}, fn rule, {:cont, state} ->
      judge_rule(model, rule, force, counts.excluded, counts.max_findings, state)
    end)
    |> finish_element(model)
  end

  defp judge_rule(model, rule, force, excluded, max_findings, state) do
    case consider(model, state.element, rule, force) do
      :skip ->
        {:cont, {:cont, state}}

      {:error, message} ->
        item = %{sid: rule.id, element_id: state.element.id, message: message}
        {:cont, {:cont, %{state | incomplete: state.incomplete ++ [item]}}}

      {:match, _matched} ->
        accept(model, rule, excluded, max_findings, state)
    end
  end

  defp finish_element({:cont, state}, model) do
    {:cont,
     {:ok, state.open, state.dropped, state.incomplete, state.open_n, state.drop_n,
      Store.put_node(model, state.element)}}
  end

  defp finish_element({:error, errors}, _model), do: {:halt, {:error, errors}}

  defp consider(model, element, rule, force) do
    case apply_rule(model, element, rule) do
      {:ok, true} ->
        {:match, true}

      {:ok, false} ->
        if MapSet.member?(force, rule.id), do: {:match, true}, else: :skip

      {:error, message} ->
        {:error, message}
    end
  end

  defp accept(model, rule, excluded_ids, max_findings, state) do
    total = state.open_n + state.drop_n

    cond do
      total >= max_findings ->
        limit_error(rule, max_findings)

      MapSet.member?(excluded_ids, rule.id) ->
        {:cont, {:cont, state}}

      true ->
        record(model, rule, state)
    end
  end

  defp limit_error(rule, max_findings) do
    {:halt,
     {:error,
      [
        %Error{
          construct: "limit",
          message: "finding limit #{max_findings} exceeded",
          sid: rule.id
        }
      ]}}
  end

  defp record(model, rule, state) do
    case excluding(model, state.element, rule.id) do
      nil -> {:cont, {:cont, push_open(rule, state)}}
      assumption -> {:cont, {:cont, push_excluded(rule, state, assumption)}}
    end
  end

  defp push_open(rule, state) do
    finding = build(rule, state.element, Integer.to_string(state.open_n + 1), nil)
    element = put_finding(state.element, finding)
    %{state | open: state.open ++ [finding], open_n: state.open_n + 1, element: element}
  end

  defp push_excluded(rule, state, assumption) do
    finding = build(rule, state.element, Integer.to_string(state.drop_n + 1), assumption)
    %{state | dropped: state.dropped ++ [finding], drop_n: state.drop_n + 1}
  end

  defp put_finding(element, finding) do
    %{
      element
      | findings: element.findings ++ [finding],
        severity: max(element.severity, severity_rank(finding.severity))
    }
  end

  defp excluding(model, element, sid) do
    global = Enum.filter(model.assumptions, &(is_list(&1.exclude) and &1.exclude != []))

    Enum.find(element.assumptions ++ global, fn assumption ->
      sid in assumption.exclude
    end)
  end

  defp build(rule, element, id, assumption) do
    fields = Map.merge(catalog_fields(rule), override_fields(element, rule.id))

    %Finding{
      id: id,
      threat_id: rule.id,
      element_id: element.id,
      target: element.name,
      severity: fields["severity"],
      condition: fields["condition"],
      description: fields["description"],
      details: fields["details"],
      mitigations: fields["mitigations"],
      example: fields["example"],
      references: fields["references"],
      likelihood: fields["likelihood"],
      response: fields["response"],
      cvss: fields["cvss"],
      assumption: assumption
    }
  end

  defp catalog_fields(rule) do
    %{
      "description" => rule.description || "",
      "details" => rule.details || "",
      "severity" => rule.severity || "",
      "mitigations" => rule.mitigations || "",
      "example" => rule.example || "",
      "references" => rule.references || "",
      "condition" => rule.condition || "",
      "likelihood" => rule.likelihood || "",
      "response" => "",
      "cvss" => ""
    }
  end

  defp override_fields(element, sid) do
    case Enum.find(element.overrides, &(&1.threat_id == sid)) do
      nil ->
        %{}

      override ->
        override.set
        |> Map.drop(["element", "target", "id", "threat_id"])
        |> Enum.reject(fn {_key, value} -> is_nil(value) end)
        |> Map.new()
    end
  end

  defp force_ids(model, %Element{kind: :dataflow} = flow) do
    own = MapSet.new(flow.overrides, & &1.threat_id)

    drop =
      [flow.source_id, flow.sink_id]
      |> Enum.filter(&is_integer/1)
      |> Enum.flat_map(fn id -> Enum.map(Store.node(model, id).overrides, & &1.threat_id) end)
      |> MapSet.new()

    MapSet.difference(own, drop)
  end

  defp force_ids(_model, element), do: MapSet.new(element.overrides, & &1.threat_id)

  defp targets?(_element, %{targets: []}), do: true

  defp targets?(element, rule) do
    Enum.any?(rule.targets, &Schema.kind_of?(element.kind, &1))
  end

  @doc false
  @spec apply_rule(map(), Element.t(), map()) :: {:ok, boolean()} | {:error, String.t()}
  def apply_rule(model, element, rule) do
    cond do
      not targets?(element, rule) ->
        {:ok, false}

      rule.condition in [nil, ""] ->
        {:ok, false}

      true ->
        case eval(rule.ast, model, element, %{}) do
          {:ok, value} -> {:ok, truthy?(value)}
          {:error, message} -> {:error, message}
        end
    end
  end

  defp eval({:and, left, right}, model, target, env) do
    with {:ok, value} <- eval(left, model, target, env) do
      if truthy?(value), do: eval(right, model, target, env), else: {:ok, value}
    end
  end

  defp eval({:or, left, right}, model, target, env) do
    with {:ok, value} <- eval(left, model, target, env) do
      if truthy?(value), do: {:ok, value}, else: eval(right, model, target, env)
    end
  end

  defp eval({:not, expr}, model, target, env) do
    with {:ok, value} <- eval(expr, model, target, env), do: {:ok, not truthy?(value)}
  end

  defp eval({:is, left, right}, model, target, env),
    do: compare(left, right, model, target, env, &==/2)

  defp eval({:eq, left, right}, model, target, env),
    do: compare(left, right, model, target, env, &==/2)

  defp eval({:neq, left, right}, model, target, env),
    do: compare(left, right, model, target, env, &!=/2)

  defp eval({:lt, left, right}, model, target, env) do
    with {:ok, left} <- eval(left, model, target, env),
         {:ok, right} <- eval(right, model, target, env) do
      less(left, right)
    end
  end

  defp eval({:in, left, right}, model, target, env) do
    with {:ok, left} <- eval(left, model, target, env),
         {:ok, right} <- eval(right, model, target, env) do
      if is_list(right), do: {:ok, left in right}, else: {:error, "in expects a tuple"}
    end
  end

  defp eval({:any, var, collection, body}, model, target, env) do
    with {:ok, items} <- eval(collection, model, target, env) do
      any?(List.wrap(items), var, body, model, target, env)
    end
  end

  defp eval({:call, receiver, "hasDataLeaks", []}, model, target, env) do
    with {:ok, flow} <- eval(receiver, model, target, env), do: leaks(model, flow)
  end

  defp eval({:call, receiver, "checkTLSVersion", [flows]}, model, target, env) do
    with {:ok, element} <- eval(receiver, model, target, env),
         {:ok, flows} <- eval(flows, model, target, env) do
      tls(model, element, List.wrap(flows))
    end
  end

  defp eval({:call, _receiver, name, args}, _model, _target, _env) do
    {:error, "unsupported call #{name}/#{length(args)}"}
  end

  defp eval({:tuple, items}, model, target, env) do
    Enum.reduce_while(items, {:ok, []}, fn item, {:ok, acc} ->
      case eval(item, model, target, env) do
        {:ok, value} -> {:cont, {:ok, acc ++ [value]}}
        {:error, message} -> {:halt, {:error, message}}
      end
    end)
  end

  defp eval({:attr, [head | rest]}, model, target, env) do
    with {:ok, value} <- root(head, model, target, env), do: walk(rest, model, value)
  end

  defp eval({:bool, value}, _model, _target, _env), do: {:ok, value}
  defp eval({:string, value}, _model, _target, _env), do: {:ok, value}
  defp eval({:int, value}, _model, _target, _env), do: {:ok, value}
  defp eval({:enum, _, _} = value, _model, _target, _env), do: {:ok, value}

  defp eval(other, _model, _target, _env),
    do: {:error, "unsupported expression #{inspect(other)}"}

  defp compare(left, right, model, target, env, fun) do
    with {:ok, left} <- eval(left, model, target, env),
         {:ok, right} <- eval(right, model, target, env) do
      {:ok, fun.(left, right)}
    end
  end

  defp less({:enum, _, _} = left, {:enum, _, _} = right) do
    with {:ok, left} <- rank(left), {:ok, right} <- rank(right), do: {:ok, left < right}
  end

  defp less(left, right) when is_number(left) and is_number(right), do: {:ok, left < right}
  defp less(_left, _right), do: {:error, "cannot compare values"}

  defp rank(value) do
    case Schema.rank(value) do
      {:ok, rank} -> {:ok, rank}
      :error -> {:error, "cannot compare values"}
    end
  end

  defp any?(items, var, body, model, target, env) do
    Enum.reduce_while(items, {:ok, false}, fn item, {:ok, false} ->
      any_item(eval(body, model, target, Map.put(env, var, item)))
    end)
  end

  defp any_item({:ok, value}) do
    if truthy?(value), do: {:halt, {:ok, true}}, else: {:cont, {:ok, false}}
  end

  defp any_item({:error, message}), do: {:halt, {:error, message}}

  defp leaks(model, %Element{} = flow) do
    with {:ok, data} <- Access.get(model, flow, "data"),
         {:ok, source} <- Access.get(model, flow, "source"),
         {:ok, sink} <- Access.get(model, flow, "sink"),
         {:ok, flow_max} <- Access.get(model, flow, "maxClassification"),
         {:ok, source_max} <- Access.get(model, source, "maxClassification"),
         {:ok, sink_max} <- Access.get(model, sink, "maxClassification") do
      {:ok,
       Enum.any?(data, fn item ->
         rank = class_rank(item.classification)

         rank > class_rank(source_max) or rank > class_rank(sink_max) or
           rank > class_rank(flow_max)
       end)}
    end
  end

  defp leaks(_model, _other), do: {:error, "hasDataLeaks requires a data flow"}

  defp tls(model, %Element{} = element, flows) do
    with {:ok, minimum} <- Access.get(model, element, "minTLSVersion") do
      Enum.reduce_while(flows, {:ok, false}, fn flow, {:ok, false} ->
        tls_flow(model, flow, minimum)
      end)
    end
  end

  defp tls(_model, _element, _flows), do: {:error, "checkTLSVersion requires an element"}

  defp tls_flow(model, flow, minimum) do
    case Access.get(model, flow, "tlsVersion") do
      {:ok, version} -> tls_result(less(version, minimum))
      {:error, message} -> {:halt, {:error, message}}
    end
  end

  defp tls_result({:ok, true}), do: {:halt, {:ok, true}}
  defp tls_result({:ok, false}), do: {:cont, {:ok, false}}
  defp tls_result({:error, message}), do: {:halt, {:error, message}}

  defp class_rank(value) do
    case Schema.rank(value) do
      {:ok, rank} -> rank
      :error -> -1
    end
  end

  defp walk([], _model, value), do: {:ok, value}

  defp walk([key | rest], model, value) do
    case Access.get(model, value, key) do
      {:ok, next} -> walk(rest, model, next)
      {:error, message} -> {:error, message}
    end
  end

  defp root("target", _model, target, _env), do: {:ok, target}

  defp root(name, _model, _target, env) do
    case Map.fetch(env, name) do
      {:ok, value} -> {:ok, value}
      :error -> {:error, "unknown name #{name}"}
    end
  end

  defp truthy?(value) when value in [false, nil, 0, ""], do: false
  defp truthy?(value) when is_list(value), do: value != []
  defp truthy?(%MapSet{} = value), do: MapSet.size(value) > 0
  defp truthy?(_value), do: true

  defp severity_rank(value) when is_integer(value), do: max(value, 0)

  defp severity_rank(value) when is_binary(value) do
    Map.get(@severity, String.downcase(String.trim(value)), 0)
  end

  defp severity_rank(_value), do: 0
end
