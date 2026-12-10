defmodule MAL.ThreatModel.Diagram do
  @moduledoc false

  alias MAL.ThreatModel.Access
  alias MAL.ThreatModel.Element
  alias MAL.ThreatModel.Store

  @doc false
  @spec dfd(map(), keyword()) :: String.t()
  def dfd(model, opts \\ []) do
    levels = levels_opt(Keyword.get(opts, :levels))
    merge = Keyword.get(opts, :merge_responses, model.merge_responses)
    color = Keyword.get(opts, :colormap, model.colormap)
    nodes = visible(model)

    body =
      nodes
      |> top_level()
      |> Enum.map_join("\n", &block(&1, nodes, levels, color))

    edges =
      nodes
      |> Enum.filter(&(&1.kind == :dataflow))
      |> Enum.sort_by(& &1.id)
      |> Enum.reject(&skip_flow?(&1, nodes, levels, merge))
      |> Enum.map_join("\n", &edge(&1, nodes, merge, color))

    classes = class_lines(nodes, color)

    ["flowchart LR", body, edges, classes]
    |> Enum.reject(&(&1 == ""))
    |> Enum.join("\n")
    |> Kernel.<>("\n")
  end

  @doc false
  @spec sequence(map()) :: String.t()
  def sequence(model) do
    nodes = visible(model)
    participants = Enum.reject(nodes, &(&1.kind in [:dataflow, :boundary]))
    flows = ordered_flows(model, nodes)

    header = Enum.map_join(participants, "\n", &participant/1)
    messages = messages(flows, nodes)

    ["sequenceDiagram", header, messages]
    |> Enum.reject(&(&1 == ""))
    |> Enum.join("\n")
    |> Kernel.<>("\n")
  end

  defp visible(model) do
    ids = model.active_ids || Enum.map(model.nodes, & &1.id)
    Enum.map(ids, &Store.node(model, &1))
  end

  defp top_level(nodes) do
    nodes
    |> Enum.reject(&(&1.kind == :dataflow))
    |> Enum.filter(fn
      %Element{kind: :boundary, in_boundary: nil} -> true
      %Element{kind: :boundary} -> false
      %Element{in_boundary: nil} -> true
      _ -> false
    end)
    |> Enum.sort_by(& &1.id)
  end

  defp block(%Element{kind: :boundary} = boundary, nodes, levels, color) do
    children =
      nodes
      |> Enum.filter(&(&1.in_boundary == boundary.id and &1.kind != :dataflow))
      |> Enum.sort_by(& &1.id)
      |> Enum.map(&block(&1, nodes, levels, color))
      |> Enum.reject(&(&1 == ""))

    label = boundary_label(boundary.name)
    inner = Enum.map_join(children, "\n", &indent/1)

    body = if inner == "", do: "", else: "\n" <> inner <> "\n"
    "subgraph b#{boundary.id}[\"#{label}\"]#{body}end"
  end

  defp block(element, _nodes, levels, color) do
    if kept?(element, levels) do
      "n#{element.id}[\"#{wrap(element.name) |> mermaid_text()}\"]#{class(element, color)}"
    else
      ""
    end
  end

  defp edge(flow, nodes, merge, color) do
    label =
      if merge and is_integer(flow.response_id) do
        response = Enum.find(nodes, &(&1.id == flow.response_id))
        wrap(flow.name) <> "<br/>" <> wrap(response.name)
      else
        wrap(flow.name)
      end

    "n#{flow.source_id} -->|#{mermaid_text(label)}| n#{flow.sink_id}#{class(flow, color)}"
  end

  defp skip_flow?(flow, nodes, levels, merge) do
    flow.is_drawn or not kept_flow?(flow, nodes, levels) or
      (merge and flow.is_response and is_integer(flow.response_to_id))
  end

  defp kept_flow?(flow, nodes, nil) do
    present?(nodes, flow.source_id) and present?(nodes, flow.sink_id)
  end

  defp kept_flow?(flow, nodes, levels) do
    source = Enum.find(nodes, &(&1.id == flow.source_id))
    sink = Enum.find(nodes, &(&1.id == flow.sink_id))

    cond do
      is_nil(source) or is_nil(sink) -> false
      not MapSet.disjoint?(Access.levels(flow), levels) -> true
      kept?(source, levels) and kept?(sink, levels) -> true
      true -> false
    end
  end

  defp kept?(_element, nil), do: true
  defp kept?(element, levels), do: not MapSet.disjoint?(Access.levels(element), levels)

  defp present?(nodes, id), do: Enum.any?(nodes, &(&1.id == id))

  defp participant(element) do
    kind =
      case element.kind do
        :actor -> "actor"
        :datastore -> "database"
        _ -> "participant"
      end

    "#{kind} n#{element.id} as #{mermaid_text(element.name)}"
  end

  defp ordered_flows(model, nodes) do
    ids = model.flow_ids || nodes |> Enum.filter(&(&1.kind == :dataflow)) |> Enum.map(& &1.id)
    ids |> Enum.map(&Store.node(model, &1)) |> Enum.filter(&present?(nodes, &1.id))
  end

  defp messages(flows, nodes) do
    by_id = Map.new(flows, &{&1.id, &1})

    Enum.flat_map(flows, fn flow ->
      if flow.is_response and is_integer(flow.response_to_id) and
           Map.has_key?(by_id, flow.response_to_id) do
        []
      else
        [message(flow, nodes) | response_message(flow, by_id, nodes)]
      end
    end)
    |> Enum.join("\n")
  end

  defp response_message(flow, by_id, nodes) do
    case Map.get(by_id, flow.response_id) do
      nil -> []
      response -> [message(response, nodes)]
    end
  end

  defp message(flow, _nodes) do
    arrow = if flow.is_response, do: "-->>", else: "->>"
    "n#{flow.source_id}#{arrow}n#{flow.sink_id}: #{mermaid_text(flow.name)}"
  end

  defp class_lines(_nodes, false), do: ""

  defp class_lines(nodes, true) do
    defs = """
    classDef veryHigh fill:#7f1d1d,color:#fff
    classDef high fill:#b91c1c,color:#fff
    classDef medium fill:#d97706,color:#111
    classDef low fill:#ca8a04,color:#111
    classDef veryLow fill:#65a30d,color:#111
    """

    used = Enum.any?(nodes, &(class_token(&1) != nil))
    if used, do: String.trim(defs), else: ""
  end

  defp class(_element, false), do: ""

  defp class(element, true) do
    case class_token(element) do
      nil -> ""
      token -> ":::#{token}"
    end
  end

  defp class_token(element) do
    case element.severity do
      5 -> "veryHigh"
      4 -> "high"
      3 -> "medium"
      2 -> "low"
      1 -> "veryLow"
      _ -> nil
    end
  end

  defp levels_opt(nil), do: nil
  defp levels_opt(levels), do: MapSet.new(List.wrap(levels))

  defp boundary_label(name) do
    name
    |> String.split("\n")
    |> Enum.flat_map(&wrap_line(&1, 18, []))
    |> Enum.map_join("<br/>", fn line -> line |> mermaid_text() |> html() end)
  end

  defp wrap(text) do
    text
    |> String.split("\n")
    |> Enum.flat_map(&wrap_line(&1, 18, []))
    |> Enum.join("<br/>")
  end

  defp wrap_line("", _width, acc), do: Enum.reverse(acc)

  defp wrap_line(text, width, acc) do
    if String.length(text) <= width do
      Enum.reverse([text | acc])
    else
      {line, rest} = split_width(text, width)
      wrap_line(String.trim_leading(rest), width, [line | acc])
    end
  end

  defp split_width(text, width) do
    chunk = String.slice(text, 0, width)

    case String.split(chunk, " ") do
      [one] ->
        if String.length(text) > width and String.contains?(String.slice(text, width, 1), " ") do
          {one, String.slice(text, width, String.length(text))}
        else
          cut(text, width)
        end

      parts ->
        line = parts |> Enum.drop(-1) |> Enum.join(" ")
        if line == "", do: cut(text, width), else: {line, String.replace_prefix(text, line, "")}
    end
  end

  defp cut(text, width),
    do: {String.slice(text, 0, width), String.slice(text, width, String.length(text))}

  defp html(text) do
    text
    |> String.replace("&", "&amp;")
    |> String.replace("<", "&lt;")
    |> String.replace(">", "&gt;")
  end

  defp mermaid_text(text) do
    text
    |> String.replace("\\", "\\\\")
    |> String.replace("\"", "\\\"")
    |> String.replace("\n", " ")
    |> String.replace("[", "［")
    |> String.replace("]", "］")
    |> String.replace("#", "\\#")
    |> String.replace(";", "\\;")
    |> String.replace("|", "\\|")
  end

  defp indent(text) do
    text
    |> String.split("\n")
    |> Enum.map_join("\n", &("  " <> &1))
  end
end
