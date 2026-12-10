defmodule MAL.Threat.Report do
  @moduledoc false

  alias MAL.Threat.Analysis
  alias MAL.Threat.Error
  alias MAL.ThreatModel.Element
  alias MAL.ThreatModel.Prepare
  alias MAL.ThreatModel.Schema

  require EEx

  @template Path.expand("../../../priv/threat/report.md.eex", __DIR__)
  EEx.function_from_file(:defp, :render_template, @template, [:assigns])

  @doc false
  @spec render(Analysis.t()) :: String.t()
  def render(%Analysis{} = analysis) do
    render_template(
      model: analysis.model,
      findings: analysis.findings,
      excluded: analysis.excluded,
      incomplete: analysis.incomplete
    )
  end

  @doc false
  @spec escape(term()) :: String.t()
  def escape(nil), do: ""

  def escape(value) do
    value
    |> to_string()
    |> String.replace(~r/(?<!\\)\$/, "\\$")
    |> html()
  end

  @doc false
  @spec parent_name(map(), integer()) :: String.t()
  def parent_name(model, id) do
    case parents(model, id) do
      {:ok, [parent | _]} -> parent.name
      {:ok, []} -> ""
      {:error, message} -> message
    end
  end

  @doc false
  @spec parent_names(map(), integer()) :: [String.t()] | String.t()
  def parent_names(model, id) do
    case parents(model, id) do
      {:ok, list} -> Enum.map(list, & &1.name)
      {:error, message} -> message
    end
  end

  @doc false
  @spec finding_count(Element.t()) :: String.t()
  def finding_count(%Element{findings: findings}), do: Integer.to_string(length(findings))
  def finding_count(other), do: "ERROR: getFindingCount method is not valid for #{inspect(other)}"

  @doc false
  @spec element_type(Element.t()) :: String.t()
  def element_type(%Element{kind: kind}), do: Schema.class_name(kind)
  def element_type(other), do: "ERROR: getElementType method is not valid for #{inspect(other)}"

  @doc false
  @spec in_scope_findings(Element.t()) :: [term()] | String.t()
  def in_scope_findings(%Element{in_scope: false}), do: []
  def in_scope_findings(%Element{findings: findings}), do: findings

  def in_scope_findings(other),
    do: "ERROR: getInScopeFindings method is not valid for #{inspect(other)}"

  @doc false
  @spec stale(map(), Path.t(), integer()) ::
          {:ok, [String.t()]} | {:error, [MAL.Threat.Error.t()]}
  def stale(model, model_path, days) when is_integer(days) do
    model_path = Path.expand(model_path)
    directory = Path.dirname(model_path)

    case File.stat(model_path) do
      {:ok, stat} ->
        collect_stale(model, directory, model_path, stat.mtime, days)

      {:error, reason} ->
        {:error, [%Error{construct: "file", message: "#{model_path}: #{inspect(reason)}"}]}
    end
  end

  defp collect_stale(model, directory, model_path, mtime, days) do
    lines = ["Checking for code #{days} days older than this model."]

    {lines, errors} =
      Enum.reduce(model.nodes, {lines, []}, fn element, acc ->
        sources(element, directory, model_path, mtime, days, acc)
      end)

    if errors == [], do: {:ok, lines}, else: {:error, errors}
  end

  defp sources(element, directory, model_path, mtime, days, acc) do
    Enum.reduce(element.source_files, acc, fn relative, {lines, errors} ->
      stale_file(directory, model_path, mtime, relative, days, lines, errors)
    end)
  end

  defp parents(model, id) do
    element = Enum.find(model.nodes, &(&1.id == id))

    cond do
      is_nil(element) ->
        {:error, "missing element #{id}"}

      element.kind != :boundary ->
        {:error,
         "ERROR: getParentName method is not valid for #{Schema.class_name(element.kind)}"}

      true ->
        Prepare.parents(model, element, MapSet.new())
        |> case do
          {:ok, list} -> {:ok, list}
          {:error, error} -> {:error, error.message}
        end
    end
  end

  defp stale_file(directory, model_path, model_mtime, relative, days, lines, errors) do
    expanded = Path.expand(relative, directory)

    cond do
      not inside?(expanded, directory) ->
        error = %Error{
          construct: "stale",
          message: "source path escapes the model directory: #{relative}"
        }

        {lines, errors ++ [error]}

      not File.exists?(expanded) ->
        {lines ++ ["warning: missing source file #{expanded}"], errors}

      true ->
        {:ok, stat} = File.stat(expanded)
        age = day_delta(stat.mtime, model_mtime)

        line =
          cond do
            age >= days ->
              "This model is #{age} days older than #{expanded}."

            age <= -days ->
              "Model script #{model_path} is only #{-age} days newer than source code file #{expanded}"

            true ->
              nil
          end

        {if(line, do: lines ++ [line], else: lines), errors}
    end
  end

  defp inside?(path, directory) do
    root = String.trim_trailing(directory, "/") <> "/"
    String.starts_with?(path <> "/", root)
  end

  defp day_delta(source, model) do
    seconds = NaiveDateTime.diff(NaiveDateTime.from_erl!(source), NaiveDateTime.from_erl!(model))
    floor_div(seconds, 86_400)
  end

  defp floor_div(value, divisor) when value < 0, do: -div(-value + divisor - 1, divisor)
  defp floor_div(value, divisor), do: div(value, divisor)

  defp html(text) do
    text
    |> String.replace("&", "&amp;")
    |> String.replace("<", "&lt;")
    |> String.replace(">", "&gt;")
  end

  @doc false
  @spec assumption_rows(map()) :: String.t()
  def assumption_rows(model) do
    Enum.map_join(model.assumptions, "\n", fn assumption ->
      excludes = assumption.exclude |> List.wrap() |> Enum.join(", ")
      "| #{escape(assumption.name)} | #{escape(excludes)} |"
    end)
  end

  @doc false
  @spec flow_rows(map()) :: String.t()
  def flow_rows(model) do
    Enum.map_join(flows(model), "\n", fn flow ->
      "| #{escape(flow.name)} | #{escape(name_of(model, flow.source_id))} | #{escape(name_of(model, flow.sink_id))} | #{escape(data_names(model, flow))} | #{escape(attr(flow, "protocol"))} | #{attr(flow, "dstPort")} |"
    end)
  end

  @doc false
  @spec data_rows(map()) :: String.t()
  def data_rows(model) do
    Enum.map_join(model.data, "\n", fn data ->
      "| #{escape(data.name)} | #{escape(data.description)} | #{member(data.classification)} |"
    end)
  end

  defp flows(model), do: Enum.filter(model.nodes, &(&1.kind == :dataflow))

  defp name_of(model, id) do
    case Enum.find(model.nodes, &(&1.id == id)) do
      nil -> ""
      node -> node.name
    end
  end

  defp data_names(model, flow) do
    flow.data_ids
    |> Enum.map(fn id ->
      case Enum.find(model.data, &(&1.id == id)) do
        nil -> nil
        data -> data.name
      end
    end)
    |> Enum.reject(&is_nil/1)
    |> Enum.join(", ")
  end

  defp attr(flow, name), do: Map.get(flow.attrs, name, "")

  defp member({:enum, _enum, member}), do: member
  defp member(other), do: to_string(other)
end
