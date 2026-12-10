defmodule MAL.ThreatModel.Decode do
  @moduledoc false

  alias MAL.Threat.Error
  alias MAL.ThreatModel.Build
  alias MAL.ThreatModel.Schema

  @top ~w(name description isOrdered onDuplicates mergeResponses ignoreUnused assumptions boundaries data elements flows threatsFile colormap)

  @doc false
  @spec load(Path.t()) :: {:ok, map()} | {:error, [Error.t()]}
  def load(path) when is_binary(path) do
    case File.read(path) do
      {:ok, source} ->
        load_string(source)

      {:error, reason} ->
        {:error, [%Error{construct: "file", message: "#{path}: #{inspect(reason)}"}]}
    end
  end

  @doc false
  @spec load_string(String.t()) :: {:ok, map()} | {:error, [Error.t()]}
  def load_string(source) when is_binary(source) do
    case Jason.decode(source) do
      {:ok, object} when is_map(object) ->
        decode(object)

      {:ok, _other} ->
        {:error, [%Error{construct: "syntax", message: "threat model JSON must be an object"}]}

      {:error, reason} ->
        {:error, [%Error{construct: "syntax", message: Exception.message(reason)}]}
    end
  end

  defp decode(object) do
    unknown = object |> Map.keys() |> Enum.reject(&(&1 in @top))

    if unknown != [] do
      {:error,
       [%Error{construct: "element", message: "unknown threat model field #{hd(unknown)}"}]}
    else
      decode_known(object)
    end
  end

  defp decode_known(object) do
    case Map.fetch(object, "name") do
      :error ->
        {:error,
         [%Error{construct: "element", message: "name property missing for threat model"}]}

      {:ok, name} when is_binary(name) ->
        model =
          Build.new(
            name: name,
            description: Map.get(object, "description", ""),
            is_ordered: Map.get(object, "isOrdered", false),
            on_duplicates: Map.get(object, "onDuplicates", "NO_ACTION"),
            merge_responses: Map.get(object, "mergeResponses", false),
            ignore_unused: Map.get(object, "ignoreUnused", false),
            assumptions: Map.get(object, "assumptions", [])
          )

        model
        |> boundaries(Map.get(object, "boundaries", []))
        |> data_items(Map.get(object, "data", []))
        |> elements(Map.get(object, "elements", []))
        |> flows(Map.get(object, "flows", []))
        |> Build.validate()

      {:ok, _other} ->
        {:error, [%Error{construct: "element", message: "threat model name must be a string"}]}
    end
  end

  defp boundaries(model, items), do: Enum.reduce(items, model, &boundary(&2, &1))

  defp boundary(model, item) when is_map(item) do
    case Map.pop(item, "name") do
      {name, rest} when is_binary(name) -> Build.add(model, :boundary, name, drop_derived(rest))
      _ -> add_error(model, "name property missing in boundary")
    end
  end

  defp data_items(model, items), do: Enum.reduce(items, model, &datum(&2, &1))

  defp datum(model, item) when is_map(item) do
    case Map.pop(item, "name") do
      {name, rest} when is_binary(name) ->
        rest = Map.drop(rest, ["carriedBy", "processedBy"])
        Build.add_data(model, name, rest)

      _ ->
        add_error(model, "name property missing in data")
    end
  end

  defp elements(model, items),
    do:
      Enum.reduce(Enum.with_index(items), model, fn {item, index}, model ->
        element(model, item, index)
      end)

  defp element(model, item, index) when is_map(item) do
    {class_name, item} = Map.pop(item, "__class__", "Asset")

    case Schema.kind(class_name) do
      :error ->
        add_error(model, "Unknown element class: #{class_name}")

      {:ok, :dataflow} ->
        add_error(model, "Unknown element class: Dataflow")

      {:ok, :boundary} ->
        add_error(model, "Unknown element class: Boundary")

      {:ok, kind} ->
        case Map.pop(item, "name") do
          {name, rest} when is_binary(name) -> Build.add(model, kind, name, drop_derived(rest))
          _ -> add_error(model, "name property missing in element #{index}")
        end
    end
  end

  defp flows(model, items),
    do:
      Enum.reduce(Enum.with_index(items), model, fn {item, index}, model ->
        flow(model, item, index)
      end)

  defp flow(model, item, index) when is_map(item) do
    {name, item} = Map.pop(item, "name")
    {source, item} = Map.pop(item, "source")
    {sink, item} = Map.pop(item, "sink")

    cond do
      not is_binary(name) ->
        add_error(model, "name property missing in dataflow #{index}")

      not is_binary(source) ->
        add_error(model, "dataflow #{name} is missing source property")

      not is_binary(sink) ->
        add_error(model, "dataflow #{name} is missing sink property")

      true ->
        Build.add(
          model,
          :dataflow,
          name,
          Map.merge(drop_derived(item), %{"source" => source, "sink" => sink})
        )
    end
  end

  defp drop_derived(map), do: Map.drop(map, ["findings", "inputs", "outputs", "overrides"])

  defp add_error(model, message) do
    %{model | errors: model.errors ++ [%Error{construct: "syntax", message: message}]}
  end
end
