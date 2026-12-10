defmodule Mix.Mal.Threat.CLI do
  @moduledoc false

  alias MAL.Threat
  alias MAL.ThreatModel

  @switches [exclude: :keep, levels: :keep, colormap: :boolean, days: :integer]

  @doc false
  @spec parse([String.t()]) :: {keyword(), [String.t()]}
  def parse(args) do
    {opts, rest, invalid} = OptionParser.parse(args, strict: @switches)

    case invalid do
      [] -> {opts, rest}
      [{flag, _} | _] -> Mix.raise("unknown option #{flag}")
    end
  end

  @doc false
  @spec path([String.t()]) :: String.t()
  def path([path | _]), do: path
  def path(_), do: Mix.raise("expected a model JSON path")

  @doc false
  @spec argument([String.t()], String.t()) :: String.t()
  def argument([value | _], _label), do: value
  def argument(_, label), do: Mix.raise("expected #{label}")

  @doc false
  @spec load(String.t()) :: ThreatModel.t()
  def load(path) do
    case ThreatModel.load(path) do
      {:ok, model} -> model
      {:error, errors} -> Mix.raise(messages(errors))
    end
  end

  @doc false
  @spec evaluate(ThreatModel.t(), keyword()) :: MAL.Threat.Analysis.t()
  def evaluate(model, opts) do
    case Threat.evaluate(model, nil, exclude: exclude(opts)) do
      {:ok, analysis} -> analysis
      {:error, errors} -> Mix.raise(messages(errors))
    end
  end

  @doc false
  @spec exclude(keyword()) :: [String.t()]
  def exclude(opts) do
    opts
    |> Keyword.get_values(:exclude)
    |> Enum.flat_map(&String.split(&1, ",", trim: true))
  end

  @doc false
  @spec levels(keyword()) :: [integer()] | nil
  def levels(opts) do
    values =
      opts
      |> Keyword.get_values(:levels)
      |> Enum.flat_map(&String.split(&1, ",", trim: true))
      |> Enum.map(&parse_level/1)

    if values == [], do: nil, else: values
  end

  @doc false
  @spec days(keyword()) :: integer()
  def days(opts) do
    case Keyword.fetch(opts, :days) do
      {:ok, days} when is_integer(days) -> days
      _ -> Mix.raise("--days is required")
    end
  end

  @doc false
  @spec analysis_json(MAL.Threat.Analysis.t()) :: String.t()
  def analysis_json(analysis) do
    payload = %{
      model: analysis.model |> ThreatModel.to_json() |> Jason.decode!(),
      findings: Enum.map(analysis.findings, &finding_map/1),
      excluded: Enum.map(analysis.excluded, &finding_map/1),
      incomplete: analysis.incomplete
    }

    Jason.encode!(payload, pretty: true)
  end

  defp parse_level(text) do
    case Integer.parse(text) do
      {level, ""} when level >= 0 -> level
      _ -> Mix.raise("levels must be non-negative integers")
    end
  end

  defp finding_map(finding) do
    finding
    |> Map.from_struct()
    |> Map.update!(:assumption, fn
      nil -> nil
      assumption -> Map.from_struct(assumption)
    end)
  end

  defp messages(errors), do: Enum.map_join(errors, "\n", & &1.message)
end
