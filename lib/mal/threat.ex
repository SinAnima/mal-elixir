defmodule MAL.Threat do
  @moduledoc """
  Architectural findings for a `MAL.ThreatModel`.

  Findings are not attack-graph nodes. `evaluate/2` does not call
  `MAL.AttackGraph`. An empty open list with an empty incomplete list
  means no finding. A non-empty incomplete list means those threat ids
  were not judged.

  ## Example

      iex> model =
      ...>   MAL.ThreatModel.new(name: "demo")
      ...>   |> MAL.ThreatModel.server("Web", controls: [sanitizes_input: false, encodes_output: false])
      iex> rules = [
      ...>   %MAL.Threat.Rule{
      ...>     id: "INP03",
      ...>     targets: [:server],
      ...>     severity: "High",
      ...>     condition: "target.controls.sanitizesInput is False and target.controls.encodesOutput is False",
      ...>     ast: MAL.Threat.Expr.parse("target.controls.sanitizesInput is False and target.controls.encodesOutput is False") |> elem(1)
      ...>   }
      ...> ]
      iex> {:ok, analysis} = MAL.Threat.evaluate(model, rules)
      iex> hd(analysis.findings).threat_id
      "INP03"
  """

  alias MAL.Threat.Analysis
  alias MAL.Threat.Catalog
  alias MAL.Threat.Error
  alias MAL.Threat.Eval
  alias MAL.Threat.Report
  alias MAL.Threat.Rule
  alias MAL.ThreatModel
  alias MAL.ThreatModel.Schema

  @doc """
  Evaluates threat rules against an architecture model.

  ## Arguments

  `model` is a `MAL.ThreatModel`. `rules` defaults to the active v1.4.1
  catalog. Deprecated rules are skipped unless `include_deprecated: true`.
  `:exclude` drops threat ids before open and excluded findings.
  `:max_elements` and `:max_findings` default to 10 000.

  ## Returns

  `{:ok, analysis}` or `{:error, errors}`. A bad model or a limit is an
  error, not an empty finding list.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo") |> MAL.ThreatModel.server("Web", in_scope: false)
      iex> {:ok, analysis} = MAL.Threat.evaluate(model, [])
      iex> analysis.findings
      []

  """
  @spec evaluate(ThreatModel.t(), [Rule.t()], keyword()) ::
          {:ok, Analysis.t()} | {:error, [Error.t()]}
  def evaluate(model, rules \\ nil, opts \\ []) do
    rules = rules || Catalog.active()

    with {:ok, model} <- ThreatModel.prepare(model),
         {:ok, result} <- Eval.run(model, rules, opts) do
      {:ok,
       %Analysis{
         findings: result.findings,
         excluded: result.excluded,
         incomplete: result.incomplete,
         model: result.model
       }}
    end
  end

  @doc """
  Renders the trusted findings report.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo", description: "A demo")
      iex> {:ok, analysis} = MAL.Threat.evaluate(model, [])
      iex> String.contains?(MAL.Threat.report(analysis), "A demo")
      true

  """
  @spec report(Analysis.t()) :: String.t()
  def report(%Analysis{} = analysis), do: Report.render(analysis)

  @doc """
  Returns every translated catalog rule, including the deprecated one.

  ## Examples

      iex> rules = MAL.Threat.rules()
      iex> Enum.any?(rules, &(&1.id == "AC22" and is_binary(&1.deprecated)))
      true

  """
  @spec rules() :: [Rule.t()]
  def rules, do: Catalog.rules()

  @doc """
  Fetches one catalog rule by threat id.

  ## Examples

      iex> {:ok, rule} = MAL.Threat.fetch_rule("INP01")
      iex> rule.id
      "INP01"

  """
  @spec fetch_rule(String.t()) :: {:ok, Rule.t()} | :error
  def fetch_rule(id), do: Catalog.fetch(id)

  @doc """
  Describes one pytm element class.

  ## Examples

      iex> text = MAL.Threat.describe("Server")
      iex> String.starts_with?(text, "Server")
      true

  """
  @spec describe(String.t() | atom()) :: String.t()
  def describe(name) when is_binary(name) do
    case Schema.kind(name) do
      {:ok, kind} -> Schema.describe(kind)
      :error -> "Unknown element class: #{name}\n"
    end
  end

  def describe(kind) when is_atom(kind), do: Schema.describe(kind)

  @doc """
  Compares source file mtimes with the model file.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo")
      iex> {:error, [error]} = MAL.Threat.stale(model, "missing-model.json", 1)
      iex> error.construct
      "file"

  """
  @spec stale(ThreatModel.t(), Path.t(), integer()) :: {:ok, [String.t()]} | {:error, [Error.t()]}
  def stale(model, path, days), do: Report.stale(model, path, days)
end
