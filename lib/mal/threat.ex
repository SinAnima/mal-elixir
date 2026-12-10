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
      iex> {:ok, rule} =
      ...>   MAL.Threat.rule("INP03",
      ...>     target: [:server],
      ...>     severity: "High",
      ...>     condition: "target.controls.sanitizesInput is False and target.controls.encodesOutput is False"
      ...>   )
      iex> rules = [rule]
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
  alias MAL.Threat.Rules
  alias MAL.ThreatModel
  alias MAL.ThreatModel.Schema

  @severity %{
    "very high" => 5,
    "critical" => 5,
    "high" => 4,
    "medium" => 3,
    "low" => 2,
    "very low" => 1,
    "info" => 0
  }

  @doc """
  Maps a catalog severity to the rank diagrams and findings use.

  ## Examples

      iex> MAL.Threat.severity_rank("High")
      4

  """
  @spec severity_rank(term()) :: non_neg_integer()
  def severity_rank(value) when is_integer(value), do: max(value, 0)

  def severity_rank(value) when is_binary(value) do
    Map.get(@severity, String.downcase(String.trim(value)), 0)
  end

  def severity_rank(_value), do: 0

  @doc """
  Builds one rule with the same checks as the rule macro.

  ## Examples

      iex> {:ok, rule} = MAL.Threat.rule("X1", target: [:server], severity: "High", condition: "target.inScope is True")
      iex> rule.id
      "X1"

  """
  @spec rule(String.t(), keyword()) :: {:ok, Rule.t()} | {:error, [Error.t()]}
  def rule(id, opts) when is_binary(id) and is_list(opts), do: Rules.build(id, opts)

  @doc """
  Evaluates threat rules against an architecture model.

  ## Arguments

  `model` is a `MAL.ThreatModel`. `rules` defaults to the active v1.4.1
  catalog. Deprecated rules are skipped unless `include_deprecated: true`.
  `:exclude` drops threat ids before the finding limit, so an excluded
  id does not consume a slot. `:max_elements` defaults to 10 000.
  `:max_findings` defaults to 50 times `:max_elements`, because one
  server can match dozens of catalog rules and the element limit is
  10 000.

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
         model: result.model,
         coverage: result.coverage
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
