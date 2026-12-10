defmodule MAL.Threat.Analysis do
  @moduledoc """
  The result of evaluating threat rules against an architecture model.

  `findings` are the open results. `excluded` were removed by an
  assumption. `incomplete` lists rules that were not judged. An empty
  `findings` list together with an empty `incomplete` list is no finding.
  `model` is the prepared architecture, including element severity.

  ## Fields

  - `findings` is a list of `MAL.Threat.Finding`. An example threat id
    is `"AA01"`.
  - `excluded` is the findings an assumption removed. `:exclude` drops
    a threat id before it becomes a finding. The `coverage.excluded`
    count includes both.
  - `incomplete` is a list of `%{sid, element_id, message}`.
  - `model` is the prepared `MAL.ThreatModel`.
  - `coverage` counts `evaluated`, `matched`, `excluded`, and
    `incomplete` rules. A one-server model judged by one matching rule
    has `%{evaluated: 1, matched: 1, excluded: 0, incomplete: 0}`.

  ## Example

      iex> analysis = %MAL.Threat.Analysis{findings: [], excluded: [], incomplete: []}
      iex> analysis.findings
      []
  """

  alias MAL.Threat.Finding
  alias MAL.ThreatModel

  @typedoc "Open findings, exclusions, and rules that were not judged."
  defstruct findings: [],
            excluded: [],
            incomplete: [],
            model: nil,
            coverage: %{evaluated: 0, matched: 0, excluded: 0, incomplete: 0}

  @type incomplete :: %{sid: String.t(), element_id: integer() | nil, message: String.t()}

  @type t :: %__MODULE__{
          findings: [Finding.t()],
          excluded: [Finding.t()],
          incomplete: [incomplete()],
          model: ThreatModel.t() | nil,
          coverage: %{
            evaluated: non_neg_integer(),
            matched: non_neg_integer(),
            excluded: non_neg_integer(),
            incomplete: non_neg_integer()
          }
        }
end
