defmodule MAL.Threat.Analysis do
  @moduledoc """
  The result of evaluating threat rules against an architecture model.

  `findings` are the open results. `excluded` were removed by an
  assumption. `incomplete` lists rules that were not judged. An empty
  `findings` list together with an empty `incomplete` list is no finding.
  `model` is the prepared architecture, including element severity.

  ## Example

      iex> analysis = %MAL.Threat.Analysis{findings: [], excluded: [], incomplete: []}
      iex> analysis.findings
      []
  """

  alias MAL.Threat.Finding
  alias MAL.ThreatModel

  @typedoc "Open findings, exclusions, and rules that were not judged."
  defstruct findings: [], excluded: [], incomplete: [], model: nil

  @type incomplete :: %{sid: String.t(), element_id: integer() | nil, message: String.t()}

  @type t :: %__MODULE__{
          findings: [Finding.t()],
          excluded: [Finding.t()],
          incomplete: [incomplete()],
          model: ThreatModel.t() | nil
        }
end
