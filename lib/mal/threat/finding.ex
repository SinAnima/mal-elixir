defmodule MAL.Threat.Finding do
  @moduledoc """
  One catalog rule that matched an architecture element.

  `id` is a decimal string. Open findings and excluded findings are
  numbered separately, in element id order and then catalog order.
  `assumption` is set when the finding was excluded by an assumption.

  ## Fields

  - `id` is `"1"` for the first open or excluded finding in its list.
  - `threat_id` is `"INP03"`. `element_id` is the target's integer id.
  - `target` is the element name, such as `"Web"`.
  - `severity` is `"High"`. `condition` is the rule text.
  - `description`, `details`, `mitigations`, `example`, `references`,
    `likelihood`, `response`, and `cvss` are the catalog or override
    texts.
  - `assumption` is a `MAL.ThreatModel.Assumption` or `nil`.

  ## Example

      iex> finding = %MAL.Threat.Finding{id: "1", threat_id: "INP03", element_id: 4, target: "Web", severity: "High", condition: "True"}
      iex> finding.threat_id
      "INP03"
  """

  alias MAL.ThreatModel.Assumption

  @typedoc "A finding for one element and one threat id."
  @enforce_keys [:id, :threat_id, :element_id, :target, :severity, :condition]
  defstruct [
    :id,
    :threat_id,
    :element_id,
    :target,
    :severity,
    :condition,
    description: "",
    details: "",
    mitigations: "",
    example: "",
    references: "",
    likelihood: "",
    response: "",
    cvss: "",
    assumption: nil
  ]

  @type t :: %__MODULE__{
          id: String.t(),
          threat_id: String.t(),
          element_id: integer(),
          target: String.t(),
          severity: String.t(),
          condition: String.t(),
          description: String.t(),
          details: String.t(),
          mitigations: String.t(),
          example: String.t(),
          references: String.t(),
          likelihood: String.t(),
          response: String.t(),
          cvss: String.t(),
          assumption: Assumption.t() | nil
        }
end
