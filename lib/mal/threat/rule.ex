defmodule MAL.Threat.Rule do
  @moduledoc """
  One pytm threat rule.

  `ast` is the restricted condition tree. `condition` is the original
  text. A deprecated rule is kept and is not evaluated unless the caller
  asks for it. `likelihood` is `nil` when the catalog omits it.

  ## Example

      iex> rule = %MAL.Threat.Rule{
      ...>   id: "INP01",
      ...>   targets: [:server],
      ...>   severity: "High",
      ...>   condition: "target.inScope is True",
      ...>   ast: {:is, {:attr, ["target", "inScope"]}, {:bool, true}}
      ...> }
      iex> rule.id
      "INP01"
  """

  @typedoc "A pytm threat rule."
  @enforce_keys [:id, :targets, :severity, :condition, :ast]
  defstruct [
    :id,
    :targets,
    :severity,
    :condition,
    :ast,
    description: "",
    details: "",
    prerequisites: "",
    mitigations: "",
    example: "",
    references: "",
    likelihood: nil,
    deprecated: nil
  ]

  @type t :: %__MODULE__{
          id: String.t(),
          targets: [atom()],
          severity: String.t(),
          condition: String.t(),
          ast: term(),
          description: String.t(),
          details: String.t(),
          prerequisites: String.t(),
          mitigations: String.t(),
          example: String.t(),
          references: String.t(),
          likelihood: String.t() | nil,
          deprecated: String.t() | nil
        }
end
