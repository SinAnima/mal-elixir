defmodule MAL.Threat.Rule do
  @moduledoc """
  One pytm threat rule.

  `ast` is the restricted condition tree. `condition` is the original
  text. A deprecated rule is kept and is not evaluated unless the caller
  asks for it. `likelihood` is `nil` when the catalog omits it.

  ## Fields

  - `id` is a binary such as `"INP01"`.
  - `targets` is a list of kinds such as `[:server]`.
  - `severity` is a binary such as `"High"`.
  - `condition` is the source text, such as `"target.inScope is True"`.
  - `ast` is the parsed tree, such as
    `{:is, {:attr, ["target", "inScope"]}, {:bool, true}}`.
  - `description`, `details`, `prerequisites`, `mitigations`, `example`,
    and `references` are the catalog texts.
  - `likelihood` is a binary or `nil`. `deprecated` is a binary or `nil`.
  - `origin` is the module that declared the rule, or `nil` for the
    translated catalog.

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

  @typedoc "The restricted condition tree."
  @type ast ::
          {:and, ast(), ast()}
          | {:or, ast(), ast()}
          | {:not, ast()}
          | {:is, ast(), ast()}
          | {:eq, ast(), ast()}
          | {:neq, ast(), ast()}
          | {:lt, ast(), ast()}
          | {:in, ast(), ast()}
          | {:attr, [String.t()]}
          | {:bool, boolean()}
          | {:string, String.t()}
          | {:int, integer()}
          | {:enum, String.t(), String.t()}
          | {:any, String.t(), ast(), ast()}
          | {:call, ast(), String.t(), [ast()]}
          | {:tuple, [ast()]}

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
    deprecated: nil,
    origin: nil
  ]

  @type t :: %__MODULE__{
          id: String.t(),
          targets: [atom()],
          severity: String.t(),
          condition: String.t(),
          description: String.t(),
          details: String.t(),
          prerequisites: String.t(),
          mitigations: String.t(),
          example: String.t(),
          references: String.t(),
          likelihood: String.t() | nil,
          deprecated: String.t() | nil,
          origin: module() | nil,
          ast: ast()
        }
end
