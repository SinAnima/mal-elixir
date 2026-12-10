defmodule MAL.Threat.Error do
  @moduledoc """
  A failure to read, validate, or evaluate a threat model.

  ## Fields

  - `construct` is a binary naming the form that failed.
  - `message` is the diagnostic text.
  - `sid` is the threat id, or `nil`.
  - `element_id` is the architecture element id, or `nil`.

  ## Construct values

  `file`, `syntax`, `condition`, `element`, `flow`, `boundary`,
  `data`, `duplicate`, `limit`, and `stale`.

  ## Example

      iex> error = %MAL.Threat.Error{construct: "condition", message: "bad", sid: "INP01"}
      iex> {error.construct, error.sid, error.element_id}
      {"condition", "INP01", nil}
  """

  @typedoc "A failure to read, validate, or evaluate a threat model."
  @enforce_keys [:construct, :message]
  defstruct [:construct, :message, :sid, :element_id]

  @type t :: %__MODULE__{
          construct: String.t(),
          message: String.t(),
          sid: String.t() | nil,
          element_id: integer() | nil
        }
end
