defmodule MAL.AttackGraph.Error do
  @moduledoc """
  A failure to build an attack graph.

  ## Fields

  - `construct` is `"attack_step"` or `"limit"`.
  - `message` is the diagnostic text.
  - `asset_id` is the instance the failure belongs to, or `nil` for a
    limit.
  - `step` is the attack-step name, or `nil`.

  ## Example

      iex> error = %MAL.AttackGraph.Error{construct: "limit", message: "too many nodes"}
      iex> error.construct
      "limit"
  """

  @typedoc "A failure to build an attack graph."
  @enforce_keys [:construct, :message]
  defstruct [:construct, :message, :asset_id, :step]

  @type t :: %__MODULE__{
          construct: String.t(),
          message: String.t(),
          asset_id: integer() | nil,
          step: String.t() | nil
        }
end
