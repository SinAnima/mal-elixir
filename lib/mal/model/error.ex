defmodule MAL.Model.Error do
  @moduledoc """
  A failure to read or validate an instance model.

  ## Fields

  - `construct` is a binary naming the form that failed.
  - `message` is the diagnostic text.
  - `asset_id` is the instance id the failure belongs to, or `nil`
    when the failure is about the file or the metadata.
  - `step` is the attack-step name, or `nil`.

  ## Construct values

  `file`, `syntax`, `asset`, `field`, `cardinality`, `defense`,
  `attacker`, `entry_point`, `attack_step`, and `metadata`.

  ## Example

      iex> error = %MAL.Model.Error{construct: "asset", message: "missing type", asset_id: 1}
      iex> {error.construct, error.asset_id, error.step}
      {"asset", 1, nil}
  """

  @typedoc "A failure to read or validate an instance model."
  @enforce_keys [:construct, :message]
  defstruct [:construct, :message, :asset_id, :step]

  @type t :: %__MODULE__{
          construct: String.t(),
          message: String.t(),
          asset_id: integer() | nil,
          step: String.t() | nil
        }
end
