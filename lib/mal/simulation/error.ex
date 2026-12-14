defmodule MAL.Simulation.Error do
  @moduledoc """
  A failure to run a simulation.

  ## Fields

  - `construct` is `"simulation"`.
  - `message` is the diagnostic text.
  - `asset_id` is the instance the failure belongs to, or `nil`.
  - `step` is the attack-step name, or `nil`.

  ## Example

      iex> error = %MAL.Simulation.Error{construct: "simulation", message: "too many trials"}
      iex> error.construct
      "simulation"
  """

  @enforce_keys [:construct, :message]
  defstruct [:construct, :message, :asset_id, :step]

  @type t :: %__MODULE__{
          construct: String.t(),
          message: String.t(),
          asset_id: integer() | nil,
          step: String.t() | nil
        }
end
