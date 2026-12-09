defmodule MAL.Model.EntryPoint do
  @moduledoc """
  One place an attacker starts.

  ## Fields

  - `name` is the label from the model file, a binary.
  - `asset_id` is the instance the steps belong to.
  - `steps` is a list of attack-step names, in file order.

  ## Example

      iex> point = MAL.Model.entry_point("OS App", 0, ["fullAccess"])
      iex> {point.name, point.asset_id, point.steps}
      {"OS App", 0, ["fullAccess"]}
  """

  @typedoc "One place an attacker starts."
  @enforce_keys [:name, :asset_id, :steps]
  defstruct [:name, :asset_id, :steps]

  @type t :: %__MODULE__{
          name: String.t(),
          asset_id: integer(),
          steps: [String.t()]
        }
end
