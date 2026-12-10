defmodule MAL.Model.Attacker do
  @moduledoc """
  An attacker and the steps that attacker can attempt first.

  ## Fields

  - `id` is the stable integer from the model file.
  - `name` is a binary.
  - `entry_points` is a list of `MAL.Model.EntryPoint`, sorted by asset id and then name.

  ## Example

      iex> point = MAL.Model.entry_point("OS App", 0, ["fullAccess"])
      iex> attacker = MAL.Model.attacker(15, "Attacker:15", [point])
      iex> {attacker.id, hd(attacker.entry_points).asset_id}
      {15, 0}
  """

  @typedoc "An attacker and that attacker's entry points."
  @enforce_keys [:id, :name, :entry_points]
  defstruct [:id, :name, :entry_points]

  @type t :: %__MODULE__{
          id: integer(),
          name: String.t(),
          entry_points: [MAL.Model.EntryPoint.t()]
        }
end
