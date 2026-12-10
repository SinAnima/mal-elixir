defmodule MAL.ThreatModel.Assumption do
  @moduledoc """
  A statement that can exclude threat ids.

  A binary assumption has an empty `exclude` list. Element assumptions
  are structs. A string stored on an element is rejected, matching pytm.
  Model assumptions accept strings and are wrapped as assumptions whose
  name is that string.

  ## Example

      iex> assumption = MAL.ThreatModel.assumption("Standard auth", exclude: ["INP03"])
      iex> assumption.exclude
      ["INP03"]
  """

  @typedoc "An assumption that may exclude threat ids."
  @enforce_keys [:name]
  defstruct [:name, exclude: [], description: ""]

  @type t :: %__MODULE__{
          name: String.t(),
          exclude: [String.t()],
          description: String.t()
        }
end
