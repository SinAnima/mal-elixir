defmodule MAL.Model.Asset do
  @moduledoc """
  One instance of a language asset.

  ## Fields

  - `id` is the stable integer from the model file.
  - `name` is a binary.
  - `type` is the language asset name, a binary.
  - `associations` maps a far role to a list of `%{id: integer, name: binary}`.
    The list is in ascending id order after `MAL.Model.load/1`.
  - `defenses` maps a defense step name to a float. The value is stored.
    `MAL.AttackGraph.generate/3` does not sample it. `MAL.Simulation` does.

  ## Example

      iex> asset = MAL.Model.asset(1, "Program 1", "Application")
      iex> {asset.id, asset.name, asset.type}
      {1, "Program 1", "Application"}
  """

  @typedoc "A link through one association role."
  @type link :: %{id: integer(), name: String.t()}

  @typedoc "One instance of a language asset."
  @enforce_keys [:id, :name, :type]
  defstruct [:id, :name, :type, associations: %{}, defenses: %{}]

  @type t :: %__MODULE__{
          id: integer(),
          name: String.t(),
          type: String.t(),
          associations: %{optional(String.t()) => [link()]},
          defenses: %{optional(String.t()) => float()}
        }
end
