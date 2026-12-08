defmodule MAL.Language.Asset do
  @moduledoc """
  An asset and its attack steps, in source order.

  Asset names are binaries taken from the MAL text. They are not
  converted to atoms.

  ## Fields

  - `name` is a binary such as `"Machine"`.
  - `steps` is a list of `MAL.Language.AttackStep` in source order.
  - `span` is a `MAL.Language.Span` or `nil`.

  ## Example

      iex> asset = MAL.Language.asset("Machine", [])
      iex> {asset.name, asset.steps, asset.span}
      {"Machine", [], nil}
  """

  @typedoc "An asset and its attack steps."
  @enforce_keys [:name, :steps]
  defstruct [:name, :steps, :span]

  @type t :: %__MODULE__{
          name: String.t(),
          steps: [MAL.Language.AttackStep.t()],
          span: MAL.Language.Span.t() | nil
        }
end
