defmodule MAL.Language.Asset do
  @moduledoc """
  An asset and its attack steps, in source order.

  Asset names are binaries taken from the MAL text. They are not
  converted to atoms.
  """

  @enforce_keys [:name, :steps]
  defstruct [:name, :steps, :span]

  @type t :: %__MODULE__{
          name: String.t(),
          steps: [MAL.Language.AttackStep.t()],
          span: MAL.Language.Span.t() | nil
        }
end
