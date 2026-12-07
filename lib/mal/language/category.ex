defmodule MAL.Language.Category do
  @moduledoc """
  A category and the assets declared inside it, in source order.

  An empty category is allowed. mal-toolbox warns about that case and
  still compiles the file.
  """

  @enforce_keys [:name, :assets]
  defstruct [:name, :assets, :span]

  @type t :: %__MODULE__{
          name: String.t(),
          assets: [MAL.Language.Asset.t()],
          span: MAL.Language.Span.t() | nil
        }
end
