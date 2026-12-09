defmodule MAL.Language.Category do
  @moduledoc """
  A category and the assets declared inside it, in source order.

  An empty category is allowed. mal-toolbox warns about that case and
  still compiles the file.

  ## Fields

  - `name` is a binary such as `"System"`.
  - `assets` is a list of `MAL.Language.Asset` in source order.
  - `info` maps an audience to its text.
  - `span` is a `MAL.Language.Span` or `nil`.

  ## Example

      iex> category = MAL.Language.category("System", [MAL.Language.asset("Machine", [])])
      iex> {category.name, hd(category.assets).name}
      {"System", "Machine"}
  """

  @typedoc "A category and the assets declared inside it."
  @enforce_keys [:name, :assets]
  defstruct [:name, :assets, :span, info: %{}]

  @type t :: %__MODULE__{
          name: String.t(),
          assets: [MAL.Language.Asset.t()],
          span: MAL.Language.Span.t() | nil,
          info: %{optional(String.t()) => String.t()}
        }
end
