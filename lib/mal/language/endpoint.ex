defmodule MAL.Language.Endpoint do
  @moduledoc """
  One side of an association: the asset, the role name, and the cardinality.

  The role is the field written in brackets on that side of the
  association. A reach uses the far role, the name on the other side.

  ## Fields

  - `asset` is a binary asset name.
  - `role` is the bracket name on this side, a binary.
  - `cardinality` is a `MAL.Language.Cardinality`.
  - `span` is a `MAL.Language.Span` or `nil`.

  ## Example

      iex> endpoint = MAL.Language.endpoint("Machine", "storedOn", MAL.Language.cardinality(0, 1))
      iex> {endpoint.asset, endpoint.role, endpoint.cardinality.min, endpoint.cardinality.max}
      {"Machine", "storedOn", 0, 1}
  """

  @typedoc "One side of an association."
  @enforce_keys [:asset, :role, :cardinality]
  defstruct [:asset, :role, :cardinality, :span]

  @type t :: %__MODULE__{
          asset: String.t(),
          role: String.t(),
          cardinality: MAL.Language.Cardinality.t(),
          span: MAL.Language.Span.t() | nil
        }
end
