defmodule MAL.Language.Endpoint do
  @moduledoc """
  One side of an association: the asset, the role name, and the cardinality.

  The role is the field written in brackets on that side of the
  association. A reach uses the far role, the name on the other side.
  """

  @enforce_keys [:asset, :role, :cardinality]
  defstruct [:asset, :role, :cardinality, :span]

  @type t :: %__MODULE__{
          asset: String.t(),
          role: String.t(),
          cardinality: MAL.Language.Cardinality.t(),
          span: MAL.Language.Span.t() | nil
        }
end
