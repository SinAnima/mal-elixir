defmodule MAL.Language.Association do
  @moduledoc """
  An association between two assets.

  `left` is the side written before `<--`. `right` is the side written
  after `-->`. The same near role may appear on several associations.
  The far role is what a reach names, and it is registered on the
  opposite asset. A reach that names the near role is rejected.

  ## Fields

  - `name` is a binary such as `"Storage"`.
  - `left` and `right` are `MAL.Language.Endpoint` values.
  - `info` maps an audience to its text.
  - `span` is a `MAL.Language.Span` or `nil`.

  ## Example

      iex> left = MAL.Language.endpoint("Machine", "storedOn", MAL.Language.cardinality(0, 1))
      iex> right = MAL.Language.endpoint("Credentials", "storesCreds", MAL.Language.cardinality(0, nil))
      iex> assoc = MAL.Language.association("Storage", left, right)
      iex> {assoc.left.asset, assoc.right.role}
      {"Machine", "storesCreds"}
  """

  @typedoc "An association between two assets."
  @enforce_keys [:name, :left, :right]
  defstruct [:name, :left, :right, :span, info: %{}]

  @type t :: %__MODULE__{
          name: String.t(),
          left: MAL.Language.Endpoint.t(),
          right: MAL.Language.Endpoint.t(),
          span: MAL.Language.Span.t() | nil,
          info: %{optional(String.t()) => String.t()}
        }
end
