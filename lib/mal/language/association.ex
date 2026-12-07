defmodule MAL.Language.Association do
  @moduledoc """
  An association between two assets.

  `left` is the side written before `<--`. `right` is the side written
  after `-->`. The same near role may appear on several associations.
  The far role is what a reach names, and it is registered on the
  opposite asset.
  """

  @enforce_keys [:name, :left, :right]
  defstruct [:name, :left, :right, :span]

  @type t :: %__MODULE__{
          name: String.t(),
          left: MAL.Language.Endpoint.t(),
          right: MAL.Language.Endpoint.t(),
          span: MAL.Language.Span.t() | nil
        }
end
