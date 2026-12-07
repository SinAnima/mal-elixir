defmodule MAL.Language.Cardinality do
  @moduledoc """
  The minimum and maximum of one association end.

  `max` is `nil` when the MAL source used `*` or a range ending in `*`.
  An exact integer `n` is stored as `min` and `max` both equal to `n`.
  `1` and `1..*` are different: the first has `max` `1`, the second has
  `max` `nil`.
  """

  @enforce_keys [:min]
  defstruct [:min, :max, :span]

  @type t :: %__MODULE__{
          min: non_neg_integer(),
          max: non_neg_integer() | nil,
          span: MAL.Language.Span.t() | nil
        }
end
