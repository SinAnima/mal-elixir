defmodule MAL.Language.Reach do
  @moduledoc """
  One target of a `->` expression.

  A local step has `role` `nil`, `expr` `nil`, and `step` set to that
  step's name. One association hop `role.step` sets `role` and `step`
  and leaves `expr` `nil`. A longer chain, a set operator, a transitive
  `*`, a type filter, or a `let` call sets `expr` to the asset
  expression that yields the assets holding `step`. `role` is then
  `nil`. A reach names the far role of an association, not the role on
  the asset that contains the step.

  ## Fields

  - `role` is a binary field name, or `nil`.
  - `step` is the target step name, a binary such as `"access"`.
  - `expr` is an asset expression, or `nil` for a local step or one hop.
  - `span` is a `MAL.Language.Span` or `nil`.

  ## Example

      iex> reach = %MAL.Language.Reach{role: "storesCreds", step: "access", span: nil}
      iex> reach.step
      "access"
  """

  @typedoc "One target of a `->` expression. `role` and `expr` are nil for a step on the same asset."
  @enforce_keys [:step]
  defstruct [:role, :step, :expr, :span]

  @type t :: %__MODULE__{
          role: String.t() | nil,
          step: String.t(),
          expr: MAL.Language.Expr.ast() | nil,
          span: MAL.Language.Span.t() | nil
        }
end
