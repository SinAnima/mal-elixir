defmodule MAL.Language.Reach do
  @moduledoc """
  One target of a `->` expression.

  A local step has `role` `nil` and `step` set to that step's name.
  One association hop `role.step` sets both `role` and `step`. Names
  are binaries. Longer chains, set operators, transitive `*`, and
  type filters are rejected before a reach is built. A reach names the
  far role of an association, not the role on the asset that contains
  the step.

  ## Fields

  - `role` is a binary field name, or `nil` for a step on the same asset.
  - `step` is the target step name, a binary such as `"access"`.
  - `span` is a `MAL.Language.Span` or `nil`.

  ## Example

      iex> reach = %MAL.Language.Reach{role: "storesCreds", step: "access", span: nil}
      iex> reach.step
      "access"
  """

  @typedoc "One target of a `->` expression. `role` is nil for a step on the same asset."
  @enforce_keys [:step]
  defstruct [:role, :step, :span]

  @type t :: %__MODULE__{
          role: String.t() | nil,
          step: String.t(),
          span: MAL.Language.Span.t() | nil
        }
end
