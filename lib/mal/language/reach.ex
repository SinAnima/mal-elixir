defmodule MAL.Language.Reach do
  @moduledoc """
  One target of a `->` expression.

  A local step has `role` `nil` and `step` set to that step's name.
  One association hop `role.step` sets both `role` and `step`. Names
  are binaries. Longer chains, set operators, transitive `*`, and
  type filters are rejected before a reach is built.
  """

  @enforce_keys [:step]
  defstruct [:role, :step, :span]

  @type t :: %__MODULE__{
          role: String.t() | nil,
          step: String.t(),
          span: MAL.Language.Span.t() | nil
        }
end
