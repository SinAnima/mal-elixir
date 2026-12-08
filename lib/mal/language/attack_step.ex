defmodule MAL.Language.AttackStep do
  @moduledoc """
  An OR (`:or`, written `|`) or AND (`:and`, written `&`) attack step.

  `reaches` is in source order. Defense, existence, and DynaMAL steps
  are not represented; a file that contains them fails to load.

  ## Fields

  - `name` is a binary such as `"compromise"`.
  - `kind` is `:or` or `:and`.
  - `reaches` is a list of `MAL.Language.Reach` in source order.
  - `span` is a `MAL.Language.Span` or `nil`.

  ## Example

      iex> step = MAL.Language.attack_step("compromise", :or, [])
      iex> {step.name, step.kind, step.reaches}
      {"compromise", :or, []}
  """

  @typedoc "An OR or AND attack step."
  @enforce_keys [:name, :kind, :reaches]
  defstruct [:name, :kind, :reaches, :span]

  @type t :: %__MODULE__{
          name: String.t(),
          kind: :or | :and,
          reaches: [MAL.Language.Reach.t()],
          span: MAL.Language.Span.t() | nil
        }
end
