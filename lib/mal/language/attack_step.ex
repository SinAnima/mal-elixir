defmodule MAL.Language.AttackStep do
  @moduledoc """
  An attack step. `|` is `:or`, `&` is `:and`, `#` is `:defense`,
  `E` is `:existence`, and `!E` is `:absence`. `reaches` is in source
  order. `append` is true when the step was written with `+>` and
  inheritance has not been resolved yet. DynaMAL (`A>`, `R>`) is not
  represented; a file that contains it fails to load.

  ## Fields

  - `name` is a binary such as `"compromise"`.
  - `kind` is `:or`, `:and`, `:defense`, `:existence`, or `:absence`.
  - `reaches` is a list of `MAL.Language.Reach` in source order.
  - `append` is true when `+>` adds these reaches to an inherited step.
  - `tags` is a list of binaries such as `"hidden"`.
  - `cia` is the text inside `{C,I,A}`, or `nil`.
  - `ttc` is the text inside the time-to-compromise brackets, or `nil`.
    It is stored and not sampled.
  - `info` maps an audience to its text.
  - `preconditions` is a list of `%{expr, span}` asset expressions from `<-`.
  - `span` is a `MAL.Language.Span` or `nil`.

  ## Example

      iex> step = MAL.Language.attack_step("compromise", :or, [])
      iex> {step.name, step.kind, step.reaches}
      {"compromise", :or, []}
  """

  @typedoc "An OR, AND, defense, or existence attack step."
  @enforce_keys [:name, :kind, :reaches]
  defstruct [
    :name,
    :kind,
    :reaches,
    :span,
    append: false,
    tags: [],
    cia: nil,
    ttc: nil,
    info: %{},
    preconditions: []
  ]

  @type kind :: :or | :and | :defense | :existence | :absence

  @type precondition :: %{expr: MAL.Language.Expr.ast(), span: MAL.Language.Span.t() | nil}

  @type t :: %__MODULE__{
          name: String.t(),
          kind: kind(),
          reaches: [MAL.Language.Reach.t()],
          span: MAL.Language.Span.t() | nil,
          append: boolean(),
          tags: [String.t()],
          cia: String.t() | nil,
          ttc: String.t() | nil,
          info: %{optional(String.t()) => String.t()},
          preconditions: [precondition()]
        }
end
