defmodule MAL.Language.Asset do
  @moduledoc """
  An asset and its attack steps, in source order.

  Asset names are binaries taken from the MAL text. They are not
  converted to atoms.

  ## Fields

  - `name` is a binary such as `"Machine"`.
  - `steps` is a list of `MAL.Language.AttackStep` in source order.
    After `MAL.Language.load/1`, inherited steps are already included.
  - `abstract` is true when the asset was declared `abstract`.
  - `parent` is the asset named by `extends`, or `nil`.
  - `info` maps an audience (`"user"`, `"developer"`, `"modeler"`) to its text.
  - `lets` is a list of `%{name, expr, span}` bindings. `expr` is an asset
    expression from `MAL.Language.Expr`.
  - `span` is a `MAL.Language.Span` or `nil`.

  ## Example

      iex> asset = MAL.Language.asset("Machine", [])
      iex> {asset.name, asset.steps, asset.span}
      {"Machine", [], nil}
  """

  @typedoc "An asset and its attack steps."
  @enforce_keys [:name, :steps]
  defstruct [:name, :steps, :span, abstract: false, parent: nil, info: %{}, lets: []]

  @type let_binding :: %{
          name: String.t(),
          expr: MAL.Language.Expr.ast(),
          span: MAL.Language.Span.t() | nil
        }

  @type t :: %__MODULE__{
          name: String.t(),
          steps: [MAL.Language.AttackStep.t()],
          span: MAL.Language.Span.t() | nil,
          abstract: boolean(),
          parent: String.t() | nil,
          info: %{optional(String.t()) => String.t()},
          lets: [let_binding()]
        }
end
