defmodule MAL.Language.AttackStep do
  @moduledoc """
  An OR (`:or`, written `|`) or AND (`:and`, written `&`) attack step.

  `reaches` is in source order. Defense, existence, and DynaMAL steps
  are not represented; a file that contains them fails to load.
  """

  @enforce_keys [:name, :kind, :reaches]
  defstruct [:name, :kind, :reaches, :span]

  @type t :: %__MODULE__{
          name: String.t(),
          kind: :or | :and,
          reaches: [MAL.Language.Reach.t()],
          span: MAL.Language.Span.t() | nil
        }
end
