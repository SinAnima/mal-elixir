defmodule MAL.Language.Span do
  @moduledoc """
  A source location in a MAL file.

  `line` and `column` are 1-based, counting the way an editor does.
  mal-toolbox prints tree-sitter's 0-based `start_point.row` unchanged,
  so the same token is one line higher here than in a mal-toolbox
  diagnostic. `file` is the path passed to `MAL.Language.load/1` or
  `load_string/2`, or `nil` when the caller did not supply one.
  """

  @enforce_keys [:line, :column]
  defstruct [:file, :line, :column]

  @type t :: %__MODULE__{
          file: String.t() | nil,
          line: pos_integer(),
          column: pos_integer()
        }
end
