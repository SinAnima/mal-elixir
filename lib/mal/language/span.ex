defmodule MAL.Language.Span do
  @moduledoc """
  A source location in a MAL file.

  `line` and `column` are 1-based, counting the way an editor does.
  A span built by `use MAL.Language` has `column: nil`, because the
  macro only knows the caller's line. mal-toolbox prints tree-sitter's
  0-based `start_point.row` unchanged, so the same token is one line
  higher here than in a mal-toolbox diagnostic. `file` is the path
  passed to `MAL.Language.load/1` or `load_string/2`, or `nil` when
  the caller did not supply one.

  ## Fields

  - `file` is a binary path or `nil`. Example: `"language.mal"`.
  - `line` is a 1-based positive integer. Example: `4`.
  - `column` is a 1-based positive integer, or `nil` for a macro span.

  ## Example

      iex> span = %MAL.Language.Span{file: "language.mal", line: 4, column: 11}
      iex> span.line
      4
  """

  @typedoc "A 1-based source location. `column` is nil on a macro span."
  @enforce_keys [:line, :column]
  defstruct [:file, :line, :column]

  @type t :: %__MODULE__{
          file: String.t() | nil,
          line: pos_integer(),
          column: pos_integer() | nil
        }
end
