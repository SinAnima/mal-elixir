defmodule MAL.Language.Error do
  @moduledoc """
  A failure to load or validate a MAL language.

  ## Fields

  - `construct` is a binary naming the form that failed.
  - `message` is the diagnostic text.
  - `span` is a `MAL.Language.Span` or `nil` when the failure has no
    location, such as a missing `#id`.

  ## Construct values

  `syntax`, `define`, `asset`, `attack_step`, `association`, `field`,
  `name`, `file`, and `limit`.

  Deferred constructs: `include`, `abstract`, `extends`, `append`,
  `let`, `call`, `info`, `defense`, `ttc`, `existence`, `precondition`,
  `set`, `collect`, `transitive`, `type_filter`, `action`, `effect`,
  `causal`, `causal_append`, `causal_remove`, `detector`, `tag`, and
  `cia`.

  ## Example

      iex> %MAL.Language.Error{construct: "syntax", message: "syntax error", span: nil}.construct
      "syntax"
  """

  @typedoc "A failure to load or validate a MAL language."
  @enforce_keys [:construct, :message]
  defstruct [:construct, :message, :span]

  @type t :: %__MODULE__{
          construct: String.t(),
          message: String.t(),
          span: MAL.Language.Span.t() | nil
        }
end
