defmodule MAL.Language.Error do
  @moduledoc """
  A failure to load a MAL language.

  `construct` names the MAL form that failed (`"asset"`, `"defense"`,
  `"syntax"`, and so on). `message` is the diagnostic text. `span` is
  the location when one is known. Validation messages that mal-toolbox
  emits without a line, such as a missing define, have `span` set to
  `nil`.
  """

  @enforce_keys [:construct, :message]
  defstruct [:construct, :message, :span]

  @type t :: %__MODULE__{
          construct: String.t(),
          message: String.t(),
          span: MAL.Language.Span.t() | nil
        }
end
