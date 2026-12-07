defmodule MAL.Language.Define do
  @moduledoc """
  One `#key: "value"` declaration.

  The key and the value are binaries. `#id` and `#version` may be
  repeated. `MAL.Language.fetch_define/2` returns the later value.
  `MAL.Language.define/3` builds one define and does not look at the
  others. Any other key may appear only once.
  """

  @enforce_keys [:key, :value]
  defstruct [:key, :value, :span]

  @type t :: %__MODULE__{
          key: String.t(),
          value: String.t(),
          span: MAL.Language.Span.t() | nil
        }
end
