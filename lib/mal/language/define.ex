defmodule MAL.Language.Define do
  @moduledoc """
  One `#key: "value"` declaration.

  The key and the value are binaries. `#id` and `#version` may be
  repeated. `MAL.Language.fetch_define/2` returns the later value.
  `MAL.Language.define/3` builds one define and does not look at the
  others. Validation rejects any other key that appears twice.

  ## Fields

  - `key` is a binary such as `"id"`.
  - `value` is a binary such as `"1.0.0"`.
  - `span` is a `MAL.Language.Span` or `nil`.

  ## Example

      iex> define = %MAL.Language.Define{key: "id", value: "demo", span: nil}
      iex> define.value
      "demo"
  """

  @typedoc "One `#key: \"value\"` declaration."
  @enforce_keys [:key, :value]
  defstruct [:key, :value, :span]

  @type t :: %__MODULE__{
          key: String.t(),
          value: String.t(),
          span: MAL.Language.Span.t() | nil
        }
end
