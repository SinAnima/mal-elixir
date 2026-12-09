defmodule MAL.Model.Metadata do
  @moduledoc """
  The model header.

  ## Fields

  - `lang_id` is the language `#id`, from `langID`.
  - `lang_version` is the language `#version`, from `langVersion`.
  - `name` is the model name.
  - `extras` keeps the other metadata keys from the file, as binaries.

  ## Example

      iex> meta = MAL.Model.metadata("demo", "1.0.0", "Demo")
      iex> {meta.lang_id, meta.lang_version, meta.name, meta.extras}
      {"demo", "1.0.0", "Demo", %{}}
  """

  @typedoc "The model header."
  @enforce_keys [:lang_id, :lang_version, :name]
  defstruct [:lang_id, :lang_version, :name, extras: %{}]

  @type t :: %__MODULE__{
          lang_id: String.t(),
          lang_version: String.t(),
          name: String.t(),
          extras: %{optional(String.t()) => term()}
        }
end
