defmodule MAL.ThreatModel.Data do
  @moduledoc """
  A data asset carried by flows.

  Equality uses the name, description, format, and classification.
  Credential and storage flags are not part of that comparison.

  `lifetime` is the extra JSON field pytm stores under that name. It is
  not `credentials_life`. Catalog conditions read `credentialsLife`.

  ## Example

      iex> left = %MAL.ThreatModel.Data{id: 1, name: "Password", classification: {:enum, "Classification", "SECRET"}}
      iex> right = %MAL.ThreatModel.Data{id: 2, name: "Password", classification: {:enum, "Classification", "SECRET"}}
      iex> MAL.ThreatModel.Data.equal?(left, right)
      true
  """

  alias MAL.ThreatModel.Data

  @typedoc "One data definition."
  @enforce_keys [:id, :name]
  defstruct [
    :id,
    :name,
    description: "",
    format: "",
    classification: {:enum, "Classification", "UNKNOWN"},
    is_pii: false,
    is_credentials: false,
    credentials_life: {:enum, "Lifetime", "NONE"},
    is_stored: false,
    is_dest_encrypted_at_rest: false,
    is_source_encrypted_at_rest: false,
    lifetime: nil,
    carried_by: [],
    processed_by: []
  ]

  @type t :: %__MODULE__{
          id: integer(),
          name: String.t(),
          description: String.t(),
          format: String.t(),
          classification: {:enum, String.t(), String.t()},
          is_pii: boolean(),
          is_credentials: boolean(),
          credentials_life: {:enum, String.t(), String.t()},
          is_stored: boolean(),
          is_dest_encrypted_at_rest: boolean(),
          is_source_encrypted_at_rest: boolean(),
          lifetime: {:enum, String.t(), String.t()} | nil,
          carried_by: [integer()],
          processed_by: [integer()]
        }

  @doc """
  Compares two data definitions the way pytm compares them.

  ## Arguments

  `left` and `right` are `t:t/0`.

  ## Returns

  `true` when the name, description, format, and classification match.

  ## Examples

      iex> a = %MAL.ThreatModel.Data{id: 1, name: "A", format: "JSON"}
      iex> b = %MAL.ThreatModel.Data{id: 9, name: "A", format: "JSON", is_stored: true}
      iex> MAL.ThreatModel.Data.equal?(a, b)
      true

  """
  @spec equal?(t(), t()) :: boolean()
  def equal?(%Data{} = left, %Data{} = right) do
    left.name == right.name and left.description == right.description and
      left.format == right.format and
      left.classification == right.classification
  end
end
