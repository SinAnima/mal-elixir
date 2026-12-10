defmodule MAL.ThreatModel.Override do
  @moduledoc """
  A finding forced or rewritten for one threat id.

  `set` holds only the fields the caller assigned. Those fields replace
  the catalog values on the finding. Fields left unset keep the catalog
  text. Two overrides with the same `threat_id` on one element are a
  validation error.

  ## Example

      iex> override = MAL.ThreatModel.override("INP03", response: "mitigated", cvss: "1.2")
      iex> override.set["response"]
      "mitigated"
  """

  @typedoc "Fields that replace a catalog finding."
  @enforce_keys [:threat_id]
  defstruct [:threat_id, set: %{}]

  @type t :: %__MODULE__{
          threat_id: String.t(),
          set: map()
        }
end
