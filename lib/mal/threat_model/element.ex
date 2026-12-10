defmodule MAL.ThreatModel.Element do
  @moduledoc """
  One architecture element, boundary, or data flow.

  Identity is the integer `id`, assigned in declaration order. Names may
  repeat. `kind` is the pytm class: `:actor`, `:server`, `:process`,
  `:datastore`, `:external_entity`, `:lambda`, `:llm`, `:agent`,
  `:asset`, `:boundary`, or `:dataflow`.

  `attrs` holds class fields that were set, using pytm's camelCase names.
  Omitted controls and fields use the pytm default when a condition reads
  them. `in_boundary`, `source_id`, and `sink_id` are ids once the model
  has been validated.

  ## Example

      iex> element = %MAL.ThreatModel.Element{id: 1, kind: :server, name: "Web"}
      iex> element.kind
      :server
  """

  alias MAL.ThreatModel.Assumption
  alias MAL.ThreatModel.Override

  @typedoc "An element, boundary, or flow."
  @enforce_keys [:id, :kind, :name]
  defstruct [
    :id,
    :kind,
    :name,
    in_scope: true,
    levels: nil,
    in_boundary: nil,
    controls: %{},
    assumptions: [],
    overrides: [],
    source_files: [],
    attrs: %{},
    data_ids: [],
    source_id: nil,
    sink_id: nil,
    response_to_id: nil,
    response_id: nil,
    input_ids: [],
    output_ids: [],
    is_response: false,
    order: -1,
    is_drawn: false,
    severity: 0,
    findings: []
  ]

  @type t :: %__MODULE__{
          id: integer(),
          kind: atom(),
          name: String.t(),
          in_scope: boolean(),
          levels: MapSet.t() | nil,
          in_boundary: integer() | {:ref, String.t()} | nil,
          controls: map(),
          assumptions: [Assumption.t()],
          overrides: [Override.t()],
          source_files: [String.t()],
          attrs: map(),
          data_ids: [integer() | {:ref, String.t()}],
          source_id: integer() | {:ref, String.t()} | nil,
          sink_id: integer() | {:ref, String.t()} | nil,
          response_to_id: integer() | {:ref, String.t()} | nil,
          response_id: integer() | {:ref, String.t()} | nil,
          input_ids: [integer()],
          output_ids: [integer()],
          is_response: boolean(),
          order: integer(),
          is_drawn: boolean(),
          severity: integer(),
          findings: [term()]
        }
end
