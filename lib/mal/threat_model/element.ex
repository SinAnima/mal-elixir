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

  ## Fields

  - `id` is an integer such as `1`, assigned in declaration order.
  - `kind` is `:server` for a server, or one of the other classes above.
  - `name` is a binary such as `"Web Server"`.
  - `in_scope` is `true` unless the element is left out of evaluation.
  - `levels` is a `MapSet` of integers, or `nil`.
  - `in_boundary` is a boundary id, a `{:ref, name}` before validation,
    or `nil`.
  - `controls` is a map such as `%{"sanitizesInput" => false}`.
  - `assumptions` and `overrides` are the lists declared on this element.
  - `source_files` is a list of binaries.
  - `attrs` is a map such as `%{"protocol" => "HTTP"}`.
  - `data_ids` lists data carried by a flow.
  - `source_id` and `sink_id` are the ends of a flow.
  - `response_to_id` and `response_id` link a request and its reply.
  - `is_response` is `true` for a reply. `order` is the prepared position.
  - `input_ids`, `output_ids`, `is_drawn`, `severity`, and `findings`
    are filled by `prepare/1` and evaluation.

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
