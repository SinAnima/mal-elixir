defmodule MAL.AttackGraph.Node do
  @moduledoc """
  One grounded attack step.

  ## Fields

  - `id` is the node's integer id, assigned from 0 in asset-id order and
    then language step order.
  - `asset_id` and `asset_name` identify the instance.
  - `step` is the attack-step name.
  - `kind` is `:or`, `:and`, `:defense`, `:existence`, or `:absence`.
  - `parents` are the prerequisite node ids, sorted.
  - `children` are the consequence node ids, sorted.
  - `existence` is `true` when an existence requirement matches an
    instance, `false` when it does not, and `nil` for every other kind.
  - `tags` are copied from the language step. `ttc` is the compiler
    value. A defense whose value is set in the model uses
    `%{"type" => "function", "name" => "Bernoulli", "arguments" => [value]}`.
    `MAL.AttackGraph.generate/3` does not sample `ttc`. `MAL.Simulation` does.

  ## Example

      iex> node = %MAL.AttackGraph.Node{id: 0, asset_id: 1, asset_name: "host", step: "connect", kind: :or}
      iex> {node.asset_id, node.step, node.kind}
      {1, "connect", :or}
  """

  @typedoc "One grounded attack step."
  @enforce_keys [:id, :asset_id, :asset_name, :step, :kind]
  defstruct [
    :id,
    :asset_id,
    :asset_name,
    :step,
    :kind,
    parents: [],
    children: [],
    existence: nil,
    tags: [],
    ttc: nil
  ]

  @type kind :: :or | :and | :defense | :existence | :absence

  @type t :: %__MODULE__{
          id: non_neg_integer(),
          asset_id: integer(),
          asset_name: String.t(),
          step: String.t(),
          kind: kind(),
          parents: [non_neg_integer()],
          children: [non_neg_integer()],
          existence: boolean() | nil,
          tags: [String.t()],
          ttc: map() | nil
        }
end
