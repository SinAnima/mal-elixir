defmodule MAL.AttackGraph do
  @moduledoc """
  A structural attack graph and the steps reachable from the attackers.

  `generate/3` grounds one node for each attack step of each instance.
  An edge runs from a prerequisite to its consequence. An `:and` node
  keeps that prerequisite set as a conjunction group. An `:or` node is
  reached from any one parent.

  The reached set is the fixpoint of those dependencies from the
  attackers' entry points. A defense value of `0.0` is off, including on
  a step marked `[Enabled]`, so it is a reached fact. A value greater
  than `0.0` and at most `1.0` is on, so it is not a fact and does not
  satisfy a parent. An unset `[Enabled]` defense is on. An unset
  `[Disabled]` defense, or a defense with no annotation, is off. An
  existence step is a fact when its
  requirement matches an instance. An absence step is a fact when its
  requirement matches nothing. A cycle that is not fed by one of those
  facts does not make its own steps reachable.

  The dependencies are compiled to `ex_datalog`. Provenance records every
  derivation of a reached fact, the grounded body of a conjunction, and
  a cycle as a node that is not itself a proof.

  `viable` is the mal-simulator viability pass with sampling off and no
  impossible steps. It is not the reached set. A step with no parents
  is viable, and an unseeded cycle stays viable. A defense counts as
  enabled only when its value is `1.0` or its unset annotation is
  `[Enabled]`. `generate/3` does not sample time-to-compromise.
  `MAL.Simulation.estimate/2` does.

  ## Fields

  - `nodes` is the list of `MAL.AttackGraph.Node`, in id order.
  - `edges` is `%{from: parent_id, to: child_id}` in parent then child order.
  - `groups` is `%{id: node_id, members: parent_ids}` for each `:and` node.
  - `defenses` maps a defense node id to its float value. A missing model
    value is `nil`.
  - `entries` is the set of attacker entry-point node ids.
  - `reached` is the set of reached node ids.
  - `viable` is the set of viable node ids.
  - `provenance` maps a reached node id to a list of
    `%{rule_id, grounds, cycle}`.

  ## Example

      iex> step = MAL.Language.attack_step("connect", :or, [])
      iex> asset = MAL.Language.asset("Machine", [step])
      iex> language =
      ...>   MAL.Language.new(
      ...>     [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      ...>     [MAL.Language.category("System", [asset])],
      ...>     []
      ...>   )
      iex> model =
      ...>   MAL.Model.new(
      ...>     [MAL.Model.asset(1, "host", "Machine")],
      ...>     [MAL.Model.attacker(2, "Attacker", [MAL.Model.entry_point("host", 1, ["connect"])])],
      ...>     MAL.Model.metadata("demo", "1.0.0", "Demo")
      ...>   )
      iex> {:ok, graph} = MAL.AttackGraph.generate(model, language)
      iex> {:ok, node} = MAL.AttackGraph.fetch(graph, 1, "connect")
      iex> MapSet.member?(graph.reached, node.id)
      true
  """

  alias MAL.AttackGraph.Compile
  alias MAL.AttackGraph.Error
  alias MAL.AttackGraph.Ground
  alias MAL.AttackGraph.Node
  alias MAL.AttackGraph.Viability
  alias MAL.Language
  alias MAL.Language.Inheritance
  alias MAL.Model

  @default_limit 10_000

  defstruct nodes: [],
            edges: [],
            groups: [],
            defenses: %{},
            entries: MapSet.new(),
            reached: MapSet.new(),
            viable: MapSet.new(),
            provenance: %{}

  @typedoc "One derivation of a reached fact."
  @type derivation :: %{
          rule_id: non_neg_integer() | nil,
          grounds: [{String.t(), tuple()}],
          cycle: boolean()
        }

  @typedoc "A structural attack graph and its reached set."
  @type t :: %__MODULE__{
          nodes: [Node.t()],
          edges: [%{from: non_neg_integer(), to: non_neg_integer()}],
          groups: [%{id: non_neg_integer(), members: [non_neg_integer()]}],
          defenses: %{optional(non_neg_integer()) => float() | nil},
          entries: MapSet.t(non_neg_integer()),
          reached: MapSet.t(non_neg_integer()),
          viable: MapSet.t(non_neg_integer()),
          provenance: %{optional(non_neg_integer()) => [derivation()]}
        }

  @doc """
  Grounds a model and computes the reached steps.

  ## Arguments

  `model` is a `MAL.Model`. `language` is a `MAL.Language`. The model is
  validated first. A model that fails validation is not analyzed. The
  language's inheritance is resolved before grounding, so an override
  replaces the parent reaches and `+>` appends them.

  ## Options

  `:limit` is the maximum number of grounded nodes. It defaults to
  #{@default_limit}. A larger graph returns `{:error, errors}` with
  construct `"limit"` and does not build the graph.

  ## Returns

  `{:ok, graph}` or `{:error, errors}`. A missing target step names the
  asset id and the step.

  ## Examples

      iex> step = MAL.Language.attack_step("connect", :or, [%MAL.Language.Reach{step: "connect"}])
      iex> asset = MAL.Language.asset("Machine", [step])
      iex> language =
      ...>   MAL.Language.new(
      ...>     [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      ...>     [MAL.Language.category("System", [asset])],
      ...>     []
      ...>   )
      iex> model =
      ...>   MAL.Model.new(
      ...>     [MAL.Model.asset(1, "host", "Machine")],
      ...>     [],
      ...>     MAL.Model.metadata("demo", "1.0.0", "Demo")
      ...>   )
      iex> {:ok, graph} = MAL.AttackGraph.generate(model, language)
      iex> graph.reached
      MapSet.new()

      iex> language =
      ...>   MAL.Language.new(
      ...>     [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      ...>     [],
      ...>     []
      ...>   )
      iex> model = MAL.Model.new([MAL.Model.asset(4, "x", "Missing")], [], MAL.Model.metadata("demo", "1.0.0", "Demo"))
      iex> {:error, [error]} = MAL.AttackGraph.generate(model, language)
      iex> {error.construct, error.asset_id}
      {"asset", 4}

  """
  @spec generate(Model.t(), Language.t(), keyword()) ::
          {:ok, t()} | {:error, [Error.t() | MAL.Model.Error.t() | MAL.Language.Error.t()]}
  def generate(%Model{} = model, %Language{} = language, opts \\ []) when is_list(opts) do
    limit = Keyword.get(opts, :limit, @default_limit)

    with {:ok, language} <- Inheritance.resolve(language),
         {:ok, model} <- Model.validate(model, language),
         {:ok, nodes} <- Ground.build(model, language, limit) do
      finish(model, nodes)
    end
  end

  @doc """
  Writes the structural graph as a Mermaid flowchart.

  ## Arguments

  `graph` is a `t:t/0`. Nodes are emitted in id order and edges in
  `from`, then `to`, order. A node that is shared or that sits on a
  cycle is written once. Labels use Mermaid entity codes, and a newline
  becomes `<br/>`. This function does not render the diagram.

  ## Returns

  A binary ending in a newline. The first line is `flowchart LR`.

  ## Examples

      iex> step = MAL.Language.attack_step("connect", :or, [])
      iex> asset = MAL.Language.asset("Machine", [step])
      iex> language =
      ...>   MAL.Language.new(
      ...>     [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      ...>     [MAL.Language.category("System", [asset])],
      ...>     []
      ...>   )
      iex> model =
      ...>   MAL.Model.new(
      ...>     [MAL.Model.asset(1, "host", "Machine")],
      ...>     [],
      ...>     MAL.Model.metadata("demo", "1.0.0", "Demo")
      ...>   )
      iex> {:ok, graph} = MAL.AttackGraph.generate(model, language)
      iex> MAL.AttackGraph.to_mermaid(graph)
      "flowchart LR\\nn0[\\"host:connect\\"]\\n"

  """
  @spec to_mermaid(t()) :: String.t()
  def to_mermaid(%__MODULE__{} = graph) do
    nodes = Enum.map_join(graph.nodes, "\n", &mermaid_node/1)
    edges = Enum.map_join(graph.edges, "\n", &mermaid_edge/1)

    body =
      ["flowchart LR", nodes, edges]
      |> Enum.reject(&(&1 == ""))
      |> Enum.join("\n")

    body <> "\n"
  end

  @doc """
  Finds the node for an instance step.

  ## Arguments

  `asset_id` is the model instance id. `step` is the attack-step name.

  ## Returns

  `{:ok, node}` or `:error`.

  ## Examples

      iex> step = MAL.Language.attack_step("connect", :or, [])
      iex> asset = MAL.Language.asset("Machine", [step])
      iex> language =
      ...>   MAL.Language.new(
      ...>     [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      ...>     [MAL.Language.category("System", [asset])],
      ...>     []
      ...>   )
      iex> model =
      ...>   MAL.Model.new(
      ...>     [MAL.Model.asset(1, "host", "Machine")],
      ...>     [],
      ...>     MAL.Model.metadata("demo", "1.0.0", "Demo")
      ...>   )
      iex> {:ok, graph} = MAL.AttackGraph.generate(model, language)
      iex> {:ok, node} = MAL.AttackGraph.fetch(graph, 1, "connect")
      iex> node.kind
      :or
      iex> MAL.AttackGraph.fetch(graph, 1, "missing")
      :error

  """
  @spec fetch(t(), integer(), String.t()) :: {:ok, Node.t()} | :error
  def fetch(%__MODULE__{nodes: nodes}, asset_id, step)
      when is_integer(asset_id) and is_binary(step) do
    case Enum.find(nodes, &(&1.asset_id == asset_id and &1.step == step)) do
      nil -> :error
      node -> {:ok, node}
    end
  end

  defp finish(model, nodes) do
    defenses = defense_states(model, nodes)
    entries = Compile.entries(nodes, model)
    seeds = Compile.seeds(nodes, model, defenses)

    case Compile.reach(nodes, seeds) do
      {:ok, reached, provenance} ->
        {:ok,
         %__MODULE__{
           nodes: nodes,
           edges: edges(nodes),
           groups: groups(nodes),
           defenses: defenses,
           entries: entries,
           reached: reached,
           viable: Viability.calculate(nodes, defenses),
           provenance: provenance
         }}

      {:error, errors} ->
        {:error, errors}
    end
  end

  defp defense_states(model, nodes) do
    by_id = Map.new(model.assets, &{&1.id, &1})

    nodes
    |> Enum.filter(&(&1.kind == :defense))
    |> Map.new(fn node ->
      value = by_id |> Map.fetch!(node.asset_id) |> Map.fetch!(:defenses) |> Map.get(node.step)
      {node.id, value}
    end)
  end

  defp edges(nodes) do
    nodes
    |> Enum.flat_map(fn node ->
      Enum.map(node.children, &%{from: node.id, to: &1})
    end)
    |> Enum.sort_by(&{&1.from, &1.to})
  end

  defp groups(nodes) do
    nodes
    |> Enum.filter(&(&1.kind == :and))
    |> Enum.map(&%{id: &1.id, members: &1.parents})
  end

  defp mermaid_node(node) do
    label = MAL.Mermaid.lines("#{node.asset_name}:#{node.step}")
    "n#{node.id}[\"#{label}\"]"
  end

  defp mermaid_edge(%{from: from, to: to}), do: "n#{from} --> n#{to}"
end
