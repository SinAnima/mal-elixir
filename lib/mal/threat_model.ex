defmodule MAL.ThreatModel do
  @moduledoc """
  A pytm-style architecture: elements, trust boundaries, data, and flows.

  This is not a `MAL.Model`. A finding is not an attack step, and
  `MAL.AttackGraph` is not used here. The optional model name is a label.

  `load/2` reads the pytm JSON shape. `prepare/1` sorts flows, links
  responses, and applies the defaults pytm applies before findings are
  resolved. `evaluate/2` is `MAL.Threat.evaluate/2`.

  A constructor name that matches more than one element is an error
  naming both ids. `{:id, n}` selects one of them. JSON load keeps the
  last declaration of a repeated name. A flow source or sink must be an
  element that is not a flow and not a boundary.

  ## Fields

  - `name` is a binary such as `"my test tm"`.
  - `description` is a binary such as `"aaa"`.
  - `nodes` is a list of `MAL.ThreatModel.Element`. After `validate/1`
    or `prepare/1` the first element is the one declared first. While
    the model is still being built, the newest element is first.
  - `data` is a list of `MAL.ThreatModel.Data` with the same order rule.
  - `assumptions` is a list of `MAL.ThreatModel.Assumption`.
  - `is_ordered`, `merge_responses`, `ignore_unused`, and `colormap`
    are booleans. `is_ordered: true` is the pytm ordered model.
  - `on_duplicates` is `:no_action`, `:ignore`, or `:restrict`.
  - `prepared` is `true` after `prepare/1` and becomes `false` when an
    element or a data item is added.
  - `flow_ids` and `active_ids` are the prepared order, or `nil` before
    that.
  - `index`, `data_index`, `errors`, `next_id`, `reversed`, `stale`,
    and `name_resolution` are internal. `name_resolution` is `:strict`
    for constructors and `:last` for JSON.

  ## Example

      iex> model =
      ...>   MAL.ThreatModel.new(name: "comments")
      ...>   |> MAL.ThreatModel.actor("User")
      ...>   |> MAL.ThreatModel.server("Web")
      ...>   |> MAL.ThreatModel.flow("Request", "User", "Web")
      iex> {:ok, model} = MAL.ThreatModel.validate(model)
      iex> hd(model.nodes).name
      "User"
  """

  alias MAL.Threat.Error
  alias MAL.ThreatModel.Assumption
  alias MAL.ThreatModel.Build
  alias MAL.ThreatModel.Data
  alias MAL.ThreatModel.Decode
  alias MAL.ThreatModel.Diagram
  alias MAL.ThreatModel.Element
  alias MAL.ThreatModel.Encode
  alias MAL.ThreatModel.Override
  alias MAL.ThreatModel.Prepare
  alias MAL.ThreatModel.Store

  defstruct name: nil,
            description: "",
            is_ordered: false,
            merge_responses: false,
            ignore_unused: false,
            on_duplicates: :no_action,
            colormap: false,
            assumptions: [],
            nodes: [],
            data: [],
            errors: [],
            next_id: 1,
            flow_ids: nil,
            active_ids: nil,
            prepared: false,
            index: %{},
            data_index: %{},
            reversed: false,
            stale: false,
            name_resolution: :strict

  @typedoc "An architecture model."
  @type t :: %__MODULE__{
          name: String.t() | nil,
          description: String.t(),
          is_ordered: boolean(),
          merge_responses: boolean(),
          ignore_unused: boolean(),
          on_duplicates: :no_action | :ignore | :restrict,
          colormap: boolean(),
          assumptions: [Assumption.t()],
          nodes: [Element.t()],
          data: [Data.t()],
          errors: [Error.t()],
          next_id: integer(),
          flow_ids: [integer()] | nil,
          active_ids: [integer()] | nil,
          prepared: boolean(),
          index: map(),
          data_index: map(),
          reversed: boolean(),
          stale: boolean(),
          name_resolution: :strict | :last
        }

  @doc """
  Starts an architecture model.

  ## Arguments

  `opts` includes `:name` and, optionally, `:description`, `:is_ordered`,
  `:merge_responses`, `:ignore_unused`, `:on_duplicates`, and
  `:assumptions`. A string assumption is wrapped.

  ## Returns

  A `t:t/0`. Call `validate/1` before analysis.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo", description: "A demo")
      iex> model.description
      "A demo"

  """
  @spec new(keyword()) :: t()
  def new(opts), do: Build.new(opts)

  @doc """
  Adds a trust boundary.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo") |> MAL.ThreatModel.boundary("Internet")
      iex> hd(model.nodes).kind
      :boundary

  """
  @spec boundary(t(), String.t(), keyword()) :: t()
  def boundary(model, name, opts \\ []), do: Build.add(model, :boundary, name, opts)

  @doc """
  Adds an actor.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo") |> MAL.ThreatModel.actor("User")
      iex> hd(model.nodes).kind
      :actor

  """
  @spec actor(t(), String.t(), keyword()) :: t()
  def actor(model, name, opts \\ []), do: Build.add(model, :actor, name, opts)

  @doc """
  Adds a server.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo") |> MAL.ThreatModel.server("Web")
      iex> hd(model.nodes).kind
      :server

  """
  @spec server(t(), String.t(), keyword()) :: t()
  def server(model, name, opts \\ []), do: Build.add(model, :server, name, opts)

  @doc """
  Adds a process.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo") |> MAL.ThreatModel.process("Worker")
      iex> hd(model.nodes).kind
      :process

  """
  @spec process(t(), String.t(), keyword()) :: t()
  def process(model, name, opts \\ []), do: Build.add(model, :process, name, opts)

  @doc """
  Adds a datastore.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo") |> MAL.ThreatModel.datastore("DB")
      iex> hd(model.nodes).kind
      :datastore

  """
  @spec datastore(t(), String.t(), keyword()) :: t()
  def datastore(model, name, opts \\ []), do: Build.add(model, :datastore, name, opts)

  @doc """
  Adds an external entity.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo") |> MAL.ThreatModel.external_entity("Partner")
      iex> hd(model.nodes).kind
      :external_entity

  """
  @spec external_entity(t(), String.t(), keyword()) :: t()
  def external_entity(model, name, opts \\ []), do: Build.add(model, :external_entity, name, opts)

  @doc """
  Adds a lambda. A lambda is an asset, not a process.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo") |> MAL.ThreatModel.lambda("Job")
      iex> hd(model.nodes).kind
      :lambda

  """
  @spec lambda(t(), String.t(), keyword()) :: t()
  def lambda(model, name, opts \\ []), do: Build.add(model, :lambda, name, opts)

  @doc """
  Adds an LLM element.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo") |> MAL.ThreatModel.llm("Assistant")
      iex> hd(model.nodes).kind
      :llm

  """
  @spec llm(t(), String.t(), keyword()) :: t()
  def llm(model, name, opts \\ []), do: Build.add(model, :llm, name, opts)

  @doc """
  Adds an agent.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo") |> MAL.ThreatModel.agent("Moderation")
      iex> hd(model.nodes).kind
      :agent

  """
  @spec agent(t(), String.t(), keyword()) :: t()
  def agent(model, name, opts \\ []), do: Build.add(model, :agent, name, opts)

  @doc """
  Adds a generic asset.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo") |> MAL.ThreatModel.asset("Box")
      iex> hd(model.nodes).kind
      :asset

  """
  @spec asset(t(), String.t(), keyword()) :: t()
  def asset(model, name, opts \\ []), do: Build.add(model, :asset, name, opts)

  @doc """
  Adds a data definition.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo") |> MAL.ThreatModel.data("Password", classification: "SECRET")
      iex> hd(model.data).name
      "Password"

  """
  @spec data(t(), String.t(), keyword()) :: t()
  def data(model, name, opts \\ []), do: Build.add_data(model, name, opts)

  @doc """
  Adds a data flow from `source` to `sink`.

  ## Examples

      iex> model =
      ...>   MAL.ThreatModel.new(name: "demo")
      ...>   |> MAL.ThreatModel.actor("User")
      ...>   |> MAL.ThreatModel.server("Web")
      ...>   |> MAL.ThreatModel.flow("Request", "User", "Web", protocol: "HTTP")
      iex> hd(model.nodes).name
      "Request"

  """
  @spec flow(t(), String.t(), String.t(), String.t(), keyword()) :: t()
  def flow(model, name, source, sink, opts \\ []) do
    Build.add(model, :dataflow, name, [source: source, sink: sink] ++ opts)
  end

  @doc """
  Adds a request and the reply pytm's `req_reply` builds.

  ## Examples

      iex> model =
      ...>   MAL.ThreatModel.new(name: "demo")
      ...>   |> MAL.ThreatModel.process("Client")
      ...>   |> MAL.ThreatModel.server("API")
      ...>   |> MAL.ThreatModel.req_reply("Client", "API", "Fetch")
      iex> model.nodes |> Enum.map(& &1.name) |> Enum.take(2)
      ["Reply to Fetch", "Fetch"]

  """
  @spec req_reply(t(), String.t(), String.t(), String.t(), keyword()) :: t()
  def req_reply(model, source, sink, name, opts \\ []),
    do: Build.req_reply(model, source, sink, name, opts)

  @doc """
  Adds a reply to the named request.

  ## Examples

      iex> model =
      ...>   MAL.ThreatModel.new(name: "demo")
      ...>   |> MAL.ThreatModel.server("API")
      ...>   |> MAL.ThreatModel.datastore("DB")
      ...>   |> MAL.ThreatModel.flow("Sync", "API", "DB")
      ...>   |> MAL.ThreatModel.reply("Sync")
      iex> hd(model.nodes).name
      "Reply to Sync"

  """
  @spec reply(t(), String.t(), keyword()) :: t()
  def reply(model, request_name, opts \\ []), do: Build.reply(model, request_name, opts)

  @doc """
  Builds an assumption.

  ## Examples

      iex> MAL.ThreatModel.assumption("No PHP", exclude: ["INP16"]).exclude
      ["INP16"]

  """
  @spec assumption(String.t(), keyword()) :: Assumption.t()
  def assumption(name, opts \\ []) when is_binary(name) do
    %Assumption{
      name: name,
      exclude: Keyword.get(opts, :exclude, []) |> List.wrap(),
      description: Keyword.get(opts, :description, "")
    }
  end

  @doc """
  Builds an override for one threat id.

  The keyword sets finding fields. `:response` replaces the response
  text. `:severity`, `:description`, `:details`, `:mitigations`,
  `:example`, `:references`, `:likelihood`, and `:cvss` are the other
  fields preparation copies onto a finding. An override forces a
  finding on an element that is not a flow.

  ## Examples

      iex> MAL.ThreatModel.override("INP03", response: "mitigated").threat_id
      "INP03"

  """
  @spec override(String.t(), keyword()) :: Override.t()
  def override(sid, opts) when is_binary(sid) do
    set = opts |> Map.new() |> Map.new(fn {key, value} -> {to_string(key), value} end)
    %Override{threat_id: sid, set: set}
  end

  @doc """
  Loads a pytm JSON file.

  ## Examples

      iex> {:error, [error]} = MAL.ThreatModel.load("missing-threat-model.json")
      iex> error.construct
      "file"

  """
  @spec load(Path.t(), keyword()) :: {:ok, t()} | {:error, [Error.t()]}
  def load(path, opts \\ []), do: Decode.load(path, opts)

  @doc """
  Loads a pytm JSON document from a string.

  ## Examples

      iex> source = ~s({"name":"demo","elements":[{"name":"Box"}]})
      iex> {:ok, model} = MAL.ThreatModel.load_string(source)
      iex> hd(model.nodes).kind
      :asset

  """
  @spec load_string(String.t()) :: {:ok, t()} | {:error, [Error.t()]}
  def load_string(source), do: Decode.load_string(source)

  @doc """
  Checks names, flow ends, and fields.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo") |> MAL.ThreatModel.flow("Broken", "Missing", "Also")
      iex> {:error, [error | _]} = MAL.ThreatModel.validate(model)
      iex> error.construct
      "flow"

  """
  @spec validate(t()) :: {:ok, t()} | {:error, [Error.t()]}
  def validate(model), do: Build.validate(model)

  @doc """
  Applies pytm's flow sorting, response linking, and defaults.

  ## Examples

      iex> {:ok, model} =
      ...>   MAL.ThreatModel.new(name: "demo", is_ordered: true)
      ...>   |> MAL.ThreatModel.actor("User")
      ...>   |> MAL.ThreatModel.server("Web")
      ...>   |> MAL.ThreatModel.flow("Request", "User", "Web")
      ...>   |> MAL.ThreatModel.prepare()
      iex> model.prepared
      true

  """
  @spec prepare(t()) :: {:ok, t()} | {:error, [Error.t()]}
  def prepare(%__MODULE__{prepared: true} = model), do: {:ok, model}

  def prepare(model) do
    with {:ok, model} <- Build.validate(model), do: Prepare.prepare(model)
  end

  @doc """
  Walks the parent boundaries of a boundary.

  ## Examples

      iex> {:ok, model} =
      ...>   MAL.ThreatModel.new(name: "demo")
      ...>   |> MAL.ThreatModel.boundary("Outer")
      ...>   |> MAL.ThreatModel.boundary("Inner", in_boundary: "Outer")
      ...>   |> MAL.ThreatModel.validate()
      iex> {:ok, [parent]} = MAL.ThreatModel.parents(model, 2)
      iex> parent.name
      "Outer"

  """
  @spec parents(t(), integer()) :: {:ok, [Element.t()]} | {:error, [Error.t()]}
  def parents(model, id) do
    with {:ok, model} <- ensure(model) do
      parent_chain(model, Store.node(model, id))
    end
  end

  defp parent_chain(_model, %Element{kind: kind, id: id}) when kind != :boundary do
    {:error,
     [
       %Error{
         construct: "boundary",
         message: "parents are only defined for a boundary",
         element_id: id
       }
     ]}
  end

  defp parent_chain(model, %Element{} = boundary) do
    case Prepare.parents(model, boundary, MapSet.new()) do
      {:ok, list} -> {:ok, list}
      {:error, error} -> {:error, [error]}
    end
  end

  @doc """
  Fetches an element, boundary, or flow by id.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo") |> MAL.ThreatModel.server("Web")
      iex> {:ok, server} = MAL.ThreatModel.fetch(model, 1)
      iex> server.name
      "Web"

  """
  @spec fetch(t(), integer()) :: {:ok, Element.t()} | :error
  def fetch(model, id) when is_integer(id) do
    model =
      if is_map(model.index) and map_size(model.index) == length(model.nodes),
        do: model,
        else: Store.reindex(model)

    case Map.fetch(model.index, id) do
      {:ok, element} -> {:ok, element}
      :error -> :error
    end
  end

  @doc """
  Writes a Mermaid flowchart for the data flow diagram.

  ## Examples

      iex> {:ok, model} =
      ...>   MAL.ThreatModel.new(name: "demo")
      ...>   |> MAL.ThreatModel.actor("User")
      ...>   |> MAL.ThreatModel.server("Web")
      ...>   |> MAL.ThreatModel.flow("Request", "User", "Web")
      ...>   |> MAL.ThreatModel.prepare()
      iex> {:ok, diagram} = MAL.ThreatModel.to_dfd_mermaid(model)
      iex> String.starts_with?(diagram, "flowchart LR")
      true

  """
  @spec to_dfd_mermaid(t(), keyword()) :: {:ok, String.t()} | {:error, [Error.t()]}
  def to_dfd_mermaid(model, opts \\ []) do
    with {:ok, model} <- prepare(model), do: {:ok, Diagram.dfd(model, opts)}
  end

  @doc """
  Writes a Mermaid sequence diagram.

  ## Examples

      iex> {:ok, model} =
      ...>   MAL.ThreatModel.new(name: "demo", is_ordered: true)
      ...>   |> MAL.ThreatModel.actor("User")
      ...>   |> MAL.ThreatModel.server("Web")
      ...>   |> MAL.ThreatModel.flow("Request", "User", "Web")
      ...>   |> MAL.ThreatModel.prepare()
      iex> {:ok, diagram} = MAL.ThreatModel.to_sequence_mermaid(model)
      iex> String.starts_with?(diagram, "sequenceDiagram")
      true

  """
  @spec to_sequence_mermaid(t()) :: {:ok, String.t()} | {:error, [Error.t()]}
  def to_sequence_mermaid(model) do
    with {:ok, model} <- prepare(model), do: {:ok, Diagram.sequence(model)}
  end

  @doc """
  Encodes the model as pytm JSON.

  ## Examples

      iex> model = MAL.ThreatModel.new(name: "demo") |> MAL.ThreatModel.asset("Box")
      iex> json = MAL.ThreatModel.to_json(model)
      iex> String.contains?(json, "Box")
      true

  """
  @spec to_json(t()) :: String.t()
  def to_json(model), do: model |> Store.ordered() |> Encode.to_json()

  @doc false
  defmacro __using__(_opts) do
    quote do
      import MAL.ThreatModel.DSL
      Module.register_attribute(__MODULE__, :mal_tm_ops, accumulate: true)
      @before_compile MAL.ThreatModel
    end
  end

  @doc false
  defmacro __before_compile__(env) do
    ops = env.module |> Module.get_attribute(:mal_tm_ops) |> Enum.reverse()
    model = build_ops(ops)

    case Build.validate(model) do
      {:ok, model} ->
        quote do
          @doc "Returns the architecture declared in this module."
          @spec model() :: MAL.ThreatModel.t()
          unquote(injected(:model, model))
        end

      {:error, errors} ->
        raise CompileError,
          file: env.file,
          line: env.line,
          description: Enum.map_join(errors, "; ", & &1.message)
    end
  end

  defp injected(name, value) do
    {:def, [], [{name, [], []}, [do: Macro.escape(value)]]}
  end

  defp build_ops(ops) do
    Enum.reduce(ops, nil, fn
      {:new, opts}, nil ->
        Build.new(opts)

      {:add, kind, name, opts}, model ->
        Build.add(model, kind, name, opts)

      {:data, name, opts}, model ->
        Build.add_data(model, name, opts)

      {:flow, name, source, sink, opts}, model ->
        Build.add(model, :dataflow, name, [source: source, sink: sink] ++ opts)

      {:req_reply, source, sink, name, opts}, model ->
        Build.req_reply(model, source, sink, name, opts)

      {:reply, name, opts}, model ->
        Build.reply(model, name, opts)
    end)
  end

  defp ensure(model) do
    if model.prepared or
         (is_map(model.index) and map_size(model.index) > 0 and model.errors == []) do
      case Build.validate(model) do
        {:ok, model} -> {:ok, model}
        {:error, errors} -> {:error, errors}
      end
    else
      Build.validate(model)
    end
  end
end
