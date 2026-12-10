defmodule MAL.ThreatModel.Store do
  @moduledoc false

  alias MAL.ThreatModel.Data
  alias MAL.ThreatModel.Element

  @doc false
  @spec reindex(map()) :: map()
  def reindex(model) do
    %{
      model
      | index: Map.new(model.nodes, &{&1.id, &1}),
        data_index: Map.new(model.data, &{&1.id, &1})
    }
  end

  @doc false
  @spec put_node(map(), Element.t()) :: map()
  def put_node(model, %Element{id: id} = node) do
    nodes = Enum.map(model.nodes, fn item -> if item.id == id, do: node, else: item end)
    %{model | nodes: nodes, index: Map.put(model.index || %{}, id, node)}
  end

  @doc false
  @spec put_data(map(), Data.t()) :: map()
  def put_data(model, %Data{id: id} = data) do
    items = Enum.map(model.data, fn item -> if item.id == id, do: data, else: item end)
    %{model | data: items, data_index: Map.put(model.data_index || %{}, id, data)}
  end

  @doc false
  @spec node(map(), integer()) :: Element.t()
  def node(model, id), do: Map.fetch!(model.index, id)

  @doc false
  @spec data(map(), integer()) :: Data.t()
  def data(model, id), do: Map.fetch!(model.data_index, id)
end
