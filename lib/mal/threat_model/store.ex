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
        data_index: Map.new(model.data, &{&1.id, &1}),
        stale: false
    }
  end

  @doc false
  @spec put_node(map(), Element.t()) :: map()
  def put_node(model, %Element{id: id} = node) do
    %{model | index: Map.put(model.index || %{}, id, node), stale: true}
  end

  @doc false
  @spec put_data(map(), Data.t()) :: map()
  def put_data(model, %Data{id: id} = data) do
    %{model | data_index: Map.put(model.data_index || %{}, id, data), stale: true}
  end

  @doc false
  @spec node(map(), integer()) :: Element.t()
  def node(model, id), do: Map.fetch!(model.index, id)

  @doc false
  @spec data(map(), integer()) :: Data.t()
  def data(model, id), do: Map.fetch!(model.data_index, id)

  @doc false
  @spec touch(map()) :: map()
  def touch(model) do
    model = if model.reversed, do: model, else: reverse(model)

    %{model | prepared: false, active_ids: nil, flow_ids: nil, reversed: true}
  end

  @doc false
  @spec refresh(map()) :: map()
  def refresh(model) do
    nodes = Enum.map(model.nodes, &Map.get(model.index, &1.id, &1))
    data = Enum.map(model.data, &Map.get(model.data_index, &1.id, &1))
    %{model | nodes: nodes, data: data, stale: false}
  end

  @doc false
  @spec ordered(map()) :: map()
  def ordered(model) do
    model = if model.reversed, do: reverse(model), else: model
    model = if model.stale, do: overlay(model), else: model
    reindex(%{model | reversed: false})
  end

  defp reverse(model) do
    %{model | nodes: Enum.reverse(model.nodes), data: Enum.reverse(model.data), reversed: false}
  end

  defp overlay(model) do
    nodes = Enum.map(model.nodes, &Map.get(model.index, &1.id, &1))
    data = Enum.map(model.data, &Map.get(model.data_index, &1.id, &1))
    %{model | nodes: nodes, data: data, stale: false}
  end
end
