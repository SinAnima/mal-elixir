defmodule CoreLangChain do
  @moduledoc false

  alias MAL.Model

  @doc false
  @spec model(pos_integer()) :: MAL.Model.t()
  def model(count) do
    assets =
      Enum.map(0..(count - 1), fn id ->
        Model.asset(id, "Application #{id + 1}", "Application", associations: links(id, count))
      end)

    Model.new(assets, [], Model.metadata("org.mal-lang.coreLang", "1.0.0", "chain"))
  end

  defp links(id, count) do
    %{}
    |> maybe_put(id < count - 1, "appExecutedApps", id + 1)
    |> maybe_put(id > 0, "hostApp", id - 1)
  end

  defp maybe_put(associations, false, _role, _id), do: associations

  defp maybe_put(associations, true, role, id) do
    Map.put(associations, role, [%{id: id, name: "Application #{id + 1}"}])
  end
end
