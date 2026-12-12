defmodule MAL.AttackGraphBenchmarkTest do
  use ExUnit.Case, async: false

  alias MAL.AttackGraph
  alias MAL.Language
  alias MAL.Model

  @moduletag :benchmark

  @core "test/fixtures/upstream/coreLang/main.mal"

  test "a coreLang application chain of about 5000 nodes" do
    {:ok, language} = Language.load(@core)
    model = chain(70)
    {microseconds, {:ok, graph}} = :timer.tc(fn -> AttackGraph.generate(model, language) end)

    assert length(graph.nodes) in 4_500..5_500
    IO.puts("coreLang chain nodes=#{length(graph.nodes)} microseconds=#{microseconds}")
  end

  defp chain(count) do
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
