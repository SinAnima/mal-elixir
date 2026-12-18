defmodule MAL.AttackGraphBenchmarkTest do
  use ExUnit.Case, async: false

  alias MAL.AttackGraph
  alias MAL.Language

  @moduletag :benchmark

  @core "test/fixtures/upstream/coreLang/main.mal"

  test "a coreLang application chain of about 5000 nodes" do
    {:ok, language} = Language.load(@core)

    {microseconds, {:ok, graph}} =
      :timer.tc(fn -> AttackGraph.generate(CoreLangChain.model(70), language) end)

    assert length(graph.nodes) in 4_500..5_500
    IO.puts("coreLang chain nodes=#{length(graph.nodes)} microseconds=#{microseconds}")
  end
end
