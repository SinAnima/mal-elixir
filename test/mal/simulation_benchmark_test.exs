defmodule MAL.SimulationBenchmarkTest do
  use ExUnit.Case, async: false

  @moduletag :benchmark

  @core "test/fixtures/upstream/coreLang/main.mal"
  @simple "test/fixtures/upstream/mal-toolbox/simple_example_model.yml"

  test "the simple example stays under five seconds at 1000 trials" do
    graph = load(@simple)
    {microseconds, {:ok, _report}} = :timer.tc(fn -> estimate(graph, 1_000, :all) end)

    IO.puts("simple example 1000 trials microseconds=#{microseconds}")
    assert microseconds < 5_000_000
  end

  test "a 70-asset chain stays under fifteen seconds at 400 trials and one target" do
    graph = load_chain()
    target = Enum.find(graph.nodes, &(&1.kind == :or))
    {microseconds, {:ok, _report}} = :timer.tc(fn -> estimate(graph, 400, [target.id]) end)

    IO.puts("coreLang chain 400 trials microseconds=#{microseconds}")
    assert microseconds < 15_000_000
  end

  defp load(model_path) do
    {:ok, language} = MAL.Language.load(@core)
    {:ok, model} = MAL.Model.load(model_path)
    {:ok, graph} = MAL.AttackGraph.generate(model, language)
    graph
  end

  defp load_chain do
    {:ok, language} = MAL.Language.load(@core)
    {:ok, graph} = MAL.AttackGraph.generate(CoreLangChain.model(70), language)
    graph
  end

  defp estimate(graph, trials, targets) do
    MAL.Simulation.estimate(graph, trials: trials, seed: 1, workers: 1, targets: targets)
  end
end
