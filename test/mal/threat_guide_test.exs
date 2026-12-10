defmodule MAL.ThreatGuideTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureIO

  @oracle Path.expand("../fixtures/upstream/pytm/oracle.json", __DIR__)

  for path <- ["docs/guides/threat-models.md", "docs/examples/threat-model.livemd"] do
    test "#{path} builds tm.py with pytm's findings and shows the real diagrams" do
      source = File.read!(unquote(path))
      binding = capture_binding(source)
      analysis = Keyword.fetch!(binding, :analysis)
      model = Keyword.fetch!(binding, :model)

      oracle = @oracle |> File.read!() |> Jason.decode!()
      results = oracle["system"]["results"]
      expected = for r <- results, r["status"] == "open", do: {r["sid"], r["name"]}
      excluded = for r <- results, r["status"] == "excluded", do: {r["sid"], r["name"]}

      assert Enum.sort(Enum.map(analysis.findings, &{&1.threat_id, &1.target})) ==
               Enum.sort(expected)

      assert Enum.map(analysis.excluded, &{&1.threat_id, &1.target}) == excluded
      assert length(expected) == 138

      {:ok, dfd} = MAL.ThreatModel.to_dfd_mermaid(model)
      {:ok, sequence} = MAL.ThreatModel.to_sequence_mermaid(model)
      assert mermaid_blocks(source) == [dfd, sequence]
    end
  end

  defp capture_binding(source) do
    ~r/```elixir\n(.*?)```/s
    |> Regex.scan(source, capture: :all_but_first)
    |> Enum.reduce([], fn [code], binding ->
      {{_value, binding}, _output} =
        with_io(fn -> Code.eval_string(code, binding) end)

      binding
    end)
  end

  defp mermaid_blocks(source) do
    ~r/```mermaid\n(.*?)```/s
    |> Regex.scan(source, capture: :all_but_first)
    |> Enum.map(fn [text] -> text end)
  end
end
