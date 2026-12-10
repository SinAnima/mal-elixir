defmodule MAL.ThreatBenchmarkTest do
  use ExUnit.Case, async: false

  @moduletag :benchmark

  test "building and evaluating two thousand servers stays near linear" do
    rule =
      MAL.Threat.rule("B",
        target: [:server],
        severity: "Low",
        condition: "target.inScope is True"
      )
      |> elem(1)

    build = fn count ->
      Enum.reduce(1..count, MAL.ThreatModel.new(name: "bench"), fn i, model ->
        MAL.ThreatModel.server(model, "S#{i}")
      end)
    end

    _warmup = build.(100)
    small_build = time(fn -> build.(500) end)
    large_build = time(fn -> build.(2_000) end)
    assert large_build < small_build * 8

    small_model = build.(500)
    large_model = build.(2_000)
    _warmup = MAL.Threat.evaluate(small_model, [rule])
    small_eval = time(fn -> MAL.Threat.evaluate(small_model, [rule]) end)
    large_eval = time(fn -> MAL.Threat.evaluate(large_model, [rule]) end)
    assert large_eval < small_eval * 8
  end

  defp time(fun) do
    {micro, _value} = :timer.tc(fun)
    micro
  end
end
