defmodule MAL.ThreatOracleTest do
  use ExUnit.Case, async: true

  alias MAL.Threat
  alias MAL.ThreatModel

  @oracle Path.expand("../fixtures/upstream/pytm/oracle.json", __DIR__)
  @moduletag timeout: 120_000

  setup_all do
    {:ok, oracle: Jason.decode!(File.read!(@oracle))}
  end

  test "tm.py findings match pytm check and resolve", %{oracle: oracle} do
    assert_findings(oracle["system"]["model"], oracle["system"]["results"], nil)
  end

  test "each catalog rule matches one accepted target and one rejected target", %{oracle: oracle} do
    Enum.each(oracle["rules"], fn rule ->
      assert_findings(rule["accept"]["model"], rule["accept"]["results"], rule["sid"])
      assert_findings(rule["reject"]["model"], rule["reject"]["results"], rule["sid"])
    end)
  end

  defp assert_findings(model, expected, sid) do
    {:ok, loaded} = ThreatModel.load_string(Jason.encode!(model))
    {:ok, analysis} = Threat.evaluate(loaded)
    assert analysis.incomplete == []

    actual =
      (Enum.map(analysis.findings, &row(&1, false)) ++
         Enum.map(analysis.excluded, &row(&1, true)))
      |> Enum.filter(fn {id, _, _, _} -> sid == nil or id == sid end)
      |> Enum.sort()

    wanted =
      expected
      |> Enum.map(fn row ->
        {row["sid"], row["id"], row["severity"], row["status"] == "excluded"}
      end)
      |> Enum.sort()

    assert actual == wanted
  end

  defp row(finding, excluded) do
    {finding.threat_id, finding.element_id, finding.severity, excluded}
  end
end
