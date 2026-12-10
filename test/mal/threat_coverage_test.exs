defmodule MAL.ThreatCoverageTest do
  use ExUnit.Case, async: true

  alias MAL.Threat
  alias MAL.Threat.Expr
  alias MAL.Threat.Report
  alias MAL.ThreatModel
  alias MAL.ThreatModel.Access
  alias MAL.ThreatModel.Schema

  test "json load reports missing and unknown structure" do
    assert {:error, [%{construct: "syntax"}]} = ThreatModel.load_string("[")

    assert {:error, [%{message: "threat model JSON must be an object"}]} =
             ThreatModel.load_string("[]")

    assert {:error, [%{message: "name property missing for threat model"}]} =
             ThreatModel.load_string("{}")

    assert {:error, [%{message: "threat model name must be a string"}]} =
             ThreatModel.load_string(~s({"name": 1}))

    assert {:error, [%{message: "unknown threat model field extra"}]} =
             ThreatModel.load_string(~s({"name": "m", "extra": 1}))

    assert {:error, [%{message: "name property missing in boundary"}]} =
             ThreatModel.load_string(~s({"name": "m", "boundaries": [{}]}))

    assert {:error, [%{message: "name property missing in data"}]} =
             ThreatModel.load_string(~s({"name": "m", "data": [{}]}))

    assert {:error, [%{message: "Unknown element class: Dataflow"}]} =
             ThreatModel.load_string(
               ~s({"name": "m", "elements": [{"__class__": "Dataflow", "name": "F"}]})
             )

    assert {:error, [%{message: "Unknown element class: Boundary"}]} =
             ThreatModel.load_string(
               ~s({"name": "m", "elements": [{"__class__": "Boundary", "name": "B"}]})
             )

    assert {:error, [%{message: "name property missing in element 0"}]} =
             ThreatModel.load_string(~s({"name": "m", "elements": [{"__class__": "Server"}]}))

    assert {:error, [%{message: "name property missing in dataflow 0"}]} =
             ThreatModel.load_string(~s({"name": "m", "flows": [{}]}))

    assert {:error, [%{message: "dataflow F is missing source property"}]} =
             ThreatModel.load_string(~s({"name": "m", "flows": [{"name": "F"}]}))

    assert {:error, [%{message: "dataflow F is missing sink property"}]} =
             ThreatModel.load_string(~s({"name": "m", "flows": [{"name": "F", "source": "Web"}]}))
  end

  test "constructors reject a missing name, a bad parent, and a bad assumption" do
    assert %{errors: [%{message: "threat model name is required"}]} = ThreatModel.new([])

    model = ThreatModel.new(name: "demo") |> ThreatModel.server("Web", in_boundary: nil)
    assert model.errors == []

    model =
      ThreatModel.new(name: "demo")
      |> ThreatModel.server("Web", assumptions: [:nope], overrides: [:nope])

    assert Enum.any?(model.errors, &(&1.message =~ "assumption"))
    assert Enum.any?(model.errors, &(&1.message =~ "override"))

    assert {:error, errors} =
             ThreatModel.parents(ThreatModel.new(name: "demo") |> ThreatModel.server("Web"), 1)

    assert hd(errors).message =~ "boundary"
  end

  test "attribute reads, comparisons, and failed calls are judged" do
    model =
      ThreatModel.new(name: "demo")
      |> ThreatModel.boundary("Edge")
      |> ThreatModel.actor("User", in_boundary: "Edge", source_files: ["app.py"])
      |> ThreatModel.server("Web", in_boundary: "Edge")
      |> ThreatModel.datastore("DB")
      |> ThreatModel.data("Secret",
        classification: "SECRET",
        is_credentials: true,
        credentials_life: "HARDCODED"
      )
      |> ThreatModel.flow("Request", "User", "Web", data: ["Secret"], protocol: "HTTP")
      |> ThreatModel.req_reply("Web", "User", "Fetch")

    rules = [
      rule("N", [], "target.name == 'Web' or target.sourceFiles or target.levels", "Low"),
      rule("A", [], "not target.assumptions and not target.overrides", "Low"),
      rule("C", [:dataflow], "target.order < 1", "Low"),
      rule("L", [:server], "target.hasDataLeaks()", "Low"),
      rule("T", [:boundary], "target.checkTLSVersion(target.inputs)", "Low")
    ]

    {:ok, analysis} = Threat.evaluate(model, rules)

    assert Enum.map(analysis.findings, & &1.threat_id) == [
             "N",
             "A",
             "N",
             "A",
             "N",
             "A",
             "N",
             "A",
             "N",
             "A",
             "C",
             "N",
             "A",
             "C",
             "N",
             "A",
             "C"
           ]

    assert Enum.map(analysis.incomplete, & &1.sid) == ["L"]

    assert {:error, [%{construct: "limit"}]} = Threat.evaluate(model, rules, max_findings: 0)

    {:ok, ast} = Expr.parse("1 < 2")
    assert :ok = Expr.supported?(ast)
    assert {:error, message} = Expr.parse("True trailing")
    assert message =~ "string"
    assert {:error, _} = Expr.supported?({:call, {:attr, ["target"]}, "other", []})
  end

  test "diagrams color every severity and merge a response" do
    model =
      ThreatModel.new(name: "demo", merge_responses: true, is_ordered: true)
      |> ThreatModel.actor("User")
      |> ThreatModel.server("Web")
      |> ThreatModel.datastore("Database")
      |> ThreatModel.boundary("A very long boundary name")
      |> ThreatModel.req_reply("User", "Web", "Ask")

    painted =
      Enum.reduce(["Very High", "High", "Medium", "Low", "Very Low"], model, fn severity, model ->
        rules = [rule(severity, [:server], "True", severity)]
        {:ok, analysis} = Threat.evaluate(model, rules)
        analysis.model
      end)

    {:ok, diagram} = ThreatModel.to_dfd_mermaid(painted, colormap: true, merge_responses: true)
    assert diagram =~ "veryHigh"
    assert diagram =~ "medium"
    assert diagram =~ "veryLow"
    assert diagram =~ "A very long"

    {:ok, sequence} = ThreatModel.to_sequence_mermaid(painted)
    assert sequence =~ "database"
    assert sequence =~ "-->>"
  end

  test "report helpers describe an element and reject anything else" do
    model = ThreatModel.new(name: "demo") |> ThreatModel.server("Web")
    {:ok, model} = ThreatModel.validate(model)
    web = Enum.find(model.nodes, &(&1.name == "Web"))

    assert Report.escape(nil) == ""
    assert Report.escape("<web>") == "&lt;web&gt;"
    assert Report.finding_count(web) == "0"
    assert Report.element_type(web) == "Server"
    assert Report.in_scope_findings(web) == []
    assert Report.finding_count(%{}) =~ "ERROR"
    assert Report.element_type(%{}) =~ "ERROR"
    assert Report.in_scope_findings(%{}) =~ "ERROR"
    assert Report.parent_name(model, 99) =~ "missing element"
    assert Schema.kind?(:server)
    refute Schema.kind?(:data)
    assert Schema.data_field?("format")
    assert Schema.data_default("format") == ""
    assert Schema.own_fields()[:server]["usesCache"] == false
    assert Schema.data_fields()["isPII"] == false
    assert {:ok, "Web"} = Access.get(model, web, "name")
    assert {:ok, levels} = Access.get(model, web, "levels")
    assert levels == MapSet.new([0])
    assert {:ok, []} = Access.get(model, web, "sourceFiles")
    assert {:ok, []} = Access.get(model, web, "assumptions")
    assert {:ok, []} = Access.get(model, web, "overrides")
    assert {:error, _} = Access.get(model, web, "noSuch")
  end

  test "encoding keeps assumptions, overrides, and duplicate policy names" do
    model =
      ThreatModel.new(name: "demo", on_duplicates: "RESTRICT", assumptions: ["stated"])
      |> ThreatModel.server("Web", overrides: [{"INP03", response: "mitigated"}])
      |> ThreatModel.data("Note", classification: "PUBLIC")

    json = ThreatModel.to_json(model)
    assert json =~ "RESTRICT"
    assert json =~ "stated"
    assert json =~ "INP03"
    assert json =~ "PUBLIC"
  end

  defp rule(id, targets, condition, severity) do
    {:ok, ast} = Expr.parse(condition)

    %MAL.Threat.Rule{
      id: id,
      targets: targets,
      severity: severity,
      condition: condition,
      ast: ast
    }
  end
end
