defmodule MAL.ReviewFixesTest do
  use ExUnit.Case, async: true

  alias MAL.Language
  alias MAL.Model
  alias MAL.Threat
  alias MAL.Threat.Eval
  alias MAL.Threat.Translate
  alias MAL.ThreatModel

  test "an element added after prepare is judged" do
    {:ok, model} =
      ThreatModel.new(name: "demo")
      |> ThreatModel.server("A")
      |> ThreatModel.prepare()

    model =
      ThreatModel.server(model, "B", controls: [sanitizes_input: false, encodes_output: false])

    {:ok, rule} =
      Threat.rule("INP03",
        target: [:server],
        severity: "High",
        condition:
          "target.controls.sanitizesInput is False and target.controls.encodesOutput is False"
      )

    {:ok, analysis} = Threat.evaluate(model, [rule])
    assert Enum.map(analysis.findings, & &1.target) == ["A", "B"]
    assert analysis.coverage.matched == 2
  end

  test "a reference must name the right kind of element" do
    actor_response =
      ThreatModel.new(name: "demo")
      |> ThreatModel.actor("User")
      |> ThreatModel.server("Web")
      |> ThreatModel.flow("Request", "User", "Web", response_to: "User")

    assert {:error, [error]} = ThreatModel.validate(actor_response)
    assert error.construct == "flow"
    assert error.element_id == 3

    nested =
      ThreatModel.new(name: "demo")
      |> ThreatModel.server("Web")
      |> ThreatModel.server("API", in_boundary: "Web")

    assert {:error, [error]} = ThreatModel.validate(nested)
    assert error.construct == "boundary"
    assert error.element_id == 2

    chained =
      ThreatModel.new(name: "demo")
      |> ThreatModel.actor("User")
      |> ThreatModel.server("Web")
      |> ThreatModel.flow("Request", "User", "Web")
      |> ThreatModel.flow("Again", "Request", "Web")

    assert {:error, errors} = ThreatModel.validate(chained)
    assert Enum.any?(errors, &(&1.construct == "flow" and &1.message =~ "source"))
  end

  test "diagrams return a prepare error and escape a quote" do
    broken = ThreatModel.new(name: "demo") |> ThreatModel.flow("Broken", "Missing", "Also")
    assert {:error, errors} = ThreatModel.to_dfd_mermaid(broken)
    assert Enum.all?(errors, &(&1.construct == "flow"))
    assert {:error, errors} = ThreatModel.to_sequence_mermaid(broken)
    assert Enum.all?(errors, &(&1.construct == "flow"))

    quoted =
      ThreatModel.new(name: "demo")
      |> ThreatModel.server("say \"hi\"\nnext #;&<>[]|")

    {:ok, diagram} = ThreatModel.to_dfd_mermaid(quoted)

    assert diagram =~
             "n1[\"say #quot;hi#quot;<br/>next #35;#59;#amp;#lt;#gt;#91;#93;#124;\"]"
  end

  test "report tables have every row directly after the separator" do
    model =
      ThreatModel.new(
        name: "demo",
        assumptions: [
          ThreatModel.assumption("No PHP", exclude: ["INP16"]),
          ThreatModel.assumption("Patched", exclude: ["INP01", "INP02"])
        ]
      )
      |> ThreatModel.actor("User")
      |> ThreatModel.server("Web")
      |> ThreatModel.datastore("DB")
      |> ThreatModel.data("Password", description: "secret", classification: "SECRET")
      |> ThreatModel.data("Comment", classification: "PUBLIC")
      |> ThreatModel.flow("Request", "User", "Web", data: ["Password"])
      |> ThreatModel.flow("Insert", "Web", "DB", data: ["Comment"])

    {:ok, analysis} = Threat.evaluate(model, [])
    lines = analysis |> Threat.report() |> String.split("\n")

    assert table(lines, "| Assumption | Excludes |") == [
             "| Assumption | Excludes |",
             "| --- | --- |",
             "| No PHP | INP16 |",
             "| Patched | INP01, INP02 |"
           ]

    assert table(lines, "| Name | From | To | Data | Protocol | Port |") == [
             "| Name | From | To | Data | Protocol | Port |",
             "| --- | --- | --- | --- | --- | --- |",
             "| Request | User | Web | Password |  | -1 |",
             "| Insert | Web | DB | Comment |  | -1 |"
           ]

    assert table(lines, "| Name | Description | Classification |") == [
             "| Name | Description | Classification |",
             "| --- | --- | --- |",
             "| Password | secret | SECRET |",
             "| Comment |  | PUBLIC |"
           ]
  end

  test "an ambiguous name is an error and an id selects one" do
    named =
      ThreatModel.new(name: "demo")
      |> ThreatModel.server("Web")
      |> ThreatModel.server("Web")
      |> ThreatModel.actor("User")
      |> ThreatModel.flow("Request", "User", "Web")

    assert {:error, [error]} = ThreatModel.validate(named)
    assert error.construct == "flow"
    assert error.message == "name Web is used by ids 1 and 2"
    assert error.element_id == 4

    chosen =
      ThreatModel.new(name: "demo")
      |> ThreatModel.server("Web")
      |> ThreatModel.server("Web")
      |> ThreatModel.actor("User")
      |> ThreatModel.flow("Request", "User", {:id, 2})

    assert {:ok, model} = ThreatModel.validate(chosen)
    flow = Enum.find(model.nodes, &(&1.name == "Request"))
    assert flow.sink_id == 2

    source =
      ~s({"name":"tm","elements":[{"__class__":"Server","name":"Web"},{"__class__":"Server","name":"Web"}],"flows":[{"name":"F","source":"Web","sink":"Web"}]})

    assert {:ok, loaded} = ThreatModel.load_string(source)
    flow = Enum.find(loaded.nodes, &(&1.kind == :dataflow))
    assert flow.source_id == 2
    assert flow.sink_id == 2
  end

  test "rules require literals, a condition, a severity, and a unique id" do
    assert {:error, [error]} = Threat.rule("X", target: [:server], severity: "High")
    assert error.message =~ "condition"

    assert {:error, [error]} =
             Threat.rule("X", target: [:nope], severity: "High", condition: "True")

    assert error.message =~ "unknown targets"

    missing = """
    defmodule MissingCondition do
      use MAL.Threat.Rules
      rule "X1", target: [:server], severity: "High"
    end
    """

    assert_raise CompileError, ~r/X1/, fn -> Code.compile_string(missing) end

    variable = """
    defmodule VariableRule do
      use MAL.Threat.Rules
      opts = [target: [:server], severity: "High", condition: "True"]
      rule "X2", opts
    end
    """

    assert_raise CompileError, ~r/X2/, fn -> Code.compile_string(variable) end

    assert {:error, [error]} =
             Threat.evaluate(ThreatModel.new(name: "demo") |> ThreatModel.server("Web"), [
               elem(Threat.fetch_rule("INP01"), 1),
               elem(
                 Threat.rule("INP01", target: [:server], severity: "High", condition: "True"),
                 1
               )
             ])

    assert error.message =~ "INP01"
    assert error.message =~ "more than once"
  end

  test "invalid model options and threatsFile are errors" do
    model = ThreatModel.new(name: "demo", on_duplicates: :raise, is_ordered: "yes")
    assert {:error, errors} = ThreatModel.validate(model)
    assert Enum.any?(errors, &(&1.message =~ "onDuplicates"))
    assert Enum.any?(errors, &(&1.message =~ "is_ordered"))

    source = ~s({"name":"tm","threatsFile":"other.json"})
    assert {:error, [error]} = ThreatModel.load_string(source)
    assert error.message =~ "threatsFile"
  end

  test "exclude is applied before the finding limit" do
    model =
      ThreatModel.new(name: "demo")
      |> ThreatModel.server("Web", controls: [sanitizes_input: false, encodes_output: false])

    {:ok, rule} =
      Threat.rule("INP03",
        target: [:server],
        severity: "High",
        condition:
          "target.controls.sanitizesInput is False and target.controls.encodesOutput is False"
      )

    assert {:error, [error]} = Threat.evaluate(model, [rule], max_findings: 0)
    assert error.element_id == 1
    assert error.sid == "INP03"

    assert {:ok, analysis} = Threat.evaluate(model, [rule], max_findings: 0, exclude: ["INP03"])
    assert analysis.findings == []
    assert analysis.coverage.excluded == 1
  end

  test "a duplicate override names the threat id" do
    model =
      ThreatModel.new(name: "demo")
      |> ThreatModel.server("Web",
        overrides: [ThreatModel.override("INP03", []), ThreatModel.override("INP03", [])]
      )

    assert {:error, [error]} = ThreatModel.prepare(model)
    assert error.message == "Finding INP03 have more than one override in Web"

    unknown = ThreatModel.new(name: "demo") |> ThreatModel.server("Web", no_such: true)
    assert hd(unknown.errors).element_id == 1
  end

  test "a different enum is incomplete and 0.0 is false" do
    model = ThreatModel.new(name: "demo") |> ThreatModel.server("Web")

    {:ok, rule} =
      Threat.rule("CMP",
        target: [:server],
        severity: "Low",
        condition: "target.maxClassification < target.minTLSVersion"
      )

    {:ok, analysis} = Threat.evaluate(model, [rule])
    assert analysis.findings == []
    assert hd(analysis.incomplete).message =~ "cannot compare"

    {:ok, zero} =
      Threat.rule("Z", target: [:server], severity: "Low", condition: "target.inScope is True")

    {:ok, prepared} = ThreatModel.prepare(model)
    server = Enum.find(prepared.nodes, &(&1.kind == :server))
    assert {:ok, false} = Eval.apply_rule(prepared, server, %{zero | ast: {:int, 0.0}})
  end

  test "yaml errors, size limits, and a diamond include" do
    assert {:error, [error]} = Model.load_string("a: [1, 2\n", :yaml)
    assert error.construct == "syntax"
    assert error.message =~ "line 1"

    expanded = """
    a: &a [1, 2, 3, 4, 5, 6, 7, 8]
    b: *a
    c: *a
    d: *a
    """

    assert {:error, [error]} = Model.load_string(expanded, :yaml, max_nodes: 10)
    assert error.construct == "limit"

    path = Path.join(System.tmp_dir!(), "mal-bytes-#{System.unique_integer([:positive])}.json")

    File.write!(
      path,
      ~s({"metadata":{"langID":"d","langVersion":"1.0.0","name":"D"},"assets":{},"attackers":{}})
    )

    assert {:error, [error]} = Model.load(path, max_bytes: 3)
    assert error.construct == "limit"
    File.rm!(path)

    tm = Path.join(System.tmp_dir!(), "mal-tm-#{System.unique_integer([:positive])}.json")
    File.write!(tm, ~s({"name":"tm"}))
    assert {:error, [error]} = ThreatModel.load(tm, max_bytes: 3)
    assert error.construct == "limit"
    File.rm!(tm)

    dir = Path.join(System.tmp_dir!(), "mal-diamond-#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    File.write!(Path.join(dir, "d.mal"), "category C { asset Shared { | s } }\n")
    File.write!(Path.join(dir, "b.mal"), "include \"d.mal\"\n")
    File.write!(Path.join(dir, "c.mal"), "include \"d.mal\"\n")

    File.write!(Path.join(dir, "main.mal"), """
    #id: "x"
    #version: "1.0.0"
    include "b.mal"
    include "c.mal"
    """)

    assert {:ok, language} = Language.load(Path.join(dir, "main.mal"))
    assert {:ok, _asset} = Language.fetch_asset(language, "Shared")
    File.rm_rf!(dir)
  end

  test "the translated catalog matches the checked-in file" do
    {:ok, rules, []} = Translate.from_file("test/fixtures/upstream/pytm/threats.json")
    assert Translate.dump(rules) == File.read!("lib/mal/threat/catalog.ex")
  end

  test "every grouped guide is an ExDoc extra" do
    docs = MAL.MixProject.project()[:docs]

    extras =
      Enum.map(docs[:extras], fn
        {path, _opts} -> path
        path -> path
      end)

    grouped = docs[:groups_for_extras] |> Enum.flat_map(fn {_title, files} -> files end)
    assert Enum.all?(grouped, &(&1 in extras))
    assert :"Our MAL in Detail" in Keyword.keys(docs[:groups_for_extras])
  end

  test "duplicate rule modules are named" do
    n = System.unique_integer([:positive])

    code = """
    defmodule Left#{n} do
      use MAL.Threat.Rules
      rule "INP01", target: [:server], severity: "High", condition: "True"
    end

    defmodule Right#{n} do
      use MAL.Threat.Rules
      rule "INP01", target: [:server], severity: "Low", condition: "False"
    end
    """

    [{left, _}, {right, _}] = Code.compile_string(code)
    model = ThreatModel.new(name: "demo") |> ThreatModel.server("Web")
    assert {:error, [error]} = Threat.evaluate(model, left.rules() ++ right.rules())
    assert error.message =~ "Left#{n}"
    assert error.message =~ "Right#{n}"
  end

  # The lines from the header up to the first line that is not a table row.
  defp table(lines, header) do
    lines
    |> Enum.drop_while(&(&1 != header))
    |> Enum.take_while(&String.starts_with?(&1, "|"))
  end
end
