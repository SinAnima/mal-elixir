defmodule MAL.CoverageBehaviorTest do
  use ExUnit.Case, async: true

  alias MAL.Language
  alias MAL.Threat
  alias MAL.Threat.Eval
  alias MAL.ThreatModel
  alias MAL.ThreatModel.Access
  alias MAL.ThreatModel.Schema
  alias Mix.Mal.Threat.CLI
  alias Mix.Tasks.Mal.Threat.Dfd
  alias Mix.Tasks.Mal.Threat.Seq

  test "attribute reads return the prepared ends, data, and controls" do
    {:ok, model} =
      ThreatModel.new(name: "demo")
      |> ThreatModel.boundary("Internet")
      |> ThreatModel.actor("User", in_boundary: "Internet")
      |> ThreatModel.server("Web")
      |> ThreatModel.data("Password",
        description: "secret",
        classification: "SECRET",
        is_stored: true,
        is_dest_encrypted_at_rest: true,
        is_source_encrypted_at_rest: false,
        lifetime: "LONG"
      )
      |> ThreatModel.req_reply("User", "Web", "Fetch", data: ["Password"])
      |> ThreatModel.prepare()

    user = find(model, "User")
    web = find(model, "Web")
    request = find(model, "Fetch")
    reply = Enum.find(model.nodes, & &1.is_response)
    password = hd(model.data)

    assert {:ok, true} = Access.get(model, reply, "isResponse")
    assert {:ok, boundary} = Access.get(model, user, "inBoundary")
    assert boundary.name == "Internet"
    assert {:ok, [output]} = Access.get(model, user, "outputs")
    assert output.name == "Fetch"
    assert {:ok, response} = Access.get(model, request, "response")
    assert response.is_response
    assert {:ok, ^request} = Access.get(model, reply, "responseTo")
    assert {:ok, false} = Access.get(model, web, "sanitizesInput")
    assert {:ok, "Password"} = Access.get(model, password, "name")
    assert {:ok, "secret"} = Access.get(model, password, "description")

    assert {:ok, {:enum, "Classification", "SECRET"}} =
             Access.get(model, password, "classification")

    assert {:ok, true} = Access.get(model, password, "isStored")
    assert {:ok, false} = Access.get(model, password, "isDestEncryptedAtRest")
    assert {:ok, false} = Access.get(model, password, "isSourceEncryptedAtRest")
    assert {:ok, {:enum, "Lifetime", "LONG"}} = Access.get(model, password, "lifetime")
    assert {:error, "unknown attribute nope on Data"} = Access.get(model, password, "nope")
    assert {:error, "unknown attribute missing"} = Access.get(model, %{"a" => 1}, "missing")
    assert {:error, "unknown attribute name"} = Access.get(model, "text", "name")

    stale = %{user | in_boundary: 99}
    assert {:error, "missing inBoundary 99"} = Access.get(model, stale, "inBoundary")
    unresolved = %{user | in_boundary: {:ref, "Gone"}}
    assert {:error, "unresolved inBoundary Gone"} = Access.get(model, unresolved, "inBoundary")

    broken = %{request | output_ids: [404]}
    assert {:error, "missing outputs 404"} = Access.get(model, broken, "outputs")
  end

  test "constructors reject bad options and keep an explicit flow order" do
    bad_levels = ThreatModel.new(name: "demo") |> ThreatModel.server("Web", levels: "no")
    assert hd(bad_levels.errors).message =~ "levels"

    negative = ThreatModel.new(name: "demo") |> ThreatModel.server("Web", levels: [-1])
    assert hd(negative.errors).message =~ "non-negative"

    files = ThreatModel.new(name: "demo") |> ThreatModel.server("Web", source_files: [1])
    assert hd(files.errors).message =~ "sourceFiles"

    text =
      ThreatModel.new(name: "demo") |> ThreatModel.server("Web", assumptions: ["stated"])

    assert hd(text.errors).message =~ "assumption structs"

    named =
      ThreatModel.new(name: "demo")
      |> ThreatModel.server("Web", assumptions: [{"Named", [exclude: ["INP01"]]}])

    assert hd(named.nodes).assumptions |> hd() |> Map.get(:exclude) == ["INP01"]

    set =
      ThreatModel.new(name: "demo")
      |> ThreatModel.server("Web", levels: MapSet.new([2, 0]))

    assert hd(set.nodes).levels == MapSet.new([0, 2])

    one = ThreatModel.new(name: "demo") |> ThreatModel.server("Web", levels: 1)
    assert hd(one.nodes).levels == MapSet.new([1])

    {:ok, exported} = ThreatModel.prepare(one)

    assert Jason.decode!(ThreatModel.to_json(exported))["elements"] |> hd() |> Map.get("levels") ==
             [1]

    classified =
      ThreatModel.new(name: "demo") |> ThreatModel.server("Web", max_classification: "NOPE")

    assert hd(classified.errors).message =~ "unknown Classification"

    port = ThreatModel.new(name: "demo") |> ThreatModel.server("Web", port: "x")
    assert hd(port.errors).message =~ "invalid value for port"

    bad_control =
      ThreatModel.new(name: "demo")
      |> ThreatModel.server("Web", controls: [sanitizes_input: "yes"])

    assert hd(bad_control.errors).message =~ "invalid value for control"

    open =
      ThreatModel.new(name: "demo")
      |> ThreatModel.actor("User")
      |> ThreatModel.server("Web")
      |> ThreatModel.flow("Request", "User", "Web", response_to: nil, data: "Password")

    assert {:error, [error]} = ThreatModel.validate(open)
    assert error.message =~ "missing data Password"

    control =
      ThreatModel.new(name: "demo") |> ThreatModel.server("Web", controls: %{"nope" => true})

    assert hd(control.errors).message =~ "unknown control"

    typed =
      ThreatModel.new(name: "demo") |> ThreatModel.server("Web", sanitizes_input: "yes")

    assert hd(typed.errors).message =~ "invalid value for control"

    data = ThreatModel.new(name: "demo") |> ThreatModel.data("Note", is_pii: "yes")
    assert hd(data.errors).message =~ "invalid value for isPII"

    unknown = ThreatModel.new(name: "demo") |> ThreatModel.data("Note", nope: 1)
    assert hd(unknown.errors).message =~ "unknown field nope"

    enum =
      ThreatModel.new(name: "demo") |> ThreatModel.data("Note", classification: "NOPE")

    assert hd(enum.errors).message =~ "unknown Classification"

    model =
      ThreatModel.new(name: "demo", is_ordered: true)
      |> ThreatModel.actor("User")
      |> ThreatModel.server("Web")
      |> ThreatModel.flow("Request", "User", "Web", order: 4)
      |> ThreatModel.flow("Later", "User", "Web")

    {:ok, prepared} = ThreatModel.prepare(model)
    assert find(prepared, "Request").order == 4

    restricted = ThreatModel.new(name: "demo", on_duplicates: :restrict, ordered: true)
    assert restricted.on_duplicates == :restrict
    assert restricted.is_ordered
  end

  test "a reply uses resolved ends, and a missing request is an error" do
    {:ok, model} =
      ThreatModel.new(name: "demo")
      |> ThreatModel.actor("User")
      |> ThreatModel.server("Web")
      |> ThreatModel.flow("Request", "User", "Web")
      |> ThreatModel.validate()

    replied = ThreatModel.reply(model, "Request")
    assert hd(replied.nodes).name == "Reply to Request"

    missing = ThreatModel.reply(model, "Nope")
    assert hd(missing.errors).message == "no flow named Nope"
  end

  test "duplicate data names follow the model's name policy" do
    strict =
      ThreatModel.new(name: "demo")
      |> ThreatModel.actor("User")
      |> ThreatModel.server("Web")
      |> ThreatModel.data("Password")
      |> ThreatModel.data("Password")
      |> ThreatModel.flow("Request", "User", "Web", data: ["Password"])

    assert {:error, [error]} = ThreatModel.validate(strict)
    assert error.message =~ "name Password is used by ids"

    source = """
    {"name":"tm","data":[{"name":"Password","classification":"PUBLIC"},{"name":"Password","classification":"SECRET"}],
    "elements":[{"__class__":"Actor","name":"User"},{"__class__":"Server","name":"Web"}],
    "flows":[{"name":"Request","source":"User","sink":"Web","data":["Password"]}]}
    """

    {:ok, loaded} = ThreatModel.load_string(source)
    flow = find(loaded, "Request")
    data = Enum.find(loaded.data, &(&1.id == hd(flow.data_ids)))
    assert data.classification == {:enum, "Classification", "SECRET"}

    flows = Enum.map(1..10_001, fn i -> %{"name" => "F#{i}"} end)

    assert {:error, [error]} =
             ThreatModel.load_string(Jason.encode!(%{name: "tm", flows: flows}))

    assert error.message =~ "flows limit"
  end

  test "ignored duplicates are not drawn, and a boundary cycle is reported by parents" do
    model =
      ThreatModel.new(name: "demo", on_duplicates: :ignore, ignore_unused: true)
      |> ThreatModel.boundary("Outer")
      |> ThreatModel.boundary("Inner", in_boundary: "Outer")
      |> ThreatModel.actor("User", in_boundary: "Inner")
      |> ThreatModel.server("Web")
      |> ThreatModel.flow("One", "User", "Web")
      |> ThreatModel.flow("Two", "User", "Web")
      |> ThreatModel.flow("Three", "User", "Web")

    {:ok, prepared} = ThreatModel.prepare(model)

    drawn =
      prepared.nodes
      |> Enum.filter(&(&1.kind == :dataflow and &1.is_drawn))
      |> Enum.map(& &1.name)

    assert Enum.sort(drawn) == ["Three", "Two"]
    assert find(prepared, "Outer").id in prepared.active_ids

    cycle =
      ThreatModel.new(name: "demo")
      |> ThreatModel.boundary("Outer")
      |> ThreatModel.boundary("Inner", in_boundary: "Outer")

    {:ok, cycle} = ThreatModel.validate(cycle)
    outer = find(cycle, "Outer")
    inner = find(cycle, "Inner")
    cycled = ThreatModel.Store.put_node(cycle, %{outer | in_boundary: inner.id})
    assert {:error, [error]} = ThreatModel.parents(cycled, outer.id)
    assert error.message =~ "Cyclic trust boundary hierarchy"
    assert ThreatModel.fetch(cycle, 99) == :error
  end

  test "diagrams style each severity and wrap a long label" do
    model =
      ThreatModel.new(name: "demo")
      |> ThreatModel.boundary("Outer")
      |> ThreatModel.boundary("Inner", in_boundary: "Outer")
      |> ThreatModel.server("High")
      |> ThreatModel.server("Medium")
      |> ThreatModel.server("Low")
      |> ThreatModel.server("Very Low")
      |> ThreatModel.server(String.duplicate("x", 18) <> " tail")
      |> ThreatModel.server(String.duplicate("y", 20))
      |> ThreatModel.server(String.duplicate("z", 18) <> "  ")

    rules =
      Enum.map(["High", "Medium", "Low", "Very Low"], fn name ->
        {:ok, rule} =
          Threat.rule(name,
            target: [:server],
            severity: name,
            condition: "target.name == '#{name}'"
          )

        rule
      end)

    {:ok, analysis} = Threat.evaluate(model, rules)
    {:ok, diagram} = ThreatModel.to_dfd_mermaid(analysis.model, colormap: true)
    assert diagram =~ ":::high"
    assert diagram =~ ":::medium"
    assert diagram =~ ":::low"
    assert diagram =~ ":::veryLow"
    assert diagram =~ String.duplicate("x", 18) <> "<br/>tail"
    assert diagram =~ String.duplicate("y", 18) <> "<br/>yy"
    assert diagram =~ String.duplicate("z", 18)
    refute diagram =~ "z<br/>"
    assert length(String.split(diagram, "subgraph b2")) == 2
  end

  test "evaluation reports calls, comparisons, and deprecated rules" do
    model =
      ThreatModel.new(name: "demo")
      |> ThreatModel.actor("User")
      |> ThreatModel.server("Web")
      |> ThreatModel.flow("Request", "User", "Web")

    assert incomplete(model, "target.name.hasDataLeaks()") =~ "hasDataLeaks requires a data flow"

    assert incomplete(model, "target.name.checkTLSVersion(target.inputs)") =~
             "checkTLSVersion requires an element"

    assert incomplete(model, "target.name < target.protocol") =~ "cannot compare values"
    assert incomplete(model, "(target.noSuch, 1)") =~ "unknown attribute"
    assert incomplete(model, "any ( missing for x in target.inputs )") =~ "unknown name"
    assert incomplete(model, "Classification.NOPE < Classification.PUBLIC") =~ "cannot compare"

    {:ok, deprecated} = Threat.fetch_rule("AC22")
    {:ok, skipped} = Threat.evaluate(model, [deprecated])
    {:ok, included} = Threat.evaluate(model, [deprecated], include_deprecated: true)
    assert skipped.coverage.evaluated == 0
    assert included.coverage.evaluated == 1

    {:ok, plain} = Threat.rule("Z", target: :server, severity: "Low", condition: "True")
    assert plain.targets == [:server]
    assert {:error, [error]} = Threat.rule("Z", target: [:server], severity: "Low", condition: 1)
    assert error.message =~ "must be a string"

    assert {:error, [error]} =
             Threat.rule("Z", target: [:server], severity: "Low", condition: "???")

    assert error.message =~ "Z"

    {:ok, call} = Threat.rule("Z", target: [:server], severity: "Low", condition: "True")
    {:ok, prepared} = ThreatModel.prepare(model)
    server = find(prepared, "Web")

    assert {:error, "unsupported call other/0"} =
             Eval.apply_rule(prepared, server, %{
               call
               | ast: {:call, {:attr, ["target"]}, "other", []}
             })

    assert Threat.severity_rank(:nope) == 0
    assert Threat.describe("Nope") =~ "Unknown element class"
    assert Threat.describe(:server) =~ "Server"
    assert Schema.parents(:server) == [:element, :asset]
    assert Schema.field?(:server, "usesCache")
    refute Schema.field?(:server, "nope")
    assert {:ok, {:enum, "Action", "IGNORE"}} = Schema.cast_enum("Action", "IGNORE")
  end

  test "the task helpers raise on a bad path, a bad level, and a broken diagram" do
    assert_raise Mix.Error, ~r/expected a class/, fn -> CLI.argument([], "a class") end
    assert_raise Mix.Error, ~r/non-negative/, fn -> CLI.levels(levels: "x") end

    dir = Path.join(System.tmp_dir!(), "mal-cov-#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    on_exit(fn -> File.rm_rf!(dir) end)
    path = Path.join(dir, "model.json")
    File.write!(path, ~s({"name":"tm","threatsFile":"other.json"}))
    assert_raise Mix.Error, ~r/threatsFile/, fn -> CLI.load(path) end

    model =
      ThreatModel.new(
        name: "demo",
        assumptions: [ThreatModel.assumption("No PHP", exclude: ["X"])]
      )
      |> ThreatModel.server("Web")

    {:ok, rule} = Threat.rule("X", target: [:server], severity: "Low", condition: "True")
    {:ok, analysis} = Threat.evaluate(model, [rule])
    assert CLI.analysis_json(analysis) =~ "No PHP"

    duplicate =
      ThreatModel.new(name: "demo")
      |> ThreatModel.server("Web",
        overrides: [ThreatModel.override("INP03", []), ThreatModel.override("INP03", [])]
      )

    assert_raise Mix.Error, ~r/INP03/, fn -> CLI.evaluate(duplicate, []) end

    File.write!(path, ~s({"name":"ok"}))
    assert {:ok, _loaded} = ThreatModel.load(path)

    File.write!(path, """
    {"name":"tm","onDuplicates":"RESTRICT",
     "elements":[{"__class__":"Actor","name":"User"},{"__class__":"Server","name":"Web","overrides":[{"threat_id":"INP03","response":"mitigated"}]}],
     "flows":[{"name":"One","source":"User","sink":"Web"},{"name":"Two","source":"User","sink":"Web"}]}
    """)

    assert_raise Mix.Error, ~r/Duplicate Dataflow/, fn -> Seq.run([path]) end
    assert_raise Mix.Error, ~r/Duplicate Dataflow/, fn -> Dfd.run([path]) end
  end

  test "declaration syntax accepts each cardinality and rejects a non-name" do
    n = System.unique_integer([:positive])

    code = """
    defmodule Card#{n} do
      use MAL.Language
      define id: "demo", version: "1.0.0"
      category "C" do
        asset "A" do
          step "s", :or
        end
        asset "B" do
          step "t", :or
        end
      end
      association "One", {"A", "a", "*"}, {"B", "b", 1}
      association "Two", {"A", "c", {0, :star}}, {"B", "d", {0, nil}}
    end
    """

    [{mod, _}] = Code.compile_string(code)
    [one, two] = Language.associations(mod.language())
    assert {one.left.cardinality.min, one.left.cardinality.max} == {0, nil}
    assert {one.right.cardinality.min, one.right.cardinality.max} == {1, 1}
    assert two.left.cardinality.max == nil
    assert two.right.cardinality.max == nil

    assert_raise CompileError, ~r/binaries or atoms/, fn ->
      Code.compile_string("""
      defmodule BadName#{n} do
        use MAL.Language
        category "C" do
          asset 1 do
          end
        end
      end
      """)
    end

    assert_raise CompileError, ~r/binary or an atom/, fn ->
      Code.compile_string("""
      defmodule BadReach#{n} do
        use MAL.Language
        category "C" do
          asset "A" do
            step "s", :or do
              reaches 1
            end
          end
        end
      end
      """)
    end

    [{tm, _}] =
      Code.compile_string("""
      defmodule Arch#{n} do
        use MAL.ThreatModel
        model "demo"
        actor "User"
        data "Note"
        flow "Loop", "User", "User", data: ["Note"]
      end
      """)

    assert tm.model().name == "demo"
    assert Enum.map(tm.model().data, & &1.name) == ["Note"]

    assert_raise CompileError, ~r/missing flow/, fn ->
      Code.compile_string("""
      defmodule Broken#{n} do
        use MAL.ThreatModel
        model "demo"
        flow "Broken", "Missing", "Also"
      end
      """)
    end

    assert_raise CompileError, ~r/more than once/, fn ->
      Code.compile_string("""
      defmodule DupRules#{n} do
        use MAL.Threat.Rules
        rule "X", target: [:server], severity: "Low", condition: "True"
        rule "X", target: [:server], severity: "High", condition: "False"
      end
      """)
    end
  end

  defp find(model, name), do: Enum.find(model.nodes, &(&1.name == name))

  defp incomplete(model, condition) do
    {:ok, rule} = Threat.rule("C", target: [:server], severity: "Low", condition: condition)
    {:ok, analysis} = Threat.evaluate(model, [rule])
    hd(analysis.incomplete).message
  end
end
