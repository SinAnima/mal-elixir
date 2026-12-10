defmodule MAL.ThreatModelTest do
  use ExUnit.Case, async: true

  alias MAL.Threat
  alias MAL.Threat.Expr
  alias MAL.Threat.Rule
  alias MAL.ThreatModel
  alias MAL.ThreatModel.Data
  alias MAL.ThreatModel.Schema

  test "every v1.4.1 condition is in the checked-in catalog" do
    rules = Threat.rules()
    assert length(rules) == 114
    assert length(Enum.reject(rules, &is_binary(&1.deprecated))) == 113
    assert Enum.all?(rules, &(Expr.supported?(&1.ast) == :ok))
    assert {:error, message} = Expr.supported?({:call, {:attr, ["target"]}, "oneOf", []})
    assert message =~ "oneOf"
  end

  test "DS05 has no likelihood and AC22 is deprecated" do
    {:ok, ds05} = Threat.fetch_rule("DS05")
    assert ds05.likelihood == nil
    {:ok, ac22} = Threat.fetch_rule("AC22")
    assert is_binary(ac22.deprecated)
  end

  test "req_reply links the reply to the request" do
    model =
      ThreatModel.new(name: "demo")
      |> ThreatModel.process("Client")
      |> ThreatModel.server("API")
      |> ThreatModel.req_reply("Client", "API", "Fetch data", reply_name: "Custom Reply")

    {:ok, model} = ThreatModel.validate(model)
    request = Enum.find(model.nodes, &(&1.name == "Fetch data"))
    reply = Enum.find(model.nodes, &(&1.name == "Custom Reply"))
    assert request.source_id != request.sink_id
    assert reply.source_id == request.sink_id
    assert reply.sink_id == request.source_id
    assert reply.response_to_id == request.id
    assert request.response_id == reply.id
    assert reply.is_response
    refute request.is_response
  end

  test "reply uses the default name and custom fields" do
    model =
      ThreatModel.new(name: "demo")
      |> ThreatModel.process("Client")
      |> ThreatModel.server("API")
      |> ThreatModel.flow("Sync", "Client", "API")
      |> ThreatModel.reply("Sync", name: "Sync Response", protocol: "HTTPS", note: "Cached")

    reply = hd(model.nodes)
    request = Enum.find(model.nodes, &(&1.name == "Sync"))
    assert reply.name == "Sync Response"
    assert reply.attrs["protocol"] == "HTTPS"
    assert reply.attrs["note"] == "Cached"
    assert reply.response_to_id == request.id
    assert request.response_id == reply.id
    assert reply.is_response
  end

  test "a boundary cycle is an error and a repeated name is not" do
    cycle =
      ThreatModel.new(name: "demo")
      |> ThreatModel.boundary("Outer")
      |> ThreatModel.boundary("Inner", in_boundary: "Outer")
      |> ThreatModel.boundary("Child", in_boundary: "Inner")

    {:ok, cycle} = ThreatModel.validate(cycle)
    outer = Enum.find(cycle.nodes, &(&1.name == "Outer"))
    inner = Enum.find(cycle.nodes, &(&1.name == "Inner"))
    cycled = ThreatModel.Store.put_node(cycle, %{outer | in_boundary: inner.id})
    assert {:error, [error]} = ThreatModel.prepare(cycled)
    assert error.construct == "boundary"
    assert error.message =~ "Cyclic trust boundary hierarchy"

    repeated =
      ThreatModel.new(name: "demo")
      |> ThreatModel.boundary("Network")
      |> ThreatModel.boundary("Network", in_boundary: 1)
      |> ThreatModel.boundary("Network", in_boundary: 2)

    {:ok, repeated} = ThreatModel.validate(repeated)
    child = List.last(repeated.nodes)
    {:ok, parents} = ThreatModel.parents(repeated, child.id)
    assert length(parents) == 2
    assert Enum.map(parents, & &1.id) == [2, 1]
  end

  test "an assumption excludes INP16 and an override forces a false condition" do
    assumption = ThreatModel.assumption("This webserver does not use PHP", exclude: ["INP16"])

    model =
      ThreatModel.new(name: "demo")
      |> ThreatModel.server("Web",
        assumptions: [assumption],
        overrides: [ThreatModel.override("X1", response: "mitigated", cvss: "1.2")]
      )

    rules = [
      rule("INP16", [:server], "target.controls.validatesInput is False", "High"),
      rule("X1", [:server], "False", "Low", description: "kept")
    ]

    {:ok, analysis} = Threat.evaluate(model, rules)
    assert Enum.map(analysis.findings, & &1.threat_id) == ["X1"]
    assert hd(analysis.findings).response == "mitigated"
    assert hd(analysis.findings).cvss == "1.2"
    assert hd(analysis.findings).description == "kept"
    assert Enum.map(analysis.excluded, & &1.threat_id) == ["INP16"]
    assert hd(analysis.excluded).assumption.name =~ "PHP"
  end

  test "a global exclude drops the sid and an out of scope element has no findings" do
    model =
      ThreatModel.new(name: "demo", assumptions: ["Model assumes standard auth."])
      |> ThreatModel.server("Hidden", in_scope: false)
      |> ThreatModel.server("Shown")

    rules = [rule("INP03", [:server], "True", "High")]
    {:ok, analysis} = Threat.evaluate(model, rules, exclude: ["INP03"])
    assert analysis.findings == []
    assert analysis.excluded == []
    assert hd(analysis.model.assumptions).name == "Model assumes standard auth."

    {:ok, analysis} = Threat.evaluate(model, rules)
    assert Enum.map(analysis.findings, &{&1.target, &1.id}) == [{"Shown", "1"}]
  end

  test "resolve visits elements in declaration order whether or not the out of scope element is first" do
    rules = [
      rule("Server", [:server], "True", "High"),
      rule("Dataflow", [:dataflow], "True", "")
    ]

    first =
      ThreatModel.new(name: "demo")
      |> ThreatModel.boundary("Internet")
      |> ThreatModel.actor("User", in_boundary: "Internet", in_scope: false)
      |> ThreatModel.server("Web")
      |> ThreatModel.flow("Request", "User", "Web")

    last =
      ThreatModel.new(name: "demo")
      |> ThreatModel.boundary("Internet")
      |> ThreatModel.server("Web")
      |> ThreatModel.flow("Request", "User", "Web")
      |> ThreatModel.actor("User", in_boundary: "Internet", in_scope: false)

    {:ok, early} = Threat.evaluate(first, rules)
    {:ok, late} = Threat.evaluate(last, rules)
    assert Enum.map(early.findings, & &1.threat_id) == ["Server", "Dataflow"]
    assert Enum.map(late.findings, & &1.threat_id) == ["Server", "Dataflow"]
  end

  test "hasDataLeaks is true when classification exceeds an endpoint" do
    model =
      ThreatModel.new(name: "demo")
      |> ThreatModel.server("Source", max_classification: "PUBLIC")
      |> ThreatModel.datastore("Sink", max_classification: "PUBLIC")
      |> ThreatModel.data("Secret", classification: "SECRET")
      |> ThreatModel.flow("Copy", "Source", "Sink", data: ["Secret"])

    rules = [rule("LEAK", [:dataflow], "target.hasDataLeaks()", "High")]
    {:ok, analysis} = Threat.evaluate(model, rules)
    assert Enum.map(analysis.findings, & &1.threat_id) == ["LEAK"]
    assert analysis.incomplete == []
  end

  test "a missing flow end is a flow error and an unknown field is not dropped" do
    model = ThreatModel.new(name: "demo") |> ThreatModel.flow("Broken", "Missing", "Also")
    assert {:error, errors} = ThreatModel.validate(model)

    assert Enum.map(errors, &{&1.construct, &1.message}) == [
             {"flow", "missing flow Missing"},
             {"flow", "missing flow Also"}
           ]

    model = ThreatModel.new(name: "demo") |> ThreatModel.server("Web", not_a_field: true)
    assert {:error, [error]} = ThreatModel.validate(model)
    assert error.message =~ "unknown field"
  end

  test "two overrides with one sid are rejected" do
    model =
      ThreatModel.new(name: "demo")
      |> ThreatModel.server("Web",
        overrides: [
          ThreatModel.override("INP01", response: "a"),
          ThreatModel.override("INP01", response: "b")
        ]
      )

    assert {:error, [error]} = ThreatModel.prepare(model)
    assert error.message =~ "more than one override" or error.message =~ "duplicate override"
  end

  test "prepare applies each default on its own" do
    base =
      ThreatModel.new(name: "demo", is_ordered: true)
      |> ThreatModel.server("Source",
        protocol: "HTTPS",
        port: 443,
        controls: [
          is_encrypted: true,
          authenticates_destination: true,
          is_encrypted_at_rest: true
        ],
        levels: [1, 2]
      )
      |> ThreatModel.server("Sink",
        protocol: "HTTP",
        port: 80,
        levels: [2],
        controls: [is_encrypted_at_rest: false]
      )
      |> ThreatModel.data("Token", credentials_life: "LONG", is_stored: true)
      |> ThreatModel.flow("Request", "Source", "Sink",
        protocol: "SMTP",
        data: ["Token"],
        overrides: []
      )

    {:ok, model} = ThreatModel.prepare(base)
    flow = Enum.find(model.nodes, &(&1.name == "Request"))
    assert flow.order == 1
    assert flow.attrs["protocol"] == "HTTP"
    assert flow.attrs["dstPort"] == 80
    refute flow.controls["isEncrypted"]
    assert flow.controls["authenticatesDestination"]
    assert flow.levels == MapSet.new([2])
    token = hd(model.data)
    assert token.is_credentials
    assert token.credentials_life == {:enum, "Lifetime", "LONG"}
    assert token.is_dest_encrypted_at_rest == false
    assert token.is_source_encrypted_at_rest
    source = Enum.find(model.nodes, &(&1.name == "Source"))
    assert flow.id in source.output_ids

    reply =
      ThreatModel.new(name: "demo")
      |> ThreatModel.server("Source",
        protocol: "HTTPS",
        port: 443,
        controls: [is_encrypted: true]
      )
      |> ThreatModel.server("Sink")
      |> ThreatModel.flow("Reply", "Source", "Sink", is_response: true)

    {:ok, model} = ThreatModel.prepare(reply)
    flow = Enum.find(model.nodes, &(&1.name == "Reply"))
    assert flow.attrs["protocol"] == "HTTPS"
    assert flow.attrs["srcPort"] == 443
    assert flow.controls["isEncrypted"]

    none =
      ThreatModel.new(name: "demo")
      |> ThreatModel.actor("User")
      |> ThreatModel.server("Web")
      |> ThreatModel.data("Password", is_credentials: true)
      |> ThreatModel.flow("Login", "User", "Web", data: ["Password"])

    {:ok, model} = ThreatModel.prepare(none)
    assert hd(model.data).credentials_life == {:enum, "Lifetime", "UNKNOWN"}
  end

  test "duplicate flows are ignored or rejected" do
    ignored =
      ThreatModel.new(name: "demo", on_duplicates: :ignore)
      |> ThreatModel.actor("User")
      |> ThreatModel.server("Web")
      |> ThreatModel.flow("One", "User", "Web")
      |> ThreatModel.flow("Two", "User", "Web")

    {:ok, model} = ThreatModel.prepare(ignored)
    assert Enum.find(model.nodes, &(&1.name == "Two")).is_drawn

    restricted = %{ignored | on_duplicates: :restrict, prepared: false}
    assert {:error, [error]} = ThreatModel.prepare(restricted)
    assert error.construct == "duplicate"
    assert error.message =~ "Duplicate Dataflow"
  end

  test "a response with one reverse flow is linked and levels filter the diagram" do
    model =
      ThreatModel.new(name: "demo")
      |> ThreatModel.actor("User", levels: [1])
      |> ThreatModel.server("Web")
      |> ThreatModel.flow("Request", "User", "Web")
      |> ThreatModel.flow("Response", "Web", "User", is_response: true)

    {:ok, model} = ThreatModel.prepare(model)
    response = Enum.find(model.nodes, &(&1.name == "Response"))
    request = Enum.find(model.nodes, &(&1.name == "Request"))
    assert response.response_to_id == request.id
    assert request.response_id == response.id

    {:ok, diagram} = ThreatModel.to_dfd_mermaid(model, levels: [1])
    assert diagram =~ "User"
    refute diagram =~ "Web"
  end

  test "mermaid escapes a boundary label and colors severity" do
    model =
      ThreatModel.new(name: "demo")
      |> ThreatModel.boundary("Client > API")
      |> ThreatModel.server("Web", in_boundary: "Client > API")

    rules = [rule("S", [:server], "True", "High")]
    {:ok, analysis} = Threat.evaluate(model, rules)
    {:ok, diagram} = ThreatModel.to_dfd_mermaid(analysis.model, colormap: true)
    assert diagram =~ "Client #gt; API"
    assert diagram =~ ":::high"
    assert diagram =~ "classDef high"
  end

  test "sequence diagrams omit unused elements and pair a response" do
    model =
      ThreatModel.new(name: "demo", ignore_unused: true, is_ordered: true)
      |> ThreatModel.actor("User")
      |> ThreatModel.server("Web")
      |> ThreatModel.lambda("Unused")
      |> ThreatModel.flow("Request", "User", "Web")
      |> ThreatModel.flow("Response", "Web", "User", is_response: true)

    {:ok, model} = ThreatModel.prepare(model)
    {:ok, diagram} = ThreatModel.to_sequence_mermaid(model)
    assert diagram =~ "actor n"
    refute diagram =~ "Unused"
    assert diagram =~ "->>"
    assert diagram =~ "-->>"
  end

  test "the report escapes dollar signs" do
    model = ThreatModel.new(name: "escape", description: "desc") |> ThreatModel.server("Web")

    rules = [
      rule("ESC", [:server], "True", "Medium",
        description: "payload $stuff",
        details: "detail $here"
      )
    ]

    {:ok, analysis} = Threat.evaluate(model, rules)
    report = Threat.report(analysis)
    assert String.contains?(report, "payload \\$stuff")
    refute String.contains?(report, "payload $stuff")
  end

  test "json loads the pytm shape and round-trips credentials" do
    {:ok, model} = ThreatModel.load("test/fixtures/upstream/pytm/input.json")

    assert Enum.map(model.nodes, & &1.name) == [
             "Internet",
             "Server/DB",
             "User",
             "Web Server",
             "SQL Database",
             "Request",
             "Insert",
             "Select",
             "Response"
           ]

    assert hd(model.data).lifetime == {:enum, "Lifetime", "LONG"}
    assert hd(model.data).credentials_life == {:enum, "Lifetime", "NONE"}
    assert model.on_duplicates == :ignore

    source = ~s({"name":"tm","elements":[{"__class__":"NoSuch","name":"e"}]})
    assert {:error, [error]} = ThreatModel.load_string(source)
    assert error.message =~ "Unknown element class"

    classes = ~w(Agent Actor Server Datastore Process Lambda LLM ExternalEntity)

    for class <- classes do
      source = ~s({"name":"tm","elements":[{"__class__":"#{class}","name":"e"}]})
      {:ok, model} = ThreatModel.load_string(source)
      assert Schema.class_name(hd(model.nodes).kind) == class
    end

    built =
      ThreatModel.new(
        name: "my test tm",
        description: "aaa",
        is_ordered: true,
        on_duplicates: :ignore
      )
      |> ThreatModel.boundary("Internet")
      |> ThreatModel.actor("User", in_boundary: "Internet")
      |> ThreatModel.server("Web Server")
      |> ThreatModel.datastore("SQL Database", in_boundary: "Internet")
      |> ThreatModel.data("Password",
        classification: "SECRET",
        is_credentials: true,
        credentials_life: "LONG"
      )
      |> ThreatModel.flow("Insert", "Web Server", "SQL Database", data: ["Password"])

    {:ok, loaded} = built |> ThreatModel.to_json() |> ThreatModel.load_string()
    password = hd(loaded.data)
    assert password.classification == {:enum, "Classification", "SECRET"}
    assert password.credentials_life == {:enum, "Lifetime", "LONG"}
    assert password.is_credentials
  end

  test "data equality ignores credential flags" do
    left = %Data{id: 1, name: "A", classification: {:enum, "Classification", "PUBLIC"}}

    right = %Data{
      id: 2,
      name: "A",
      classification: {:enum, "Classification", "PUBLIC"},
      is_credentials: true
    }

    assert Data.equal?(left, right)
    refute Data.equal?(left, %{right | name: "B"})
  end

  test "staleness reports both directions and rejects a path outside the model directory" do
    root = Path.join(System.tmp_dir!(), "mal-stale-#{System.unique_integer([:positive])}")
    File.mkdir_p!(root)
    model_path = Path.join(root, "model.json")
    source = Path.join(root, "source.py")
    File.write!(model_path, "{}")
    File.write!(source, "# source")
    File.touch!(model_path, 1_700_000_000)
    File.touch!(source, 1_700_259_200)

    model =
      ThreatModel.new(name: "demo") |> ThreatModel.server("API", source_files: ["source.py"])

    assert {:ok, lines} = Threat.stale(model, model_path, 2)
    assert Enum.any?(lines, &(&1 =~ "This model is 3 days older than"))

    File.touch!(source, 1_700_000_000)
    File.touch!(model_path, 1_700_259_200)
    assert {:ok, lines} = Threat.stale(model, model_path, 2)
    assert Enum.any?(lines, &(&1 =~ "only 3 days newer"))

    missing =
      ThreatModel.new(name: "demo") |> ThreatModel.server("API", source_files: ["gone.py"])

    assert {:ok, lines} = Threat.stale(missing, model_path, 2)
    assert Enum.any?(lines, &(&1 =~ "warning: missing"))

    escaped =
      ThreatModel.new(name: "demo") |> ThreatModel.server("API", source_files: ["../outside.py"])

    assert {:error, [error]} = Threat.stale(escaped, model_path, 2)
    assert error.construct == "stale"
  end

  test "a guarded attribute is not read and an unguarded unknown attribute is incomplete" do
    model = ThreatModel.new(name: "demo") |> ThreatModel.server("Web")

    guarded = [
      rule("G", [:server], "target.controls.isEncrypted is True and target.noSuch is True", "Low")
    ]

    {:ok, analysis} = Threat.evaluate(model, guarded)
    assert analysis.findings == []
    assert analysis.incomplete == []

    open = [rule("G", [:server], "target.noSuch is True", "Low")]
    {:ok, analysis} = Threat.evaluate(model, open)
    assert analysis.findings == []
    assert hd(analysis.incomplete).sid == "G"
  end

  test "a process rule does not match a lambda and asset matches both" do
    model =
      ThreatModel.new(name: "demo") |> ThreatModel.lambda("Job") |> ThreatModel.process("Worker")

    process_rule = [rule("P", [:process], "True", "Low")]
    {:ok, analysis} = Threat.evaluate(model, process_rule)
    assert Enum.map(analysis.findings, & &1.target) == ["Worker"]

    asset_rule = [rule("A", [:asset], "True", "Low")]
    {:ok, analysis} = Threat.evaluate(model, asset_rule)
    assert Enum.map(analysis.findings, & &1.target) |> Enum.sort() == ["Job", "Worker"]
  end

  test "deprecated rules are skipped and the element limit is an error" do
    model = ThreatModel.new(name: "demo") |> ThreatModel.server("Web")
    {:ok, analysis} = Threat.evaluate(model, Threat.rules())
    refute Enum.any?(analysis.findings, &(&1.threat_id == "AC22"))

    assert {:error, [error]} = Threat.evaluate(model, [], max_elements: 0)
    assert error.construct == "limit"
  end

  test "the declaration DSL checks the model while the module compiles" do
    defmodule SampleTM do
      use ThreatModel

      model("comments", description: "A comment system")
      boundary("Internet")
      actor("User", in_boundary: "Internet")
      server("Web")
      process("Worker")
      datastore("DB")
      external_entity("Partner")
      lambda("Job")
      llm("Bot")
      agent("Helper")
      asset("Box")
      data("Note", classification: "PUBLIC")
      flow("Post", "User", "Web", data: ["Note"])
      req_reply("User", "Web", "Ask")
      reply("Ask")
    end

    assert SampleTM.model().name == "comments"
    assert Enum.any?(SampleTM.model().nodes, &(&1.name == "Worker"))
  end

  test "report helpers follow the pytm utility results" do
    {:ok, model} =
      ThreatModel.new(name: "demo")
      |> ThreatModel.boundary("Outer")
      |> ThreatModel.boundary("Inner", in_boundary: "Outer")
      |> ThreatModel.server("Web", in_boundary: "Inner")
      |> ThreatModel.validate()

    assert Threat.Report.parent_name(model, 2) == "Outer"
    assert Threat.Report.parent_names(model, 2) == ["Outer"]
    assert Threat.Report.parent_name(model, 1) == ""
    assert Threat.Report.parent_name(model, 3) =~ "not valid for Server"
    assert Threat.Report.element_type(Enum.find(model.nodes, &(&1.name == "Web"))) == "Server"
    assert Threat.Report.finding_count(hd(model.nodes)) == "0"
    assert Threat.Report.in_scope_findings(%{hd(model.nodes) | in_scope: false}) == []
  end

  defp rule(id, targets, condition, severity, extra \\ []) do
    {:ok, ast} = Expr.parse(condition)

    struct!(
      Rule,
      [id: id, targets: targets, severity: severity, condition: condition, ast: ast] ++ extra
    )
  end
end
