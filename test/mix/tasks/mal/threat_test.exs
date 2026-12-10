defmodule Mix.Tasks.Mal.ThreatTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureIO

  alias MAL.ThreatModel
  alias Mix.Tasks.Mal.Threat.Describe
  alias Mix.Tasks.Mal.Threat.Dfd
  alias Mix.Tasks.Mal.Threat.Elements
  alias Mix.Tasks.Mal.Threat.Json
  alias Mix.Tasks.Mal.Threat.List
  alias Mix.Tasks.Mal.Threat.Report
  alias Mix.Tasks.Mal.Threat.Rule
  alias Mix.Tasks.Mal.Threat.Seq
  alias Mix.Tasks.Mal.Threat.Stale

  setup do
    dir = Path.join(System.tmp_dir!(), "mal-threat-#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    path = Path.join(dir, "model.json")

    model =
      ThreatModel.new(name: "demo")
      |> ThreatModel.actor("User")
      |> ThreatModel.server("Web")
      |> ThreatModel.flow("Request", "User", "Web")

    File.write!(path, ThreatModel.to_json(model))
    on_exit(fn -> File.rm_rf!(dir) end)
    {:ok, path: path}
  end

  test "the report keeps the em dash when the locale is C" do
    code = "Mix.Tasks.Mal.Threat.Report.run([\"test/fixtures/upstream/pytm/input.json\"])"

    {output, 0} =
      System.cmd(
        "mix",
        ["run", "--no-compile", "--no-start", "-e", code],
        env: [{"LANG", "C"}, {"LC_ALL", "C"}, {"MIX_ENV", "test"}],
        stderr_to_stdout: true
      )

    assert output =~ <<0xE2, 0x80, 0x94>>
  end

  test "report, diagrams, and json read the model file", %{path: path} do
    report = capture_io(fn -> Report.run([path, "--exclude", "INP01"]) end)
    assert report =~ "demo"

    dfd = capture_io(fn -> Dfd.run([path]) end)
    assert dfd =~ "flowchart LR"
    refute dfd =~ "classDef"

    colored = capture_io(fn -> Dfd.run([path, "--colormap"]) end)
    assert colored =~ "classDef"

    filtered = capture_io(fn -> Dfd.run([path, "--levels", "1"]) end)
    refute filtered =~ "Web"

    seq = capture_io(fn -> Seq.run([path]) end)
    assert seq =~ "sequenceDiagram"

    json = capture_io(fn -> Json.run([path]) end)
    assert json =~ "Web"
    assert json =~ "findings"
  end

  test "list, elements, describe, and rule do not need a model" do
    list = capture_io(fn -> List.run([]) end)
    assert list =~ "INP01 -"
    refute list =~ "AC22 -"

    elements = capture_io(fn -> Elements.run([]) end)
    assert elements =~ "Server"
    assert elements =~ "Lambda"

    described = capture_io(fn -> Describe.run(["Server"]) end)
    assert described =~ "Server"

    rule = capture_io(fn -> Rule.run(["INP01"]) end)
    assert rule =~ "INP01"
    assert rule =~ "condition:"
  end

  test "stale prints the header and rejects a path outside the model directory", %{path: path} do
    header = capture_io(fn -> Stale.run([path, "--days", "1"]) end)
    assert header =~ "Checking for code 1 days older than this model."

    escaped =
      path
      |> File.read!()
      |> Jason.decode!()
      |> put_in(["elements", Access.at(0), "sourceFiles"], ["../outside.py"])

    File.write!(path, Jason.encode!(escaped))

    assert_raise Mix.Error, ~r/escapes/, fn ->
      Stale.run([path, "--days", "1"])
    end
  end

  test "the tasks reject a missing model, a bad option, and an unknown rule" do
    assert_raise Mix.Error, ~r/expected a model JSON path/, fn ->
      Report.run([])
    end

    assert_raise Mix.Error, ~r/unknown option/, fn ->
      Report.run(["--nope"])
    end

    assert_raise Mix.Error, ~r/unknown threat id/, fn ->
      Rule.run(["NOPE"])
    end

    assert_raise Mix.Error, ~r/--days is required/, fn ->
      Stale.run(["model.json"])
    end
  end
end
