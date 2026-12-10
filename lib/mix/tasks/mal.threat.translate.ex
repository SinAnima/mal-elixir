defmodule Mix.Tasks.Mal.Threat.Translate do
  @moduledoc """
  Writes `lib/mal/threat/catalog.ex` from the vendored pytm catalog.

  The task is a development tool. `mix test` does not run it, and a
  consumer does not need it. Re-running it on the same `threats.json`
  produces the same file.
  """

  use Mix.Task

  alias MAL.Threat.Translate

  @shortdoc "Translate threats.json into the checked-in catalog"

  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) do
    Mix.Task.run("app.start")
    source = List.first(args) || "test/fixtures/upstream/pytm/threats.json"
    output = "lib/mal/threat/catalog.ex"

    case Translate.from_file(source) do
      {:ok, rules, []} ->
        File.write!(output, Translate.dump(rules))
        Mix.Task.rerun("format", [output])
        Mix.shell().info("wrote #{length(rules)} rules to #{output}")

      {:ok, _rules, rejected} ->
        Mix.raise("rejected #{length(rejected)} conditions: #{inspect(rejected)}")

      {:error, reason} ->
        Mix.raise("could not translate #{source}: #{inspect(reason)}")
    end
  end
end
