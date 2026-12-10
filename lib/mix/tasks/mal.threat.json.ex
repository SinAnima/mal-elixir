defmodule Mix.Tasks.Mal.Threat.Json do
  @moduledoc """
  Prints a threat model and its findings as JSON.

  `mix mal.threat.json PATH` accepts `--exclude`. It never calls Python.
  """

  use Mix.Task

  alias Mix.Mal.Threat.CLI

  @shortdoc "Print a threat model and its findings as JSON"

  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) do
    Mix.Task.run("app.start")
    {opts, rest} = CLI.parse(args)

    rest
    |> CLI.path()
    |> CLI.load()
    |> CLI.evaluate(opts)
    |> CLI.analysis_json()
    |> IO.puts()
  end
end
