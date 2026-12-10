defmodule Mix.Tasks.Mal.Threat.Report do
  @moduledoc """
  Prints the findings report for a threat-model JSON file.

  `mix mal.threat.report PATH` accepts `--exclude SID` (repeatable or
  comma-separated). It never calls Python.
  """

  use Mix.Task

  alias Mix.Mal.Threat.CLI

  @shortdoc "Print a threat-model findings report"

  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) do
    Mix.Task.run("app.start")
    {opts, rest} = CLI.parse(args)

    rest
    |> CLI.path()
    |> CLI.load()
    |> CLI.evaluate(opts)
    |> MAL.Threat.report()
    |> then(&IO.binwrite(:stdio, [&1, ?\n]))
  end
end
