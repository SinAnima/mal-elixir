defmodule Mix.Tasks.Mal.Threat.Stale do
  @moduledoc """
  Compares source-file mtimes with a threat-model JSON file.

  `mix mal.threat.stale PATH --days N` reports both directions. A path
  that leaves the model directory is an error. A missing source file is
  a warning and is skipped. The task never calls Python.
  """

  use Mix.Task

  alias Mix.Mal.Threat.CLI

  @shortdoc "Report source files that diverged from the model"

  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) do
    Mix.Task.run("app.start")
    {opts, rest} = CLI.parse(args)
    days = CLI.days(opts)
    path = CLI.path(rest)
    model = CLI.load(path)

    case MAL.Threat.stale(model, path, days) do
      {:ok, lines} -> IO.puts(Enum.join(lines, "\n"))
      {:error, errors} -> Mix.raise(Enum.map_join(errors, "\n", & &1.message))
    end
  end
end
