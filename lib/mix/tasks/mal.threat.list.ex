defmodule Mix.Tasks.Mal.Threat.List do
  @moduledoc """
  Lists the active catalog rules.

  `mix mal.threat.list` prints `SID - description` for every rule that is
  not deprecated. It never calls Python.
  """

  use Mix.Task

  alias MAL.Threat.Catalog

  @shortdoc "List active threat rules"

  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(_args) do
    Mix.Task.run("app.start")

    Catalog.active()
    |> Enum.map_join("\n", fn rule -> "#{rule.id} - #{rule.description}" end)
    |> IO.puts()
  end
end
