defmodule Mix.Tasks.Mal.Threat.Elements do
  @moduledoc """
  Lists the element classes a threat model can contain.

  `mix mal.threat.elements` never calls Python.
  """

  use Mix.Task

  alias MAL.ThreatModel.Schema

  @shortdoc "List threat-model element classes"

  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(_args) do
    Mix.Task.run("app.start")

    Schema.classes()
    |> Enum.join("\n")
    |> IO.puts()
  end
end
