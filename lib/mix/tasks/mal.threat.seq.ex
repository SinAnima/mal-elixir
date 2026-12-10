defmodule Mix.Tasks.Mal.Threat.Seq do
  @moduledoc """
  Prints a Mermaid sequence diagram for a threat-model JSON file.

  `mix mal.threat.seq PATH` never calls Python.
  """

  use Mix.Task

  alias Mix.Mal.Threat.CLI

  @shortdoc "Print a Mermaid sequence diagram"

  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) do
    Mix.Task.run("app.start")
    {_opts, rest} = CLI.parse(args)

    case rest |> CLI.path() |> CLI.load() |> MAL.ThreatModel.to_sequence_mermaid() do
      {:ok, diagram} -> IO.binwrite(:stdio, diagram)
      {:error, errors} -> Mix.raise(Enum.map_join(errors, "\n", & &1.message))
    end
  end
end
