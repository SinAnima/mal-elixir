defmodule Mix.Tasks.Mal.Threat.Describe do
  @moduledoc """
  Describes the fields of one element class.

  `mix mal.threat.describe CLASS` matches pytm's `--describe`. It describes
  a class such as `Server`, not a threat id. It never calls Python.
  """

  use Mix.Task

  alias Mix.Mal.Threat.CLI

  @shortdoc "Describe a threat-model element class"

  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) do
    Mix.Task.run("app.start")
    {_opts, rest} = CLI.parse(args)

    rest
    |> CLI.argument("a class name")
    |> MAL.Threat.describe()
    |> IO.write()
  end
end
