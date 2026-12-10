defmodule Mix.Tasks.Mal.Threat.Dfd do
  @moduledoc """
  Prints a Mermaid data-flow diagram for a threat-model JSON file.

  `mix mal.threat.dfd PATH` accepts `--levels` and `--colormap`.
  `--colormap` evaluates findings first so element severity can color
  the diagram. The task never calls Python.
  """

  use Mix.Task

  alias Mix.Mal.Threat.CLI

  @shortdoc "Print a Mermaid data-flow diagram"

  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) do
    Mix.Task.run("app.start")
    {opts, rest} = CLI.parse(args)
    model = rest |> CLI.path() |> CLI.load()
    color = Keyword.get(opts, :colormap, model.colormap)
    model = colored(model, color, opts)

    model
    |> MAL.ThreatModel.to_dfd_mermaid(colormap: color, levels: CLI.levels(opts))
    |> IO.puts()
  end

  defp colored(model, false, _opts), do: model
  defp colored(model, true, opts), do: CLI.evaluate(model, opts).model
end
