defmodule Mix.Tasks.Mal.Threat.Rule do
  @moduledoc """
  Prints one catalog rule.

  `mix mal.threat.rule SID` never calls Python.
  """

  use Mix.Task

  alias Mix.Mal.Threat.CLI

  @shortdoc "Print one threat rule"

  @impl Mix.Task
  @spec run([String.t()]) :: :ok
  def run(args) do
    Mix.Task.run("app.start")
    {_opts, rest} = CLI.parse(args)
    sid = CLI.argument(rest, "a threat id")

    case MAL.Threat.fetch_rule(sid) do
      {:ok, rule} -> IO.puts(format(rule))
      :error -> Mix.raise("unknown threat id #{sid}")
    end
  end

  defp format(rule) do
    targets = Enum.map_join(rule.targets, ", ", &to_string/1)

    """
    #{rule.id}
    severity: #{rule.severity}
    targets: #{targets}
    condition: #{rule.condition}
    description: #{rule.description}
    mitigations: #{rule.mitigations}
    deprecated: #{rule.deprecated || ""}
    """
    |> String.trim()
  end
end
