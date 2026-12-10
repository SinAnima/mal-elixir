defmodule MAL.Threat.Translate do
  @moduledoc false

  alias MAL.Threat.Expr
  alias MAL.Threat.Rule

  @kinds %{
    "Actor" => :actor,
    "Asset" => :asset,
    "Server" => :server,
    "ExternalEntity" => :external_entity,
    "Process" => :process,
    "Datastore" => :datastore,
    "Lambda" => :lambda,
    "LLM" => :llm,
    "Agent" => :agent,
    "Dataflow" => :dataflow,
    "Boundary" => :boundary,
    "Element" => :element
  }

  @doc false
  @spec from_file(Path.t()) :: {:ok, [Rule.t()], [map()]} | {:error, term()}
  def from_file(path) do
    with {:ok, source} <- File.read(path),
         {:ok, items} <- Jason.decode(source) do
      {rules, rejected} = Enum.map_reduce(items, [], &classify/2)

      {:ok, Enum.reject(rules, &is_nil/1), Enum.reverse(rejected)}
    end
  end

  @doc false
  @spec dump([Rule.t()]) :: String.t()
  def dump(rules) do
    rules
    |> source()
    |> Code.format_string!()
    |> IO.iodata_to_binary()
    |> Kernel.<>("\n")
  end

  defp source(rules) do
    body = Enum.map_join(rules, ",\n", &render/1)

    """
    defmodule MAL.Threat.Catalog do
      @moduledoc false

      alias MAL.Threat.Rule

      @rules [
    #{indent(body, 4)}
      ]

      @doc false
      @spec rules() :: [Rule.t()]
      def rules, do: @rules

      @doc false
      @spec active() :: [Rule.t()]
      def active, do: Enum.reject(@rules, &is_binary(&1.deprecated))

      @doc false
      @spec fetch(String.t()) :: {:ok, Rule.t()} | :error
      def fetch(id) when is_binary(id) do
        case Enum.find(@rules, &(&1.id == id)) do
          nil -> :error
          rule -> {:ok, rule}
        end
      end
    end
    """
  end

  defp classify(item, rejected) do
    case rule(item) do
      {:ok, rule} -> {rule, rejected}
      {:error, reason} -> {nil, [%{sid: item["SID"], reason: reason} | rejected]}
    end
  end

  defp rule(item) do
    with {:ok, ast} <- Expr.parse(item["condition"]),
         :ok <- Expr.supported?(ast),
         {:ok, targets} <- targets(item["target"]) do
      {:ok,
       %Rule{
         id: item["SID"],
         targets: targets,
         severity: item["severity"] || "",
         condition: item["condition"],
         ast: ast,
         description: item["description"] || "",
         details: item["details"] || "",
         prerequisites: item["prerequisites"] || "",
         mitigations: item["mitigations"] || "",
         example: item["example"] || "",
         references: item["references"] || "",
         likelihood: item["Likelihood Of Attack"],
         deprecated: item["DEPRECATED"]
       }}
    end
  end

  defp targets(name) when is_binary(name), do: targets([name])

  defp targets(names) when is_list(names) do
    Enum.reduce_while(names, {:ok, []}, fn name, {:ok, acc} ->
      case Map.fetch(@kinds, name) do
        {:ok, kind} -> {:cont, {:ok, acc ++ [kind]}}
        :error -> {:halt, {:error, "unknown target #{inspect(name)}"}}
      end
    end)
  end

  defp targets(other), do: {:error, "target must be a string or list, got #{inspect(other)}"}

  defp render(rule) do
    """
    %Rule{
      id: #{inspect(rule.id)},
      targets: #{inspect(rule.targets)},
      severity: #{inspect(rule.severity)},
      condition: #{inspect(rule.condition)},
      ast: #{inspect(rule.ast, limit: :infinity)},
      description: #{inspect(rule.description)},
      details: #{inspect(rule.details)},
      prerequisites: #{inspect(rule.prerequisites)},
      mitigations: #{inspect(rule.mitigations)},
      example: #{inspect(rule.example)},
      references: #{inspect(rule.references)},
      likelihood: #{inspect(rule.likelihood)},
      deprecated: #{inspect(rule.deprecated)}
    }\
    """
    |> String.trim_trailing()
  end

  defp indent(text, spaces) do
    pad = String.duplicate(" ", spaces)
    text |> String.split("\n") |> Enum.map_join("\n", &(pad <> &1))
  end
end
