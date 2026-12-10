defmodule MAL.Threat.Rules do
  @moduledoc """
  Declares threat rules with the same checks as the translated catalog.

  A target of `:asset` matches every asset kind. `:lambda` does not match
  a process rule unless the rule lists both. The condition is parsed when
  the module compiles. A condition outside the supported language is a
  compile error.

  ## Example

      iex> defmodule SampleRules do
      ...>   use MAL.Threat.Rules
      ...>   rule "X1", target: [:server], severity: "High", condition: "target.inScope is True"
      ...> end
      iex> hd(SampleRules.rules()).id
      "X1"
  """

  alias MAL.Threat.Expr
  alias MAL.Threat.Rule

  @doc false
  defmacro __using__(_opts) do
    quote do
      import MAL.Threat.Rules
      Module.register_attribute(__MODULE__, :mal_threat_rules, accumulate: true)
      @before_compile MAL.Threat.Rules
    end
  end

  @doc """
  Declares one rule.

  ## Arguments

  `id` is the threat id. Options are `:target` or `:targets`, `:severity`,
  `:condition`, and the catalog text fields.

  """
  @spec rule(String.t(), keyword()) :: Macro.t()
  defmacro rule(id, opts) do
    quote do
      @mal_threat_rules {unquote(id), unquote(opts)}
    end
  end

  @doc false
  defmacro __before_compile__(env) do
    specs = env.module |> Module.get_attribute(:mal_threat_rules) |> Enum.reverse()
    rules = Enum.map(specs, &compile_rule(&1, env))

    quote do
      @doc "Returns the rules declared in this module."
      @spec rules() :: [MAL.Threat.Rule.t()]
      unquote(injected(:rules, rules))
    end
  end

  defp injected(name, value) do
    {:def, [], [{name, [], []}, [do: Macro.escape(value)]]}
  end

  defp compile_rule({id, opts}, env) do
    condition = Keyword.get(opts, :condition, "True")

    ast =
      case Expr.parse(condition) do
        {:ok, ast} ->
          case Expr.supported?(ast) do
            :ok ->
              ast

            {:error, message} ->
              raise CompileError, file: env.file, line: env.line, description: "#{id}: #{message}"
          end

        {:error, message} ->
          raise CompileError, file: env.file, line: env.line, description: "#{id}: #{message}"
      end

    %Rule{
      id: id,
      targets: targets(Keyword.get(opts, :target, Keyword.get(opts, :targets, []))),
      severity: Keyword.get(opts, :severity, ""),
      condition: condition,
      ast: ast,
      description: Keyword.get(opts, :description, ""),
      details: Keyword.get(opts, :details, ""),
      prerequisites: Keyword.get(opts, :prerequisites, ""),
      mitigations: Keyword.get(opts, :mitigations, ""),
      example: Keyword.get(opts, :example, ""),
      references: Keyword.get(opts, :references, ""),
      likelihood: Keyword.get(opts, :likelihood),
      deprecated: Keyword.get(opts, :deprecated)
    }
  end

  defp targets(target) when is_atom(target), do: [target]
  defp targets(targets) when is_list(targets), do: targets
end
