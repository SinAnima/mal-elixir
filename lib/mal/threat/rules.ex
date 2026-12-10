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

  alias MAL.Threat.Error
  alias MAL.Threat.Expr
  alias MAL.Threat.Rule
  alias MAL.ThreatModel.Schema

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
    name = rule_name(id)

    if not (Macro.quoted_literal?(id) and Macro.quoted_literal?(opts)) do
      raise CompileError,
        file: __CALLER__.file,
        line: __CALLER__.line,
        description: "rule #{name} options must be literals"
    end

    quote do
      @mal_threat_rules {unquote(id), unquote(opts)}
    end
  end

  @doc false
  @spec build(String.t(), keyword(), module() | nil) :: {:ok, Rule.t()} | {:error, [Error.t()]}
  def build(id, opts, origin \\ nil) when is_binary(id) and is_list(opts) do
    with :ok <- required(id, opts),
         :ok <- targets_ok(id, Keyword.get(opts, :target, Keyword.get(opts, :targets, []))),
         {:ok, ast} <- condition_ast(id, Keyword.fetch!(opts, :condition)) do
      {:ok, rule_struct(id, opts, ast, origin)}
    end
  end

  @doc false
  defmacro __before_compile__(env) do
    specs = env.module |> Module.get_attribute(:mal_threat_rules) |> Enum.reverse()
    rules = Enum.map(specs, &compile_rule(&1, env))
    assert_unique!(rules, env)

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
    case build(id, opts, env.module) do
      {:ok, rule} ->
        rule

      {:error, errors} ->
        raise CompileError,
          file: env.file,
          line: env.line,
          description: Enum.map_join(errors, "; ", & &1.message)
    end
  end

  defp assert_unique!(rules, env) do
    rules
    |> Enum.frequencies_by(& &1.id)
    |> Enum.each(fn
      {_id, 1} ->
        :ok

      {id, _count} ->
        raise CompileError,
          file: env.file,
          line: env.line,
          description: "rule #{id} is declared more than once in #{inspect(env.module)}"
    end)
  end

  defp required(id, opts) do
    missing =
      [:condition, :severity]
      |> Enum.reject(&Keyword.has_key?(opts, &1))
      |> Enum.map(&to_string/1)

    if missing == [] do
      :ok
    else
      {:error,
       [
         %Error{
           construct: "condition",
           message: "rule #{id} requires #{Enum.join(missing, " and ")}",
           sid: id
         }
       ]}
    end
  end

  defp targets_ok(id, target) do
    targets = targets(target)

    case Enum.reject(targets, &(Schema.kind?(&1) or &1 in [:element, :asset])) do
      [] ->
        :ok

      bad ->
        {:error,
         [
           %Error{
             construct: "condition",
             message: "rule #{id} has unknown targets #{inspect(bad)}",
             sid: id
           }
         ]}
    end
  end

  defp condition_ast(id, condition) when is_binary(condition) do
    with {:ok, ast} <- Expr.parse(condition),
         :ok <- Expr.supported?(ast) do
      {:ok, ast}
    else
      {:error, message} ->
        {:error, [%Error{construct: "condition", message: "rule #{id}: #{message}", sid: id}]}
    end
  end

  defp condition_ast(id, other) do
    {:error,
     [
       %Error{
         construct: "condition",
         message: "rule #{id} condition must be a string, got #{inspect(other)}",
         sid: id
       }
     ]}
  end

  defp rule_struct(id, opts, ast, origin) do
    %Rule{
      id: id,
      targets: targets(Keyword.get(opts, :target, Keyword.get(opts, :targets, []))),
      severity: Keyword.fetch!(opts, :severity),
      condition: Keyword.fetch!(opts, :condition),
      ast: ast,
      description: Keyword.get(opts, :description, ""),
      details: Keyword.get(opts, :details, ""),
      prerequisites: Keyword.get(opts, :prerequisites, ""),
      mitigations: Keyword.get(opts, :mitigations, ""),
      example: Keyword.get(opts, :example, ""),
      references: Keyword.get(opts, :references, ""),
      likelihood: Keyword.get(opts, :likelihood),
      deprecated: Keyword.get(opts, :deprecated),
      origin: origin
    }
  end

  defp targets(target) when is_atom(target), do: [target]
  defp targets(targets) when is_list(targets), do: targets

  defp rule_name(id) when is_binary(id), do: id
  defp rule_name({:<<>>, _, [id]}) when is_binary(id), do: id
  defp rule_name(_id), do: "(unknown)"
end
