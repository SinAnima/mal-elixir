defmodule MAL.Language.Expr do
  @moduledoc """
  Asset expressions used by reaches, `let` bindings, and preconditions.

  A reach peels the rightmost name off as the attack step. The rest is
  the expression that selects the assets holding that step.
  """

  @typedoc """
  An asset expression. `{:var, name}` is a field. `{:dot, left, right}`
  follows `right` from the assets selected by `left`. `{:star, expr}` is
  the transitive closure of `expr`. `{:filter, expr, type}` keeps assets
  of `type`. `{:call, name}` invokes a `let` binding. `{:union, left, right}`,
  `{:intersect, left, right}`, and `{:diff, left, right}` combine sets.
  """
  @type ast ::
          {:var, String.t()}
          | {:dot, ast(), ast()}
          | {:union, ast(), ast()}
          | {:intersect, ast(), ast()}
          | {:diff, ast(), ast()}
          | {:star, ast()}
          | {:filter, ast(), String.t()}
          | {:call, String.t()}

  @doc false
  @spec parse(String.t()) :: {:ok, ast()} | {:error, String.t()}
  def parse(binary) when is_binary(binary) do
    with {:ok, tokens} <- scan(binary),
         {:ok, ast, []} <- parse_set(tokens) do
      {:ok, ast}
    else
      {:ok, _ast, _rest} -> {:error, "invalid reach"}
      {:error, message} -> {:error, message}
    end
  end

  @doc false
  @spec reaches(String.t(), MAL.Language.Span.t() | nil) ::
          {:ok, [MAL.Language.Reach.t()]} | {:error, String.t()}
  def reaches(binary, span) when is_binary(binary) do
    with {:ok, ast} <- parse(binary),
         {:ok, parts} <- split(ast) do
      {:ok, Enum.map(parts, &to_reach(&1, span))}
    end
  end

  @doc false
  @spec check(ast(), String.t(), String.t(), map(), map()) :: :ok | {:error, String.t()}
  def check(expr, asset_name, step, assets, fields) do
    case types_of(expr, asset_name, assets, fields, []) do
      {:ok, []} ->
        {:error, "reach does not name an asset"}

      {:ok, types} ->
        case Enum.find(types, &(not has_step?(assets, &1, step))) do
          nil -> :ok
          missing -> {:error, "Attack step '#{step}' not defined for asset '#{missing}'"}
        end

      {:error, message} ->
        {:error, message}
    end
  end

  @doc false
  @spec types_of(ast(), String.t(), map(), map(), [String.t()]) ::
          {:ok, [String.t()]} | {:error, String.t()}
  def types_of(expr, asset_name, assets, fields, stack \\ [])

  def types_of({:var, field}, asset_name, assets, fields, _stack) do
    case lookup_field(fields, assets, asset_name, field) do
      nil -> {:error, "Field '#{field}' not defined for asset '#{asset_name}'"}
      {target, _association} -> {:ok, [target]}
    end
  end

  def types_of({:dot, left, right}, asset_name, assets, fields, stack) do
    with {:ok, types} <- types_of(left, asset_name, assets, fields, stack) do
      fold_types(types, fn type -> types_of(right, type, assets, fields, stack) end)
    end
  end

  def types_of({:star, inner}, asset_name, assets, fields, stack) do
    types_of(inner, asset_name, assets, fields, stack)
  end

  def types_of({:filter, inner, type}, asset_name, assets, fields, stack) do
    with {:ok, _types} <- types_of(inner, asset_name, assets, fields, stack) do
      if Map.has_key?(assets, type) do
        {:ok, [type]}
      else
        {:error, "Asset '#{type}' is not defined"}
      end
    end
  end

  def types_of({:call, name}, asset_name, assets, fields, stack) do
    if name in stack do
      {:error, "Let '#{name}' is recursive"}
    else
      call_let(name, asset_name, assets, fields, stack)
    end
  end

  def types_of({op, left, right}, asset_name, assets, fields, stack)
      when op in [:union, :intersect, :diff] do
    with {:ok, left_types} <- types_of(left, asset_name, assets, fields, stack),
         {:ok, right_types} <- types_of(right, asset_name, assets, fields, stack) do
      types = if op == :diff, do: left_types, else: Enum.uniq(left_types ++ right_types)
      {:ok, types}
    end
  end

  defp fold_types(types, fun) do
    Enum.reduce_while(types, {:ok, []}, fn type, {:ok, acc} ->
      case fun.(type) do
        {:ok, more} -> {:cont, {:ok, acc ++ more}}
        {:error, message} -> {:halt, {:error, message}}
      end
    end)
  end

  defp lookup_field(fields, assets, asset_name, role) do
    case fields |> Map.get(asset_name, []) |> match_role(role) do
      nil ->
        case assets[asset_name] do
          %{parent: parent} when is_binary(parent) ->
            lookup_field(fields, assets, parent, role)

          _other ->
            nil
        end

      found ->
        found
    end
  end

  defp match_role(entries, role) do
    Enum.find_value(entries, fn
      {^role, association} -> {target_asset(association, role), association}
      {_field, _association} -> nil
    end)
  end

  defp target_asset(association, role) do
    if association.left.role == role, do: association.left.asset, else: association.right.asset
  end

  defp call_let(name, asset_name, assets, fields, stack) do
    case find_let(assets, asset_name, name) do
      nil -> {:error, "Let '#{name}' not defined for asset '#{asset_name}'"}
      {let, owner} -> types_of(let.expr, owner, assets, fields, [name | stack])
    end
  end

  defp find_let(assets, asset_name, let_name) do
    case assets[asset_name] do
      nil -> nil
      asset -> find_let_on(asset, assets, asset_name, let_name)
    end
  end

  defp find_let_on(asset, assets, asset_name, let_name) do
    case Enum.find(asset.lets, &(&1.name == let_name)) do
      nil ->
        if is_binary(asset.parent), do: find_let(assets, asset.parent, let_name), else: nil

      let ->
        {let, asset_name}
    end
  end

  defp has_step?(assets, asset_name, step) do
    case assets[asset_name] do
      %{steps: steps} -> Enum.any?(steps, &(&1.name == step))
      _other -> false
    end
  end

  defp split({op, left, right}) when op in [:union, :intersect, :diff] do
    with {:ok, left_parts} <- split(left),
         {:ok, right_parts} <- split(right) do
      {:ok, left_parts ++ right_parts}
    end
  end

  defp split(ast) do
    case peel(ast) do
      {:ok, part} -> {:ok, [part]}
      :error -> {:error, "reach does not name an attack step"}
    end
  end

  defp peel({:var, step}), do: {:ok, {step, nil}}
  defp peel({:dot, left, {:var, step}}), do: {:ok, {step, left}}
  defp peel(_ast), do: :error

  defp to_reach({step, nil}, span) do
    %MAL.Language.Reach{role: nil, step: step, expr: nil, span: span}
  end

  defp to_reach({step, {:var, role}}, span) do
    %MAL.Language.Reach{role: role, step: step, expr: nil, span: span}
  end

  defp to_reach({step, expr}, span) do
    %MAL.Language.Reach{role: nil, step: step, expr: expr, span: span}
  end

  defp parse_set(tokens) do
    with {:ok, left, tokens} <- parse_dot(tokens) do
      parse_set_tail(left, tokens)
    end
  end

  defp parse_set_tail(left, [{:op, op} | tokens]) when op in [:union, :intersect, :diff] do
    with {:ok, right, tokens} <- parse_dot(tokens) do
      parse_set_tail({op, left, right}, tokens)
    end
  end

  defp parse_set_tail(left, tokens), do: {:ok, left, tokens}

  defp parse_dot(tokens) do
    with {:ok, left, tokens} <- parse_postfix(tokens) do
      parse_dot_tail(left, tokens)
    end
  end

  defp parse_dot_tail(left, [:dot | tokens]) do
    with {:ok, right, tokens} <- parse_postfix(tokens) do
      parse_dot_tail({:dot, left, right}, tokens)
    end
  end

  defp parse_dot_tail(left, tokens), do: {:ok, left, tokens}

  defp parse_postfix(tokens) do
    with {:ok, left, tokens} <- parse_primary(tokens) do
      parse_postfix_tail(left, tokens)
    end
  end

  defp parse_postfix_tail(left, [:star | tokens]) do
    parse_postfix_tail({:star, left}, tokens)
  end

  defp parse_postfix_tail(left, [:lbracket, {:id, type}, :rbracket | tokens]) do
    parse_postfix_tail({:filter, left, type}, tokens)
  end

  defp parse_postfix_tail({:var, name}, [:lparen, :rparen | tokens]) do
    parse_postfix_tail({:call, name}, tokens)
  end

  defp parse_postfix_tail(left, tokens), do: {:ok, left, tokens}

  defp parse_primary([{:id, name} | tokens]), do: {:ok, {:var, name}, tokens}

  defp parse_primary([:lparen | tokens]) do
    case parse_set(tokens) do
      {:ok, expr, [:rparen | tokens]} -> {:ok, expr, tokens}
      {:ok, _expr, _tokens} -> {:error, "expected ')'"}
      {:error, message} -> {:error, message}
    end
  end

  defp parse_primary(_tokens), do: {:error, "invalid reach"}

  defp scan(binary), do: scan(binary, [])

  defp scan(<<>>, acc), do: {:ok, Enum.reverse(acc)}

  defp scan(<<char, rest::binary>>, acc) when char in [?\s, ?\t, ?\r, ?\n] do
    scan(rest, acc)
  end

  defp scan(<<"\\/", rest::binary>>, acc), do: scan(rest, [{:op, :union} | acc])
  defp scan(<<"/\\", rest::binary>>, acc), do: scan(rest, [{:op, :intersect} | acc])
  defp scan(<<"*", rest::binary>>, acc), do: scan(rest, [:star | acc])
  defp scan(<<".", rest::binary>>, acc), do: scan(rest, [:dot | acc])
  defp scan(<<"(", rest::binary>>, acc), do: scan(rest, [:lparen | acc])
  defp scan(<<")", rest::binary>>, acc), do: scan(rest, [:rparen | acc])
  defp scan(<<"[", rest::binary>>, acc), do: scan(rest, [:lbracket | acc])
  defp scan(<<"]", rest::binary>>, acc), do: scan(rest, [:rbracket | acc])
  defp scan(<<"-", rest::binary>>, acc), do: scan(rest, [{:op, :diff} | acc])

  defp scan(rest, acc) do
    case Regex.run(~r/\A[A-Za-z0-9_]+/, rest) do
      [ident] ->
        rest = binary_part(rest, byte_size(ident), byte_size(rest) - byte_size(ident))
        scan(rest, [{:id, ident} | acc])

      nil ->
        {:error, "invalid reach"}
    end
  end
end
