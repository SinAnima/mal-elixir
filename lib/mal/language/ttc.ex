defmodule MAL.Language.TTC do
  @moduledoc false

  @doc false
  @spec parse(nil | String.t() | map()) :: {:ok, nil | map()} | {:error, String.t()}
  def parse(nil), do: {:ok, nil}

  def parse(%{"type" => type} = compiled) when is_binary(type), do: normalize(type, compiled)

  def parse(text) when is_binary(text) do
    case expression(skip(text)) do
      {:ok, compiled, rest} ->
        if skip(rest) == "" do
          {:ok, compiled}
        else
          {:error, "invalid time-to-compromise #{inspect(text)}"}
        end

      :error ->
        {:error, "invalid time-to-compromise #{inspect(text)}"}
    end
  end

  def parse(other), do: {:error, "invalid time-to-compromise #{inspect(other)}"}

  @doc false
  @spec parse!(nil | String.t() | map()) :: nil | map()
  def parse!(value) do
    case parse(value) do
      {:ok, compiled} -> compiled
      {:error, message} -> raise ArgumentError, message
    end
  end

  @doc false
  @spec enabled?(nil | map()) :: boolean()
  def enabled?(%{"type" => "function", "name" => "Enabled"}), do: true
  def enabled?(_other), do: false

  @doc false
  @spec disabled?(nil | map()) :: boolean()
  def disabled?(nil), do: true
  def disabled?(%{"type" => "function", "name" => "Disabled"}), do: true
  def disabled?(_other), do: false

  defp expression(text) do
    with {:ok, left, rest} <- term(text) do
      add_sub(left, rest)
    end
  end

  defp add_sub(left, text) do
    case operator(text, ["+", "-"]) do
      {:ok, op, rest} ->
        case term(rest) do
          {:ok, right, rest} -> add_sub(binary(op, left, right), rest)
          :error -> :error
        end

      :none ->
        {:ok, left, text}
    end
  end

  defp term(text) do
    with {:ok, left, rest} <- factor(text) do
      mul_div(left, rest)
    end
  end

  defp mul_div(left, text) do
    case operator(text, ["*", "/"]) do
      {:ok, op, rest} ->
        case factor(rest) do
          {:ok, right, rest} -> mul_div(binary(op, left, right), rest)
          :error -> :error
        end

      :none ->
        {:ok, left, text}
    end
  end

  defp factor(text) do
    with {:ok, left, rest} <- unary(text) do
      power(left, rest)
    end
  end

  defp power(left, text) do
    case operator(text, ["^"]) do
      {:ok, op, rest} ->
        case factor(rest) do
          {:ok, right, rest} -> {:ok, binary(op, left, right), rest}
          :error -> :error
        end

      :none ->
        {:ok, left, text}
    end
  end

  defp unary("(" <> text), do: grouped(skip(text))
  defp unary(text), do: call_or_number(text)

  defp grouped(text) do
    with {:ok, inner, rest} <- expression(text) do
      close_group(inner, skip(rest))
    end
  end

  defp close_group(inner, ")" <> rest), do: {:ok, inner, skip(rest)}
  defp close_group(_inner, _rest), do: :error

  defp call_or_number(text) do
    case name(text) do
      {:ok, function, rest} -> call(function, rest)
      :error -> number(text)
    end
  end

  defp call(function, text) do
    if String.starts_with?(skip(text), "(") do
      case arguments(skip(drop(skip(text), "("))) do
        {:ok, args, rest} ->
          {:ok, %{"type" => "function", "name" => function, "arguments" => args}, skip(rest)}

        :error ->
          :error
      end
    else
      {:ok, %{"type" => "function", "name" => function, "arguments" => []}, skip(text)}
    end
  end

  defp arguments(text), do: argument(skip(text), [], :optional)

  defp argument(")" <> rest, acc, expect) when expect in [:optional, :separator] do
    {:ok, Enum.reverse(acc), rest}
  end

  defp argument("," <> rest, acc, :separator), do: argument(skip(rest), acc, :required)

  defp argument(text, acc, expect) when expect in [:optional, :required] do
    case number(text) do
      {:ok, %{"type" => "number", "value" => value}, rest} ->
        argument(skip(rest), [value | acc], :separator)

      _other ->
        :error
    end
  end

  defp argument(_text, _acc, _expect), do: :error

  defp number(text) do
    case Regex.run(~r/\A(?:\d+\.\d*|\.\d+|\d+)/, text) do
      [token] ->
        {:ok, %{"type" => "number", "value" => to_float(token)}, drop(text, token)}

      _none ->
        :error
    end
  end

  defp name(text) do
    case Regex.run(~r/\A[A-Za-z_][A-Za-z0-9_]*/, text) do
      [token] -> {:ok, token, drop(text, token)}
      _none -> :error
    end
  end

  defp operator(text, ops) do
    text = skip(text)

    case Enum.find(ops, &String.starts_with?(text, &1)) do
      nil -> :none
      op -> {:ok, op, skip(drop(text, op))}
    end
  end

  defp binary(op, left, right) do
    %{
      "type" =>
        %{
          "+" => "addition",
          "-" => "subtraction",
          "*" => "multiplication",
          "/" => "division",
          "^" => "exponentiation"
        }[op],
      "lhs" => left,
      "rhs" => right
    }
  end

  defp skip(text), do: String.trim_leading(text)

  defp drop(text, prefix) do
    size = byte_size(prefix)
    <<_prefix::binary-size(^size), rest::binary>> = text
    rest
  end

  defp to_float(token) do
    token = if String.starts_with?(token, "."), do: "0" <> token, else: token
    {value, ""} = token |> String.trim_trailing(".") |> Float.parse()
    value
  end

  defp normalize("number", %{"value" => value}) when is_number(value) do
    {:ok, %{"type" => "number", "value" => value}}
  end

  defp normalize("function", %{"name" => name, "arguments" => args})
       when is_binary(name) and is_list(args) do
    if Enum.all?(args, &is_number/1) do
      {:ok, %{"type" => "function", "name" => name, "arguments" => args}}
    else
      {:error, "invalid time-to-compromise #{inspect(%{"name" => name})}"}
    end
  end

  defp normalize(type, %{"lhs" => lhs, "rhs" => rhs})
       when type in ~w(addition subtraction multiplication division exponentiation) do
    with {:ok, left} <- parse(lhs), {:ok, right} <- parse(rhs) do
      {:ok, %{"type" => type, "lhs" => left, "rhs" => right}}
    end
  end

  defp normalize(_type, other), do: {:error, "invalid time-to-compromise #{inspect(other)}"}
end
