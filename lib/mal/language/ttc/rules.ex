defmodule MAL.Language.TTC.Rules do
  @moduledoc false

  @combinations ~w(Enabled Disabled Zero Infinity EasyAndCertain EasyAndUncertain HardAndCertain HardAndUncertain VeryHardAndCertain VeryHardAndUncertain)

  @doc false
  @spec reject(atom(), nil | map(), String.t(), String.t()) :: nil | String.t()
  def reject(_kind, nil, _asset, _step), do: nil

  def reject(kind, ttc, asset, step) when kind in [:existence, :absence] and not is_nil(ttc) do
    "#{asset}.#{step}: Attack step of type '#{type_name(kind)}' must not have TTC"
  end

  def reject(:defense, ttc, asset, step), do: defense(ttc, asset, step)

  def reject(kind, ttc, asset, step) when kind in [:or, :and] do
    case expression(ttc, false) do
      :ok -> nil
      {:error, message} -> "#{asset}.#{step}: #{message}"
    end
  end

  def reject(_kind, _ttc, _asset, _step), do: nil

  defp type_name(:existence), do: "exist"
  defp type_name(:absence), do: "notExist"

  defp defense(%{"type" => "function", "name" => name, "arguments" => args}, asset, step)
       when name in ["Enabled", "Disabled", "Bernoulli"] and is_list(args) do
    case distribution(name, args) do
      :ok -> nil
      {:error, message} -> "#{asset}.#{step}: #{message}"
    end
  end

  defp defense(%{"type" => "function"}, asset, step) do
    "Defense #{asset}.#{step} may only have 'Enabled', 'Disabled', or 'Bernoulli(p)' as TTC"
  end

  defp defense(_ttc, asset, step) do
    "Defense #{asset}.#{step} may not have advanced TTC expressions"
  end

  defp expression(%{"type" => type, "lhs" => lhs, "rhs" => rhs}, _restricted)
       when type in ["subtraction", "division", "exponentiation"] do
    with :ok <- expression(lhs, true), do: expression(rhs, true)
  end

  defp expression(%{"type" => type, "lhs" => lhs, "rhs" => rhs}, _restricted)
       when type in ["addition", "multiplication"] do
    with :ok <- expression(lhs, false), do: expression(rhs, false)
  end

  defp expression(%{"type" => "function", "name" => name, "arguments" => args}, restricted)
       when is_binary(name) and is_list(args) do
    function(name, args, restricted)
  end

  defp expression(%{"type" => "number", "value" => value}, _restricted) when is_number(value),
    do: :ok

  defp expression(expr, _restricted), do: {:error, "Unexpected expression #{inspect(expr)}"}

  defp function(name, _args, _restricted) when name in ["Enabled", "Disabled"] do
    {:error,
     "Distributions 'Enabled' or 'Disabled' may not be used as TTC values in '&' and '|' attack steps"}
  end

  defp function(name, _args, true) when name in ["Bernoulli", "EasyAndUncertain"] do
    {:error,
     "TTC distribution '#{name}' is not available in subtraction, division or exponential expressions."}
  end

  defp function(name, args, _restricted), do: distribution(name, args)

  defp distribution("Bernoulli", [probability]) when is_number(probability) do
    range(probability, 0, 1, "0 <= probability <= 1", "Bernoulli")
  end

  defp distribution("Bernoulli", _args) do
    {:error, "Expected exactly one parameter (probability), for Bernoulli distribution"}
  end

  defp distribution("Binomial", [_trials, probability]) when is_number(probability) do
    range(probability, 0, 1, "0 <= probability <= 1", "Binomial")
  end

  defp distribution("Binomial", _args) do
    {:error, "Expected exactly two parameters (trials, probability), for Binomial distribution"}
  end

  defp distribution("Exponential", [lambda]) when is_number(lambda) do
    positive(lambda, "lambda > 0", "Exponential")
  end

  defp distribution("Exponential", _args) do
    {:error, "Expected exactly one parameter (lambda), for Exponential distribution"}
  end

  defp distribution("Gamma", [shape, scale]) when is_number(shape) and is_number(scale) do
    with :ok <- positive(shape, "shape > 0", "Gamma") do
      positive(scale, "scale > 0", "Gamma")
    end
  end

  defp distribution("Gamma", _args) do
    {:error, "Expected exactly two parameters (shape, scale), for Gamma distribution"}
  end

  defp distribution("LogNormal", [_mean, deviation]) when is_number(deviation) do
    positive(deviation, "standardDeviation > 0", "LogNormal")
  end

  defp distribution("LogNormal", _args) do
    {:error,
     "Expected exactly two parameters (mean, standardDeviation), for LogNormal distribution"}
  end

  defp distribution("Pareto", [min, shape]) when is_number(min) and is_number(shape) do
    with :ok <- positive(min, "min > 0", "Pareto") do
      positive(shape, "shape > 0", "Pareto")
    end
  end

  defp distribution("Pareto", _args) do
    {:error, "Expected exactly two parameters (min, shape), for Pareto distribution"}
  end

  defp distribution("TruncatedNormal", [_mean, deviation]) when is_number(deviation) do
    positive(deviation, "standardDeviation > 0", "TruncatedNormal")
  end

  defp distribution("TruncatedNormal", _args) do
    {:error,
     "Expected exactly two parameters (mean, standardDeviation), for TruncatedNormal distribution"}
  end

  defp distribution("Uniform", [min, max]) when is_number(min) and is_number(max) do
    if min <= max do
      :ok
    else
      {:error,
       "(#{show(min)}, #{show(max)}) does not meet requirement 'min <= max', for Uniform distribution"}
    end
  end

  defp distribution("Uniform", _args) do
    {:error, "Expected exactly two parameters (min, max), for Uniform distribution"}
  end

  defp distribution(name, args) when name in @combinations do
    if args == [] do
      :ok
    else
      {:error, "Expected exactly zero parameters, for combination distributions"}
    end
  end

  defp distribution(name, _args), do: {:error, "Distribution #{name} is not supported"}

  @doc false
  @spec range(number(), number(), number(), String.t(), String.t()) :: :ok | {:error, String.t()}
  def range(value, min, max, rule, name) do
    if value >= min and value <= max do
      :ok
    else
      {:error, "#{show(value)} is not in valid range '#{rule}', for #{name} distribution"}
    end
  end

  defp positive(value, rule, name) do
    if value > 0 do
      :ok
    else
      {:error, "#{show(value)} is not in valid range '#{rule}', for #{name} distribution"}
    end
  end

  defp show(value) when is_integer(value), do: Integer.to_string(value)

  defp show(value) when is_float(value) do
    text = :erlang.float_to_binary(value, [:compact, decimals: 15])
    if String.contains?(text, "."), do: text, else: text <> ".0"
  end
end
