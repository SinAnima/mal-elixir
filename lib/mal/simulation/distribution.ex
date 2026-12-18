defmodule MAL.Simulation.Distribution do
  @moduledoc false

  alias MAL.Language.TTC.Rules
  alias MAL.Simulation.Gamma
  alias MAL.Simulation.Rng

  @binomial_cap 10_000
  @max_finite 1.797_693_134_862_315_7e308

  @named %{
    "EasyAndUncertain" => {:bernoulli, 0.5},
    "HardAndUncertain" => {:mul, {:exponential, 0.1}, {:bernoulli, 0.5}},
    "VeryHardAndUncertain" => {:mul, {:exponential, 0.01}, {:bernoulli, 0.5}},
    "EasyAndCertain" => {:exponential, 1.0},
    "HardAndCertain" => {:exponential, 0.1},
    "VeryHardAndCertain" => {:exponential, 0.01},
    "Enabled" => {:bernoulli, 1.0},
    "Instant" => {:bernoulli, 1.0},
    "Disabled" => {:bernoulli, 0.0}
  }

  @unsupported ~w(Pareto TruncatedNormal Zero Infinity)

  @type tree ::
          :none
          | {:number, float()}
          | {:bernoulli, float()}
          | {:exponential, float()}
          | {:binomial, pos_integer(), float()}
          | {:gamma, float(), float()}
          | {:lognormal, float(), float()}
          | {:uniform, float(), float()}
          | {:add | :mul | :div | :pow, tree(), tree()}

  @doc false
  @spec decode(nil | map(), atom()) :: {:ok, tree()} | {:error, String.t()}
  def decode(nil, kind) when kind in [:or, :and], do: {:ok, {:bernoulli, 1.0}}
  def decode(nil, :defense), do: {:ok, {:bernoulli, 0.0}}
  def decode(_value, kind) when kind in [:existence, :absence], do: {:ok, :none}
  def decode(value, _kind), do: expression(value)

  @max_exp 709.78

  @doc false
  @spec expected_duration(tree()) :: {:ok, float()} | {:error, String.t()}
  def expected_duration(tree) do
    with {:ok, value} <- expectation(tree) do
      finite(value)
    end
  end

  @doc false
  @spec binomial_draws(tree()) :: non_neg_integer()
  def binomial_draws({:binomial, trials, _probability}), do: trials

  def binomial_draws({op, left, right}) when op in [:add, :mul, :div, :pow] do
    binomial_draws(left) + binomial_draws(right)
  end

  def binomial_draws(_tree), do: 0

  @doc false
  @spec exists?(tree(), :rand.state()) :: {boolean(), :rand.state()}
  def exists?(tree, state), do: coins(tree, true, state)

  @doc false
  @spec sample_duration(tree(), :rand.state()) ::
          {:ok, float(), :rand.state()} | {:error, String.t()}
  def sample_duration(tree, state) do
    case duration(tree, state) do
      {:ok, value, state} -> checked(value, state)
      {:error, message} -> {:error, message}
    end
  end

  defp checked(value, state)
       when is_float(value) and value >= 0 and value <= @max_finite do
    {:ok, value, state}
  end

  defp checked(_value, _state),
    do: {:error, "a time-to-compromise sample is negative or not finite"}

  defp coins({:bernoulli, probability}, _alive, state) when probability == 0, do: {false, state}
  defp coins({:bernoulli, probability}, alive, state) when probability == 1, do: {alive, state}

  defp coins({:bernoulli, probability}, alive, state) do
    {uniform, state} = Rng.uniform(state)
    {alive and uniform <= probability, state}
  end

  defp coins({op, left, right}, alive, state) when op in [:add, :mul, :div, :pow] do
    {left_ok, state} = coins(left, true, state)
    {right_ok, state} = coins(right, true, state)
    {alive and left_ok and right_ok, state}
  end

  defp coins(_tree, alive, state), do: {alive, state}

  defp duration(:none, state), do: {:ok, 0.0, state}
  defp duration({:number, value}, state), do: {:ok, value * 1.0, state}
  defp duration({:bernoulli, _probability}, state), do: {:ok, 1.0, state}
  defp duration({:exponential, lambda}, state), do: exponential(lambda, state)
  defp duration({:uniform, low, high}, state), do: uniform(low, high, state)

  defp duration({:binomial, trials, probability}, state),
    do: binomial(trials, probability, 0.0, state)

  defp duration({:lognormal, mean, deviation}, state), do: lognormal(mean, deviation, state)
  defp duration({:gamma, shape, scale}, state), do: gamma(shape, scale, state)
  defp duration({:add, left, right}, state), do: combine(left, right, state, &add_ok/2)
  defp duration({:mul, left, right}, state), do: combine(left, right, state, &mul_ok/2)
  defp duration({:div, left, right}, state), do: combine(left, right, state, &div_ok/2)
  defp duration({:pow, left, right}, state), do: combine(left, right, state, &pow_ok/2)

  defp exponential(lambda, state) do
    {uniform, state} = Rng.open_uniform(state)
    {:ok, -:math.log(uniform) / lambda, state}
  end

  defp uniform(low, high, state) do
    {draw, state} = Rng.open_uniform(state)
    {:ok, low + (high - low) * draw, state}
  end

  defp lognormal(mean, deviation, state) do
    {z, state} = Rng.normal(state)

    with {:ok, product} <- mul_ok(deviation, z),
         {:ok, argument} <- add_ok(mean, product),
         {:ok, value} <- exp_ok(argument) do
      {:ok, value, state}
    end
  end

  defp gamma(shape, scale, state) do
    Gamma.sample(shape, scale, state)
  end

  defp binomial(0, _probability, total, state), do: {:ok, total, state}

  defp binomial(left, probability, total, state) do
    {uniform, state} = Rng.uniform(state)
    add = if uniform <= probability, do: 1.0, else: 0.0
    binomial(left - 1, probability, total + add, state)
  end

  defp combine(left, right, state, fun) do
    with {:ok, left_value, state} <- duration(left, state),
         {:ok, right_value, state} <- duration(right, state),
         {:ok, value} <- fun.(left_value, right_value) do
      {:ok, value, state}
    end
  end

  defp expectation(:none), do: {:ok, 0.0}
  defp expectation({:number, value}), do: {:ok, value * 1.0}
  defp expectation({:bernoulli, _probability}), do: {:ok, 1.0}
  defp expectation({:exponential, lambda}), do: div_ok(1.0, lambda)
  defp expectation({:binomial, trials, probability}), do: mul_ok(trials * 1.0, probability)
  defp expectation({:gamma, shape, scale}), do: mul_ok(shape, scale)

  defp expectation({:uniform, low, high}) do
    with {:ok, sum} <- add_ok(low, high) do
      div_ok(sum, 2.0)
    end
  end

  defp expectation({:lognormal, mean, deviation}) do
    with {:ok, square} <- mul_ok(deviation, deviation),
         {:ok, half} <- div_ok(square, 2.0),
         {:ok, argument} <- add_ok(mean, half) do
      exp_ok(argument)
    end
  end

  defp expectation({:add, left, right}), do: binary(left, right, &add_ok/2)
  defp expectation({:mul, left, right}), do: binary(left, right, &mul_ok/2)
  defp expectation({:div, left, right}), do: binary(left, right, &div_ok/2)
  defp expectation({:pow, left, right}), do: binary(left, right, &pow_ok/2)

  defp binary(left, right, fun) do
    with {:ok, left} <- expectation(left), {:ok, right} <- expectation(right) do
      fun.(left, right)
    end
  end

  defp add_ok(left, right) when left > 0 and right > @max_finite - left, do: overflow()
  defp add_ok(left, right) when left < 0 and right < -@max_finite - left, do: overflow()
  defp add_ok(left, right), do: {:ok, left + right}

  defp mul_ok(left, right) do
    if mul_overflow?(abs(left), abs(right)), do: overflow(), else: {:ok, left * right}
  end

  defp mul_overflow?(left, _right) when left == 0.0, do: false
  defp mul_overflow?(left, right) when left >= 1.0, do: right > @max_finite / left
  defp mul_overflow?(left, right) when right >= 1.0, do: left > @max_finite / right
  defp mul_overflow?(_left, _right), do: false

  defp div_ok(_left, right) when right == 0.0, do: overflow()
  defp div_ok(left, right) when abs(right) >= 1.0, do: {:ok, left / right}

  defp div_ok(left, right) do
    if abs(left) > @max_finite * abs(right), do: overflow(), else: {:ok, left / right}
  end

  defp pow_ok(left, right) when left == 0.0 and right > 0, do: {:ok, 0.0}
  defp pow_ok(left, _right) when left == 0.0 or left < 0, do: overflow()

  defp pow_ok(left, right) do
    with {:ok, argument} <- mul_ok(right, :math.log(left)) do
      if argument > @max_exp, do: overflow(), else: {:ok, :math.pow(left, right)}
    end
  end

  defp exp_ok(argument) when argument > @max_exp, do: overflow()
  defp exp_ok(argument), do: {:ok, :math.exp(argument)}

  defp overflow, do: {:error, "a time-to-compromise sample is not finite"}

  defp finite(value) when is_float(value) and value >= 0 and value <= @max_finite,
    do: {:ok, value}

  defp finite(_value), do: overflow()

  defp expression(%{"type" => "number", "value" => value}) when is_number(value) and value < 0 do
    {:error, "a negative time-to-compromise constant is rejected"}
  end

  defp expression(%{"type" => "number", "value" => value}) when is_number(value) do
    {:ok, {:number, value * 1.0}}
  end

  defp expression(%{"type" => "subtraction"}) do
    {:error, "time-to-compromise subtraction is rejected because a sample can be negative"}
  end

  defp expression(%{"type" => type, "lhs" => left, "rhs" => right})
       when type in ~w(addition multiplication division exponentiation) do
    with {:ok, left} <- expression(left), {:ok, right} <- expression(right) do
      {:ok, {operator(type), left, right}}
    end
  end

  defp expression(%{"type" => "function", "name" => name, "arguments" => arguments}) do
    function(name, arguments)
  end

  defp expression(other), do: {:error, "time-to-compromise #{inspect(other)} cannot be sampled"}

  defp binomial(trials, probability) do
    whole = trunc(trials)

    cond do
      whole != trials or whole <= 0 ->
        {:error, "binomial trials must be a positive integer"}

      whole > @binomial_cap ->
        {:error, "binomial trials above #{@binomial_cap} are rejected"}

      true ->
        binomial_probability(whole, probability)
    end
  end

  defp binomial_probability(whole, probability) do
    case probability_range(probability, "Binomial") do
      :ok -> {:ok, {:binomial, whole, probability * 1.0}}
      {:error, message} -> {:error, message}
    end
  end

  defp probability_range(probability, name) do
    Rules.range(probability, 0, 1, "0 <= probability <= 1", name)
  end

  defp operator("addition"), do: :add
  defp operator("multiplication"), do: :mul
  defp operator("division"), do: :div
  defp operator("exponentiation"), do: :pow

  defp function(name, []) when is_map_key(@named, name), do: {:ok, Map.fetch!(@named, name)}

  defp function(name, _arguments) when name in @unsupported do
    {:error, "distribution #{name} is not sampled"}
  end

  defp function("Bernoulli", [probability]) when is_number(probability) do
    case probability_range(probability, "Bernoulli") do
      :ok -> {:ok, {:bernoulli, probability * 1.0}}
      {:error, message} -> {:error, message}
    end
  end

  defp function("Exponential", [lambda]) when is_number(lambda) and lambda > 0 do
    {:ok, {:exponential, lambda * 1.0}}
  end

  defp function("Binomial", [trials, probability])
       when is_number(trials) and is_number(probability) do
    binomial(trials, probability)
  end

  defp function("Binomial", _arguments) do
    {:error, "binomial trials must be a positive integer"}
  end

  defp function("Gamma", [shape, scale])
       when is_number(shape) and shape > 0 and is_number(scale) and scale > 0 do
    {:ok, {:gamma, shape * 1.0, scale * 1.0}}
  end

  defp function("LogNormal", [mean, deviation])
       when is_number(mean) and is_number(deviation) and deviation > 0 do
    {:ok, {:lognormal, mean * 1.0, deviation * 1.0}}
  end

  defp function("Uniform", [low, _high]) when is_number(low) and low < 0 do
    {:error, "a uniform time-to-compromise with a negative bound is rejected"}
  end

  defp function("Uniform", [low, high]) when is_number(low) and is_number(high) and low <= high do
    {:ok, {:uniform, low * 1.0, high * 1.0}}
  end

  defp function(name, _arguments), do: {:error, "distribution #{name} cannot be sampled"}
end
