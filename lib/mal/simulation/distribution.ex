defmodule MAL.Simulation.Distribution do
  @moduledoc false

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

  @doc false
  @spec expected_duration(tree()) :: float()
  def expected_duration(:none), do: 0.0
  def expected_duration({:number, value}), do: value * 1.0
  def expected_duration({:bernoulli, _probability}), do: 1.0
  def expected_duration({:exponential, lambda}), do: 1.0 / lambda
  def expected_duration({:binomial, trials, probability}), do: trials * probability
  def expected_duration({:gamma, shape, scale}), do: shape * scale

  def expected_duration({:lognormal, mean, deviation}),
    do: :math.exp(mean + deviation * deviation / 2)

  def expected_duration({:uniform, low, high}), do: (low + high) / 2

  def expected_duration({:add, left, right}),
    do: expected_duration(left) + expected_duration(right)

  def expected_duration({:mul, left, right}),
    do: expected_duration(left) * expected_duration(right)

  def expected_duration({:div, left, right}),
    do: expected_duration(left) / expected_duration(right)

  def expected_duration({:pow, left, right}),
    do: :math.pow(expected_duration(left), expected_duration(right))

  @doc false
  @spec exists?(tree(), :rand.state()) :: {boolean(), :rand.state()}
  def exists?(tree, state), do: coins(tree, true, state)

  @doc false
  @spec exists_bits(tree(), [boolean()]) :: boolean()
  def exists_bits(tree, bits) do
    {result, []} = bits(tree, bits)
    result
  end

  defp bits({:bernoulli, probability}, [bit | rest]) when probability > 0 and probability < 1 do
    {bit, rest}
  end

  defp bits({:bernoulli, probability}, bits) when probability == 0, do: {false, bits}
  defp bits({:bernoulli, probability}, bits) when probability == 1, do: {true, bits}

  defp bits({op, left, right}, bits) when op in [:add, :mul, :div, :pow] do
    {left_ok, bits} = bits(left, bits)
    {right_ok, bits} = bits(right, bits)
    {left_ok and right_ok, bits}
  end

  defp bits(_tree, bits), do: {true, bits}

  @doc false
  @spec sample_duration(tree(), :rand.state()) ::
          {:ok, float(), :rand.state()} | {:error, String.t()}
  def sample_duration(tree, state) do
    case duration(tree, state) do
      {:ok, value, state} -> checked(value, state)
      :error -> {:error, "a time-to-compromise sample is not finite"}
    end
  end

  @doc false
  @spec bernoulli_gates(tree()) :: [float()]
  def bernoulli_gates(:none), do: []
  def bernoulli_gates({:bernoulli, probability}), do: [probability * 1.0]

  def bernoulli_gates({op, left, right}) when op in [:add, :mul, :div, :pow] do
    bernoulli_gates(left) ++ bernoulli_gates(right)
  end

  def bernoulli_gates(_tree), do: []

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
  defp duration({:add, left, right}, state), do: combine(left, right, state, &+/2)
  defp duration({:mul, left, right}, state), do: combine(left, right, state, &*/2)
  defp duration({:div, left, right}, state), do: divide(left, right, state)
  defp duration({:pow, left, right}, state), do: combine(left, right, state, &:math.pow/2)

  defp exponential(lambda, state) do
    {uniform, state} = Rng.uniform(state)
    {:ok, -:math.log(uniform) / lambda, state}
  end

  defp uniform(low, high, state) do
    {draw, state} = Rng.uniform(state)
    {:ok, low + (high - low) * draw, state}
  end

  defp lognormal(mean, deviation, state) do
    {z, state} = Rng.normal(state)
    {:ok, :math.exp(mean + deviation * z), state}
  end

  defp gamma(shape, scale, state) do
    case Gamma.sample(shape, scale, state) do
      {:ok, value, state} -> {:ok, value, state}
      :error -> :error
    end
  end

  defp binomial(0, _probability, total, state), do: {:ok, total, state}

  defp binomial(left, probability, total, state) do
    {uniform, state} = Rng.uniform(state)
    add = if uniform <= probability, do: 1.0, else: 0.0
    binomial(left - 1, probability, total + add, state)
  end

  defp combine(left, right, state, fun) do
    with {:ok, left_value, state} <- duration(left, state),
         {:ok, right_value, state} <- duration(right, state) do
      {:ok, fun.(left_value, right_value), state}
    end
  end

  defp divide(left, right, state) do
    with {:ok, left_value, state} <- duration(left, state),
         {:ok, right_value, state} <- duration(right, state) do
      if right_value == 0.0 do
        :error
      else
        {:ok, left_value / right_value, state}
      end
    end
  end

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
        {:ok, {:binomial, whole, probability * 1.0}}
    end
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
    {:ok, {:bernoulli, probability * 1.0}}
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
