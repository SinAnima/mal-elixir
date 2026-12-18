defmodule MAL.Simulation.Options do
  @moduledoc false

  alias MAL.Simulation.Error

  @max_trials 100_000
  @max_work 2_000_000
  @default_trials 1_000

  @doc false
  @spec validate(keyword()) :: {:ok, map()} | {:error, [Error.t()]}
  def validate(opts) when is_list(opts) do
    with :ok <- known(opts),
         {:ok, policy} <- policy(Keyword.get(opts, :policy, :parallel)),
         {:ok, trials} <- trials(Keyword.get(opts, :trials, @default_trials)),
         {:ok, seed} <- seed(Keyword.get(opts, :seed, 0)),
         {:ok, horizon} <- horizon(Keyword.get(opts, :horizon, :infinity)),
         {:ok, horizons} <- horizons(Keyword.get(opts, :horizons), horizon),
         {:ok, workers} <- workers(Keyword.get(opts, :workers, 1)),
         {:ok, defenses} <- defenses(Keyword.get(opts, :defenses, %{})) do
      {:ok,
       %{
         policy: policy,
         trials: trials,
         seed: seed,
         horizon: horizon,
         horizons: horizons,
         workers: workers,
         defenses: defenses,
         targets: Keyword.get(opts, :targets, :all)
       }}
    end
  end

  def validate(_opts), do: {:error, [error("simulation options must be a keyword list")]}

  @doc false
  @spec work(pos_integer(), pos_integer(), non_neg_integer()) :: :ok | {:error, [Error.t()]}
  def work(trials, scenarios, units) when trials * scenarios * units > @max_work do
    {:error,
     [
       error(
         "trial count times scenario count times sampled nodes and binomial draws is above #{@max_work}"
       )
     ]}
  end

  def work(_trials, _scenarios, _units), do: :ok

  defp known(opts) do
    allowed = [:policy, :trials, :seed, :horizon, :horizons, :workers, :defenses, :targets]
    extra = Keyword.keys(opts) -- allowed

    if extra == [] do
      :ok
    else
      {:error, [error("unknown simulation option #{inspect(hd(extra))}")]}
    end
  end

  defp policy(:parallel), do: {:ok, :parallel}

  defp policy(other),
    do: {:error, [error("policy #{inspect(other)} is unsupported; the only policy is :parallel")]}

  defp trials(value) when is_integer(value) and value > 0 and value <= @max_trials,
    do: {:ok, value}

  defp trials(value) when is_integer(value) and value > @max_trials do
    {:error, [error("trial count is above #{@max_trials}")]}
  end

  defp trials(_value), do: {:error, [error("trial count must be a positive integer")]}

  defp seed(value) when is_integer(value), do: {:ok, value}
  defp seed(_value), do: {:error, [error("seed must be an integer")]}

  defp horizon(:infinity), do: {:ok, :infinity}
  defp horizon(value) when is_number(value) and value >= 0, do: {:ok, value * 1.0}

  defp horizon(_value),
    do: {:error, [error("horizon must be :infinity or a non-negative number")]}

  defp horizons(nil, :infinity), do: {:ok, []}
  defp horizons(nil, horizon), do: {:ok, [horizon]}

  defp horizons(values, _horizon) when is_list(values) and values != [] do
    if Enum.all?(values, &horizon_number?/1) do
      {:ok, values |> Enum.map(&(&1 * 1.0)) |> Enum.sort() |> Enum.uniq()}
    else
      {:error, [error("horizons must be a non-empty list of non-negative numbers")]}
    end
  end

  defp horizons(_values, _horizon),
    do: {:error, [error("horizons must be a non-empty list of non-negative numbers")]}

  defp horizon_number?(value), do: is_number(value) and value >= 0

  defp workers(value) when is_integer(value) and value > 0 do
    cap = max(4, System.schedulers_online() * 4)

    if value <= cap do
      {:ok, value}
    else
      {:error, [error("worker count is above #{cap}")]}
    end
  end

  defp workers(_value), do: {:error, [error("worker count must be a positive integer")]}

  defp defenses(value) when is_map(value) do
    if Enum.all?(value, &defense_pair?/1) do
      {:ok, value}
    else
      {:error, [error("a defense override must map a node id to a probability from 0 to 1")]}
    end
  end

  defp defenses(_value), do: {:error, [error("defense overrides must be a map")]}

  defp defense_pair?({id, value})
       when is_integer(id) and is_number(value) and value >= 0 and value <= 1 do
    true
  end

  defp defense_pair?(_pair), do: false

  defp error(message), do: %Error{construct: "simulation", message: message}
end
