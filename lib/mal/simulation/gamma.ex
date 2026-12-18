defmodule MAL.Simulation.Gamma do
  @moduledoc false

  alias MAL.Simulation.Rng

  @retries 128
  @pow_limit 1.0e102

  @doc false
  @spec sample(float(), float(), :rand.state(), non_neg_integer()) ::
          {:ok, float(), :rand.state()} | {:error, String.t()}
  def sample(shape, scale, state, retries \\ @retries)

  def sample(shape, scale, state, retries) when shape > 0 and scale > 0 and shape < 1 do
    with {:ok, drawn, state} <- sample(shape + 1, 1.0, state, retries) do
      {uniform, state} = Rng.open_uniform(state)
      {:ok, scale * drawn * :math.pow(uniform, 1 / shape), state}
    end
  end

  def sample(shape, scale, state, retries) when shape > 0 and scale > 0 do
    marsaglia(shape, scale, state, retries)
  end

  defp marsaglia(_shape, _scale, _state, 0),
    do: {:error, "a time-to-compromise sample is not finite"}

  defp marsaglia(shape, scale, state, left) do
    d = shape - 1 / 3
    c = 1 / :math.sqrt(9 * d)
    {z, state} = Rng.normal(state)
    base = 1 + c * z
    attempt(shape, scale, state, left, d, z, base)
  end

  defp attempt(shape, scale, state, left, _d, _z, base) when abs(base) > @pow_limit do
    marsaglia(shape, scale, state, left - 1)
  end

  defp attempt(shape, scale, state, left, d, z, base) do
    cubed = :math.pow(base, 3)
    accept(shape, scale, state, left, d, z, cubed)
  end

  defp accept(shape, scale, state, left, _d, _z, cubed) when cubed <= 0 do
    marsaglia(shape, scale, state, left - 1)
  end

  defp accept(shape, scale, state, left, d, z, cubed) do
    {uniform, state} = Rng.open_uniform(state)
    bound = 0.5 * z * z + d * (1 - cubed + :math.log(cubed))

    if :math.log(uniform) < bound do
      {:ok, d * cubed * scale, state}
    else
      marsaglia(shape, scale, state, left - 1)
    end
  end
end
