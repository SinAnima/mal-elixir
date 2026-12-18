defmodule MAL.Simulation.Rng do
  @moduledoc false

  @doc false
  @spec state(integer(), non_neg_integer(), non_neg_integer()) :: :rand.state()
  def state(seed, trial, node_id)
      when is_integer(seed) and is_integer(trial) and trial >= 0 and is_integer(node_id) and
             node_id >= 0 do
    :rand.seed_s(
      :exsss,
      {hash(seed, trial, node_id, 1), hash(seed, trial, node_id, 2),
       hash(seed, trial, node_id, 3)}
    )
  end

  @doc false
  @spec uniform(:rand.state()) :: {float(), :rand.state()}
  def uniform(state), do: :rand.uniform_s(state)

  @doc false
  @spec open_uniform(:rand.state()) :: {float(), :rand.state()}
  def open_uniform(state) do
    {draw, state} = :rand.uniform_s(state)
    {shift(draw), state}
  end

  @doc false
  @spec shift(float()) :: float()
  def shift(draw), do: 1.0 - draw

  @doc false
  @spec normal(:rand.state()) :: {float(), :rand.state()}
  def normal(state), do: :rand.normal_s(state)

  defp hash(seed, trial, node_id, salt) do
    :erlang.phash2({seed, trial, node_id, salt})
  end
end
