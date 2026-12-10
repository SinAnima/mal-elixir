defmodule MAL.Fold do
  @moduledoc false

  @doc false
  @spec collect([{:ok, term()} | {:error, term()}]) :: {:ok, [term()]} | {:error, term()}
  def collect(items) do
    case reduce(items, [], fn
           {:ok, value}, acc -> {:ok, [value | acc]}
           {:error, errors}, _acc -> {:error, errors}
         end) do
      {:ok, acc} -> {:ok, Enum.reverse(acc)}
      {:error, _} = error -> error
    end
  end

  @doc false
  @spec reduce(Enumerable.t(), acc, (term(), acc -> {:ok, acc} | {:error, term()})) ::
          {:ok, acc} | {:error, term()}
        when acc: term()
  def reduce(enum, acc, fun) do
    Enum.reduce_while(enum, {:ok, acc}, fn item, {:ok, acc} ->
      case fun.(item, acc) do
        {:ok, acc} -> {:cont, {:ok, acc}}
        {:error, errors} -> {:halt, {:error, errors}}
      end
    end)
  end
end
