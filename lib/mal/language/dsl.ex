defmodule MAL.Language.DSL do
  @moduledoc """
  The `use MAL.Language` declaration syntax.

  Atoms used as names are converted to binaries with `Atom.to_string/1`.
  Cardinalities are `:star` or `"*"` (minimum 0, no maximum), an integer
  (that exact count), or `{min, max}` where `max` may be `:star` or `nil`.
  """

  @doc """
  Declares defines. `define id: "example", version: "1.0.0"` is the usual pair.
  """
  @spec define(keyword()) :: Macro.t()
  defmacro define(pairs) when is_list(pairs) do
    span = span(__CALLER__)

    entries =
      Enum.map(pairs, fn {key, value} ->
        key = name!(key)
        value = text!(value)

        quote do
          @mal_defines {unquote(key), unquote(value), unquote(span)}
        end
      end)

    quote do
      (unquote_splicing(entries))
    end
  end

  @doc """
  Declares a category and the assets in its block.
  """
  @spec category(String.t() | atom(), keyword()) :: Macro.t()
  defmacro category(name, do: body) do
    name = name!(name)
    span = span(__CALLER__)

    quote do
      Module.put_attribute(__MODULE__, :mal_assets_tmp, [])
      unquote(body)
      assets = Module.get_attribute(__MODULE__, :mal_assets_tmp) |> Enum.reverse()
      @mal_categories {unquote(name), assets, unquote(span)}
    end
  end

  @doc """
  Declares an asset and the steps in its block.
  """
  @spec asset(String.t() | atom(), keyword()) :: Macro.t()
  defmacro asset(name, do: body) do
    name = name!(name)
    span = span(__CALLER__)

    quote do
      Module.put_attribute(__MODULE__, :mal_steps_tmp, [])
      unquote(body)
      steps = Module.get_attribute(__MODULE__, :mal_steps_tmp) |> Enum.reverse()
      assets = Module.get_attribute(__MODULE__, :mal_assets_tmp) || []

      Module.put_attribute(__MODULE__, :mal_assets_tmp, [
        {unquote(name), steps, unquote(span)} | assets
      ])
    end
  end

  @doc """
  Declares an `:or` or `:and` step.

  Pass `reaches:` with a list of step names or `role.step` strings, or
  use a block of `reaches/1` calls.
  """
  @spec step(String.t() | atom(), atom(), keyword()) :: Macro.t()
  defmacro step(name, kind, opts \\ []) do
    name = name!(name)
    kind = kind!(kind)
    span = span(__CALLER__)

    if Keyword.has_key?(opts, :do) do
      body = Keyword.fetch!(opts, :do)

      quote do
        Module.put_attribute(__MODULE__, :mal_reaches_tmp, [])
        unquote(body)
        reaches = Module.get_attribute(__MODULE__, :mal_reaches_tmp) |> Enum.reverse()
        steps = Module.get_attribute(__MODULE__, :mal_steps_tmp) || []

        Module.put_attribute(__MODULE__, :mal_steps_tmp, [
          {unquote(name), unquote(kind), reaches, unquote(span)} | steps
        ])
      end
    else
      reaches =
        opts
        |> Keyword.get(:reaches, [])
        |> Enum.map(&reach_tuple(&1, span))

      quote do
        steps = Module.get_attribute(__MODULE__, :mal_steps_tmp) || []

        Module.put_attribute(__MODULE__, :mal_steps_tmp, [
          {unquote(name), unquote(kind), unquote(Macro.escape(reaches)), unquote(span)} | steps
        ])
      end
    end
  end

  @doc """
  Adds one reach target inside a `step/3` block. Use `role.step` for a hop.
  """
  @spec reaches(String.t()) :: Macro.t()
  defmacro reaches(target) do
    tuple = reach_tuple(target, span(__CALLER__))

    quote do
      reaches = Module.get_attribute(__MODULE__, :mal_reaches_tmp) || []
      Module.put_attribute(__MODULE__, :mal_reaches_tmp, [unquote(Macro.escape(tuple)) | reaches])
    end
  end

  @doc """
  Declares an association.

  Each end is `{asset, role, cardinality}`.
  """
  @spec association(String.t() | atom(), tuple(), tuple()) :: Macro.t()
  defmacro association(name, left, right) do
    name = name!(name)
    span = span(__CALLER__)
    left = endpoint_tuple(left, span)
    right = endpoint_tuple(right, span)

    quote do
      @mal_associations {unquote(name), unquote(Macro.escape(left)), unquote(Macro.escape(right)),
                         unquote(span)}
    end
  end

  defp span(env), do: {env.file, env.line}

  defp name!(value) when is_binary(value), do: value
  defp name!(value) when is_atom(value), do: Atom.to_string(value)

  defp name!(value) do
    raise ArgumentError, "MAL names must be binaries or atoms, got: #{inspect(value)}"
  end

  defp text!(value) when is_binary(value), do: value

  defp text!(value) do
    raise ArgumentError, "define values must be binaries, got: #{inspect(value)}"
  end

  defp kind!(:or), do: :or
  defp kind!(:and), do: :and

  defp kind!(value) do
    raise ArgumentError, "attack step kind must be :or or :and, got: #{inspect(value)}"
  end

  defp reach_tuple(target, span) when is_binary(target) do
    case String.split(target, ".", parts: 2) do
      [step] -> {nil, step, span}
      [role, step] -> {role, step, span}
    end
  end

  defp endpoint_tuple({:{}, _, [asset, role, cardinality]}, span) do
    {min, max} = cardinality!(cardinality)
    {name!(asset), name!(role), min, max, span}
  end

  defp cardinality!(:star), do: {0, nil}
  defp cardinality!("*"), do: {0, nil}
  defp cardinality!(count) when is_integer(count) and count >= 0, do: {count, count}
  defp cardinality!({min, :star}) when is_integer(min) and min >= 0, do: {min, nil}
  defp cardinality!({min, nil}) when is_integer(min) and min >= 0, do: {min, nil}

  defp cardinality!({min, max})
       when is_integer(min) and is_integer(max) and min >= 0 and max >= 0,
       do: {min, max}

  defp cardinality!(value) do
    raise ArgumentError, "invalid association cardinality: #{inspect(value)}"
  end
end
