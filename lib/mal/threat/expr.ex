defmodule MAL.Threat.Expr do
  @moduledoc false

  import NimbleParsec

  @allowed_calls ~w(hasDataLeaks checkTLSVersion)

  @doc false
  @spec supported?(term()) :: :ok | {:error, String.t()}
  def supported?(ast), do: scan(ast)

  @doc false
  @spec parse(String.t()) :: {:ok, term()} | {:error, String.t()}
  def parse(source) when is_binary(source) do
    case condition(source) do
      {:ok, [ast], "", _, _, _} -> {:ok, ast}
      {:ok, _, rest, _, _, _} -> {:error, "trailing input: #{inspect(rest)}"}
      {:error, message, _, _, _, _} -> {:error, message}
    end
  end

  defparsecp(:condition, parsec(:ws) |> parsec(:or_expr) |> parsec(:ws) |> eos())

  defcombinatorp(
    :or_expr,
    parsec(:and_expr)
    |> repeat(parsec(:or_op) |> parsec(:and_expr))
    |> reduce({:fold_op, [:or]})
  )

  defcombinatorp(
    :and_expr,
    parsec(:not_expr)
    |> repeat(parsec(:and_op) |> parsec(:not_expr))
    |> reduce({:fold_op, [:and]})
  )

  defcombinatorp(
    :not_expr,
    choice([
      parsec(:not_op) |> parsec(:not_expr) |> reduce({:wrap_not, []}),
      parsec(:cmp_expr)
    ])
  )

  defcombinatorp(
    :cmp_expr,
    parsec(:primary)
    |> optional(parsec(:cmp_tail))
    |> reduce({:fold_cmp, []})
  )

  defcombinatorp(
    :primary,
    choice([
      parsec(:any_expr),
      parsec(:group),
      parsec(:string_lit),
      parsec(:bool_lit),
      parsec(:int_lit),
      parsec(:ref)
    ])
  )

  defcombinatorp(
    :any_expr,
    ignore(parsec(:word_any))
    |> ignore(parsec(:ws))
    |> ignore(string("("))
    |> ignore(parsec(:ws))
    |> parsec(:or_expr)
    |> ignore(parsec(:ws))
    |> ignore(parsec(:word_for))
    |> ignore(parsec(:ws))
    |> parsec(:ident)
    |> ignore(parsec(:ws))
    |> ignore(parsec(:word_in))
    |> ignore(parsec(:ws))
    |> parsec(:or_expr)
    |> ignore(parsec(:ws))
    |> ignore(string(")"))
    |> reduce({:wrap_any, []})
  )

  defcombinatorp(
    :group,
    ignore(string("("))
    |> ignore(parsec(:ws))
    |> parsec(:or_expr)
    |> repeat(parsec(:comma_expr))
    |> ignore(parsec(:ws))
    |> ignore(string(")"))
    |> reduce({:fold_group, []})
  )

  defcombinatorp(
    :ref,
    parsec(:ident)
    |> repeat(choice([parsec(:dot_ident), parsec(:call_args)]))
    |> reduce({:fold_ref, []})
  )

  defcombinatorp(
    :string_lit,
    choice([
      ignore(string("'"))
      |> repeat(choice([string("\\'") |> replace(?'), utf8_char(not: ?')]))
      |> ignore(string("'")),
      ignore(string("\""))
      |> repeat(choice([string("\\\"") |> replace(?"), utf8_char(not: ?")]))
      |> ignore(string("\""))
    ])
    |> reduce({List, :to_string, []})
    |> unwrap_and_tag(:string)
  )

  defcombinatorp(
    :bool_lit,
    choice([
      replace(parsec(:word_true), true),
      replace(parsec(:word_false), false),
      replace(parsec(:word_none), nil)
    ])
    |> unwrap_and_tag(:bool)
  )

  defcombinatorp(:int_lit, integer(min: 1) |> unwrap_and_tag(:int))

  defcombinatorp(:ws, repeat(ascii_char([?\s, ?\t, ?\n, ?\r])))

  defcombinatorp(
    :or_op,
    ignore(parsec(:ws)) |> ignore(parsec(:word_or)) |> ignore(parsec(:ws))
  )

  defcombinatorp(
    :and_op,
    ignore(parsec(:ws)) |> ignore(parsec(:word_and)) |> ignore(parsec(:ws))
  )

  defcombinatorp(:not_op, ignore(parsec(:word_not)) |> ignore(parsec(:ws)))

  defcombinatorp(
    :cmp_tail,
    ignore(parsec(:ws))
    |> choice([
      replace(parsec(:word_is), :is),
      replace(string("=="), :eq),
      replace(string("!="), :neq),
      replace(string("<"), :lt),
      replace(parsec(:word_in), :in)
    ])
    |> ignore(parsec(:ws))
    |> parsec(:primary)
  )

  defcombinatorp(
    :comma_expr,
    ignore(parsec(:ws))
    |> ignore(string(","))
    |> ignore(parsec(:ws))
    |> parsec(:or_expr)
  )

  defcombinatorp(:dot_ident, ignore(string(".")) |> parsec(:ident) |> unwrap_and_tag(:dot))

  defcombinatorp(
    :call_args,
    ignore(string("("))
    |> ignore(parsec(:ws))
    |> optional(parsec(:arg_list))
    |> ignore(parsec(:ws))
    |> ignore(string(")"))
    |> tag(:call)
  )

  defcombinatorp(:arg_list, parsec(:or_expr) |> repeat(parsec(:comma_expr)))

  defcombinatorp(
    :ident,
    ascii_string([?A..?Z, ?a..?z, ?_], 1)
    |> optional(ascii_string([?A..?Z, ?a..?z, ?0..?9, ?_], min: 1))
    |> reduce({Enum, :join, []})
  )

  defcombinatorp(:word_or, string("or") |> lookahead_not(parsec(:ident_cont)))
  defcombinatorp(:word_and, string("and") |> lookahead_not(parsec(:ident_cont)))
  defcombinatorp(:word_not, string("not") |> lookahead_not(parsec(:ident_cont)))
  defcombinatorp(:word_is, string("is") |> lookahead_not(parsec(:ident_cont)))
  defcombinatorp(:word_in, string("in") |> lookahead_not(parsec(:ident_cont)))
  defcombinatorp(:word_any, string("any") |> lookahead_not(parsec(:ident_cont)))
  defcombinatorp(:word_for, string("for") |> lookahead_not(parsec(:ident_cont)))
  defcombinatorp(:word_true, string("True") |> lookahead_not(parsec(:ident_cont)))
  defcombinatorp(:word_false, string("False") |> lookahead_not(parsec(:ident_cont)))
  defcombinatorp(:word_none, string("None") |> lookahead_not(parsec(:ident_cont)))
  defcombinatorp(:ident_cont, ascii_char([?A..?Z, ?a..?z, ?0..?9, ?_]))

  defp fold_op([first | rest], op), do: Enum.reduce(rest, first, &{op, &2, &1})

  defp wrap_not([expr]), do: {:not, expr}

  defp fold_cmp([left]), do: left
  defp fold_cmp([left, op, right]), do: {op, left, right}

  defp wrap_any([body, var, collection]), do: {:any, var, collection, body}

  defp fold_group([only]), do: only
  defp fold_group(items), do: {:tuple, items}

  defp fold_ref([name | steps]) do
    {path, args} =
      Enum.reduce(steps, {[name], :none}, fn
        {:dot, part}, {path, :none} -> {path ++ [part], :none}
        {:call, call_args}, {path, :none} -> {path, List.wrap(call_args)}
      end)

    case args do
      :none ->
        ref_path(path)

      call_args ->
        method = List.last(path)
        receiver = ref_path(Enum.drop(path, -1))
        {:call, receiver, method, call_args}
    end
  end

  defp ref_path(["target" | rest]), do: {:attr, ["target" | rest]}

  defp ref_path([enum, member])
       when enum in ~w(Lifetime Classification TLSVersion DatastoreType Action) do
    {:enum, enum, member}
  end

  defp ref_path(path), do: {:attr, path}

  defp scan({:call, receiver, name, args}) do
    if name in @allowed_calls do
      with :ok <- scan(receiver), do: scan_list(args)
    else
      {:error, "unsupported call #{name}/#{length(args)}"}
    end
  end

  defp scan({op, left, right}) when op in [:and, :or, :is, :eq, :neq, :lt, :in] do
    with :ok <- scan(left), do: scan(right)
  end

  defp scan({:not, expr}), do: scan(expr)

  defp scan({:any, _var, collection, body}) do
    with :ok <- scan(collection), do: scan(body)
  end

  defp scan({:tuple, items}), do: scan_list(items)
  defp scan({:attr, _}), do: :ok
  defp scan({:bool, _}), do: :ok
  defp scan({:string, _}), do: :ok
  defp scan({:int, _}), do: :ok
  defp scan({:enum, _, _}), do: :ok
  defp scan(other), do: {:error, "unsupported expression #{inspect(other)}"}

  defp scan_list(items) do
    Enum.reduce_while(items, :ok, fn item, :ok ->
      case scan(item) do
        :ok -> {:cont, :ok}
        {:error, _} = error -> {:halt, error}
      end
    end)
  end
end
