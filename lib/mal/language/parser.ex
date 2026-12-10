defmodule MAL.Language.Parser do
  @moduledoc false

  import NimbleParsec

  alias MAL.Language.Asset
  alias MAL.Language.Association
  alias MAL.Language.AttackStep
  alias MAL.Language.Cardinality
  alias MAL.Language.Category
  alias MAL.Language.Define
  alias MAL.Language.Endpoint
  alias MAL.Language.Error
  alias MAL.Language.Expr
  alias MAL.Language.Span
  alias MAL.Language.TTC

  @doc """
  Parses `source`.

  ## Arguments

  `source` is MAL text.

  ## Options

  `:file` is stored on spans and may be `nil`.

  ## Returns

  `{:ok, raw, errors}` when the text is grammatically a document.
  `raw` is a map with `:defines`, `:categories`, `:associations`, and
  `:includes`. `errors` holds unsupported constructs and is empty when
  the text is in the accepted grammar. `{:error, errors}` when the text is not grammatically
  valid. Unsupported constructs found before the failure are included,
  and the last error is the syntax error at the furthest point reached.

  Call `MAL.Language.load_string/2` to parse and validate.

  ## Examples

      iex> {:ok, raw, []} = MAL.Language.Parser.parse(~s(#id: "x"\\n))
      iex> hd(raw.defines).value
      "x"

      iex> {:ok, raw, []} = MAL.Language.Parser.parse(~s(#id: "x"\\n), file: "lang.mal")
      iex> hd(raw.defines).span.file
      "lang.mal"

      iex> {:ok, raw, []} = MAL.Language.Parser.parse(~s(include "other.mal"\\n))
      iex> elem(hd(raw.includes), 0)
      "other.mal"

      iex> {:error, [error]} = MAL.Language.Parser.parse("!!!\\n")
      iex> error.construct
      "syntax"

  """
  @spec parse(String.t(), keyword()) ::
          {:ok, map(), [Error.t()]} | {:error, [Error.t()]}
  def parse(source, opts \\ []) when is_binary(source) do
    trail = :ets.new(:mal_parse_trail, [:set, :private])
    :ets.insert(trail, {:furthest, %{offset: -1}})

    context = %{
      file: Keyword.get(opts, :file),
      errors: [],
      span_stack: [],
      trail: trail
    }

    try do
      case document(source, context: context) do
        {:ok, [raw], "", context, _line, _offset} ->
          {:ok, raw, Enum.reverse(context.errors)}

        {:error, reason, _rest, context, {line, line_start}, offset} ->
          syntax = syntax_error(context, reason, line, line_start, offset)
          {:error, Enum.reverse(context.errors) ++ [syntax]}
      end
    after
      :ets.delete(trail)
    end
  end

  defp mark_start(rest, acc, context, {line, line_start}, offset) do
    column = offset - line_start + 1
    context = remember(context, {line, line_start}, offset, "syntax error")
    {rest, acc, %{context | span_stack: [{line, column} | context.span_stack]}}
  end

  # NimbleParsec restores context when a choice fails, so the furthest
  # failure is stored in an ETS table held by the context.
  defp remember(context, {line, line_start}, offset, expected) do
    column = offset - line_start + 1

    case :ets.lookup(context.trail, :furthest) do
      [{:furthest, %{offset: previous}}] when offset >= previous ->
        :ets.insert(context.trail, {
          :furthest,
          %{offset: offset, line: line, column: column, expected: expected}
        })

      _other ->
        :ok
    end

    context
  end

  defp syntax_error(context, reason, line, line_start, offset) do
    fallback = %{
      offset: offset,
      line: line,
      column: offset - line_start + 1,
      expected: "syntax error: #{reason}"
    }

    chosen =
      case :ets.lookup(context.trail, :furthest) do
        [{:furthest, %{offset: far} = recorded}] when far > offset -> recorded
        _other -> fallback
      end

    %Error{
      construct: "syntax",
      message: chosen.expected,
      span: %Span{file: context.file, line: chosen.line, column: chosen.column}
    }
  end

  defp pop_span(context) do
    [{line, column} | stack] = context.span_stack
    span = %Span{file: context.file, line: line, column: column}
    {span, %{context | span_stack: stack}}
  end

  defp unsupported(context, construct, span) do
    error = %Error{
      construct: construct,
      message: "Unsupported construct '#{construct}'",
      span: span
    }

    %{context | errors: [error | context.errors]}
  end

  defp end_span(context, {line, line_start}, offset) do
    %Span{file: context.file, line: line, column: max(offset - line_start + 1, 1)}
  end

  defp note_include(rest, [path], context, _line, _offset) do
    {span, context} = pop_span(context)
    {rest, [{:include, path, span}], context}
  end

  defp note_extends(rest, [name], context, _line, _offset) do
    {_span, context} = pop_span(context)
    {rest, [{:parent, name}], context}
  end

  defp note_meta(rest, args, context, _line, _offset) do
    {_span, context} = pop_span(context)
    pairs = args |> Enum.reverse() |> Enum.chunk_every(2)
    info = Map.new(pairs, fn [key, value] -> {key, value} end)
    {rest, [{:info, info}], context}
  end

  defp note_meta_absent(rest, _args, context, _line, _offset) do
    {rest, [], context}
  end

  defp note_causal(rest, [nil], context, _line, _offset) do
    {rest, [{:causal, nil}], context}
  end

  defp note_causal(rest, [mode], context, _line, _offset) do
    {span, context} = pop_span(context)
    {rest, [{:causal, mode}], unsupported(context, Atom.to_string(mode), span)}
  end

  defp note_detector(rest, args, context, line, offset) do
    if Enum.any?(args, &(&1 == :detector)) do
      context = unsupported(context, "detector", end_span(context, line, offset))
      {rest, [{:detector, true}], context}
    else
      {rest, [{:detector, false}], context}
    end
  end

  defp tag_ttc(rest, [text], context, {line, line_start}, offset) do
    case TTC.parse(String.trim(text)) do
      {:ok, compiled} ->
        {rest, [{:ttc, compiled}], context}

      {:error, message} ->
        span = %Span{
          file: context.file,
          line: line,
          column: max(offset - line_start + 1, 1)
        }

        error = %Error{construct: "syntax", message: "syntax error: #{message}", span: span}
        {rest, [{:ttc, nil}], %{context | errors: [error | context.errors]}}
    end
  end

  defp tag_cia(rest, [text], context, _line, _offset) do
    {rest, [{:cia, String.trim(text)}], context}
  end

  defp collect_tags(rest, args, context, _line, _offset) do
    {rest, [{:tags, Enum.reverse(args)}], context}
  end

  defp note_preconditions(rest, [pairs], context, _line, _offset) do
    {_span, context} = pop_span(context)
    preconditions = Enum.map(pairs, fn {expr, span} -> %{expr: expr, span: span} end)
    {rest, [{:pre, preconditions}], context}
  end

  defp finish_reaches(rest, [reaches, "reaches"], context, _line, _offset) do
    {_span, context} = pop_span(context)
    {rest, [{:reaches, reaches, false}], context}
  end

  defp finish_reaches(rest, [reaches, "append"], context, _line, _offset) do
    {_span, context} = pop_span(context)
    {rest, [{:reaches, reaches, true}], context}
  end

  defp finish_reaches(rest, [_reaches, op], context, _line, _offset) do
    {span, context} = pop_span(context)
    {rest, [{:reaches, [], false}], unsupported(context, op, span)}
  end

  defp build_define(rest, [value, key], context, _line, _offset) do
    {span, context} = pop_span(context)
    {rest, [%Define{key: key, value: value, span: span}], context}
  end

  defp build_category(rest, args, context, _line, _offset) do
    {span, context} = pop_span(context)
    [name | props] = Enum.reverse(args)

    info =
      Enum.find_value(props, %{}, fn
        {:info, info} -> info
        _other -> nil
      end)

    assets = for %Asset{} = asset <- props, do: asset
    {rest, [%Category{name: name, assets: assets, info: info, span: span}], context}
  end

  defp build_asset(rest, args, context, _line, _offset) do
    {span, context} = pop_span(context)
    props = Enum.reverse(args)
    name = Enum.find(props, &is_binary/1)
    abstract = Enum.any?(props, &(&1 == :abstract))

    parent =
      Enum.find_value(props, fn
        {:parent, parent} -> parent
        _other -> nil
      end)

    info =
      Enum.find_value(props, %{}, fn
        {:info, info} -> info
        _other -> nil
      end)

    {steps, lets} =
      Enum.find_value(props, {[], []}, fn
        {:body, steps, lets} -> {steps, lets}
        _ -> nil
      end)

    lets = Enum.map(lets, &Map.merge(&1, %{declared: true, owner: name}))

    asset = %Asset{
      name: name,
      steps: steps,
      lets: lets,
      abstract: abstract,
      parent: parent,
      info: info,
      span: span
    }

    {rest, [asset], context}
  end

  defp collect_steps(rest, args, context, _line, _offset) do
    items = Enum.reverse(args)
    steps = for %AttackStep{} = step <- items, do: step
    lets = for %{name: _, expr: _} = let <- items, not is_struct(let), do: let
    {rest, [{:body, steps, lets}], context}
  end

  defp pack_tail(rest, args, context, _line, _offset) do
    props =
      Map.new(args, fn
        {:tags, tags} -> {:tags, tags}
        {:cia, cia} -> {:cia, cia}
        {:ttc, ttc} -> {:ttc, ttc}
        {:info, info} -> {:info, info}
        {:pre, preconditions} -> {:pre, preconditions}
        {:reaches, reaches, append} -> {:reaches, {reaches, append}}
        {:causal, causal} -> {:causal, causal}
        {:detector, detector} -> {:detector, detector}
        name when is_binary(name) -> {:name, name}
      end)

    if props.causal in [:action, :effect] or props.detector do
      {rest, [], context}
    else
      {reaches, append} = props.reaches

      attrs = %{
        name: props.name,
        reaches: reaches,
        append: append,
        tags: Map.get(props, :tags, []),
        cia: props.cia,
        ttc: props.ttc,
        info: Map.get(props, :info, %{}),
        preconditions: props.pre
      }

      {rest, [attrs], context}
    end
  end

  defp build_step(rest, [kind], context, _line, _offset) when is_atom(kind) do
    {_span, context} = pop_span(context)
    {rest, [], context}
  end

  defp build_step(rest, [%{} = attrs, kind], context, _line, _offset) do
    {span, context} = pop_span(context)

    step = %AttackStep{
      name: attrs.name,
      kind: kind,
      reaches: attrs.reaches,
      append: attrs.append,
      tags: attrs.tags,
      cia: attrs.cia,
      ttc: attrs.ttc,
      info: attrs.info,
      preconditions: attrs.preconditions,
      own_reaches: attrs.reaches,
      own_preconditions: attrs.preconditions,
      overrides: attrs.reaches != [] and not attrs.append,
      span: span
    }

    {rest, [step], context}
  end

  defp build_defense(rest, [], context, _line, _offset) do
    {_span, context} = pop_span(context)
    {rest, [], context}
  end

  defp build_defense(rest, [attrs], context, line, offset) do
    build_step(rest, [attrs, :defense], context, line, offset)
  end

  defp build_existence(rest, [marker], context, _line, _offset) when marker in ["E", "!E"] do
    {_span, context} = pop_span(context)
    {rest, [], context}
  end

  defp build_existence(rest, [attrs, "!E"], context, line, offset) do
    build_step(rest, [attrs, :absence], context, line, offset)
  end

  defp build_existence(rest, [attrs, "E"], context, line, offset) do
    build_step(rest, [attrs, :existence], context, line, offset)
  end

  defp build_let(rest, [text, name], context, _line, _offset) do
    {span, context} = pop_span(context)

    case Expr.parse(text) do
      {:ok, expr} ->
        {rest, [%{name: name, expr: expr, span: span}], context}

      {:error, message} ->
        {rest, [], add_error(context, "let", message, span)}
    end
  end

  defp build_association(rest, [{:info, info} | args], context, line, offset) do
    {rest, [association], context} = build_association(rest, args, context, line, offset)
    {rest, [%{association | info: info}], context}
  end

  defp build_association(
         rest,
         [right_asset, right_role, right_card, name, left_card, left_role, left_asset],
         context,
         _line,
         _offset
       ) do
    {span, context} = pop_span(context)

    association = %Association{
      name: name,
      left: %Endpoint{asset: left_asset, role: left_role, cardinality: left_card, span: span},
      right: %Endpoint{
        asset: right_asset,
        role: right_role,
        cardinality: right_card,
        span: span
      },
      span: span
    }

    {rest, [association], context}
  end

  defp collect_associations(rest, args, context, _line, _offset) do
    {rest, [{:associations, Enum.reverse(args)}], context}
  end

  defp build_cardinality(rest, args, context, _line, _offset) do
    {span, context} = pop_span(context)
    {min, max} = cardinality_bounds(Enum.reverse(args))
    {rest, [%Cardinality{min: min, max: max, span: span}], context}
  end

  defp cardinality_bounds([:star]), do: {0, nil}
  defp cardinality_bounds([{:int, n}]), do: {n, n}
  defp cardinality_bounds([left, right]), do: {atom_min(left), atom_max(right)}

  defp atom_min(:star), do: 0
  defp atom_min({:int, n}), do: n

  defp atom_max(:star), do: nil
  defp atom_max({:int, n}), do: n

  defp join_chars(rest, args, context, _line, _offset) do
    {rest, [IO.iodata_to_binary(Enum.reverse(args))], context}
  end

  defp utf8_to_binary(codepoint), do: <<codepoint::utf8>>

  defp note_identifier(rest, acc, context, loc, offset) do
    {rest, acc, remember(context, loc, offset, identifier_expectation(rest))}
  end

  defp expect_asset_brace(rest, acc, context, loc, offset) do
    {rest, acc, expect_brace(context, loc, offset, rest, "asset name")}
  end

  defp expect_category_brace(rest, acc, context, loc, offset) do
    {rest, acc, expect_brace(context, loc, offset, rest, "category name")}
  end

  defp expect_brace(context, _loc, _offset, <<"{" <> _rest>>, _what), do: context

  defp expect_brace(context, loc, offset, rest, what) do
    remember(context, loc, offset, brace_expectation(rest, what))
  end

  defp brace_expectation(<<"-" <> _>>, _what), do: "invalid character '-' in identifier"
  defp brace_expectation(<<"." <> _>>, _what), do: "invalid character '.' in identifier"
  defp brace_expectation(<<"$" <> _>>, _what), do: "invalid character '$' in identifier"
  defp brace_expectation(<<" " <> _>>, _what), do: "invalid character ' ' in identifier"
  defp brace_expectation(_rest, what), do: "expected '{' after #{what}"

  defp identifier_expectation(<<"^" <> _>>), do: "invalid character '^' in identifier"
  defp identifier_expectation(<<"-" <> _>>), do: "invalid character '-' in identifier"
  defp identifier_expectation(<<"." <> _>>), do: "invalid character '.' in identifier"
  defp identifier_expectation(<<"$" <> _>>), do: "invalid character '$' in identifier"
  defp identifier_expectation(_rest), do: "expected identifier"

  defp take_reach(rest, acc, context, _line, _offset) do
    {text, rest} = consume_reach(rest, 0, [])
    {rest, [text | acc], context}
  end

  defp consume_reach("", _depth, acc), do: {finish_reach(acc), ""}

  defp consume_reach(rest, 0, acc) when binary_part(rest, 0, 2) in ["//", "/*"] do
    {finish_reach(acc), rest}
  end

  defp consume_reach(<<char, rest::binary>>, depth, acc) do
    consume_reach_char(char, rest, depth, acc)
  end

  defp consume_reach_char(char, rest, 0, acc) when char in [?\n, ?,, ?}] do
    {finish_reach(acc), <<char, rest::binary>>}
  end

  defp consume_reach_char(?\(, rest, depth, acc) do
    consume_reach(rest, depth + 1, [?( | acc])
  end

  defp consume_reach_char(?\), rest, depth, acc) do
    consume_reach(rest, max(depth - 1, 0), [?) | acc])
  end

  defp consume_reach_char(char, rest, depth, acc) do
    consume_reach(rest, depth, [char | acc])
  end

  defp finish_reach(acc) do
    acc |> Enum.reverse() |> IO.iodata_to_binary() |> String.trim()
  end

  defp parse_reaches(rest, [text], context, _line, _offset) do
    {span, context} = pop_span(context)

    case Expr.reaches(text, span) do
      {:ok, reaches} -> {rest, reaches, context}
      {:error, message} -> {rest, [], add_error(context, "reach", message, span)}
    end
  end

  defp parse_asset_expr(rest, [text], context, _line, _offset) do
    {span, context} = pop_span(context)

    case Expr.parse(text) do
      {:ok, expr} -> {rest, [{expr, span}], context}
      {:error, message} -> {rest, [], add_error(context, "reach", message, span)}
    end
  end

  defp add_error(context, construct, message, span) do
    error = %Error{construct: construct, message: message, span: span}
    %{context | errors: [error | context.errors]}
  end

  defp collect_reaches(rest, args, context, _line, _offset) do
    {rest, [Enum.reverse(args)], context}
  end

  defp pack(rest, args, context, _line, _offset) do
    items = Enum.reverse(args)

    raw = %{
      defines: for(%Define{} = define <- items, do: define),
      categories: for(%Category{} = category <- items, do: category),
      associations:
        Enum.flat_map(items, fn
          {:associations, list} -> list
          _other -> []
        end),
      includes:
        Enum.flat_map(items, fn
          {:include, path, span} -> [{path, span}]
          _other -> []
        end)
    }

    {rest, [raw], context}
  end

  keyword = fn word ->
    string(word) |> lookahead_not(ascii_char([?a..?z, ?A..?Z, ?0..?9, ?_]))
  end

  spanned = fn parser, builder ->
    empty()
    |> pre_traverse(parser, {:mark_start, []})
    |> post_traverse({builder, []})
  end

  defcombinatorp(
    :spaces,
    repeat(
      choice([
        ignore(ascii_char([?\s, ?\t, ?\r, ?\n])),
        parsec(:line_comment),
        parsec(:block_comment)
      ])
    )
  )

  defcombinatorp(
    :line_comment,
    ignore(string("//"))
    |> repeat(lookahead_not(ascii_char([?\n])) |> ignore(utf8_char([])))
  )

  defcombinatorp(
    :block_comment,
    ignore(string("/*"))
    |> repeat(lookahead_not(string("*/")) |> ignore(utf8_char([])))
    |> ignore(string("*/"))
  )

  defcombinatorp(
    :raw_identifier,
    empty()
    |> post_traverse({:note_identifier, []})
    |> ascii_string([?a..?z, ?A..?Z, ?0..?9, ?_], min: 1)
    |> reduce({IO, :iodata_to_binary, []})
  )

  defcombinatorp(
    :string_literal,
    ignore(ascii_char([?"]))
    |> repeat(
      choice([
        string("\\\"") |> replace("\\\""),
        utf8_char(not: ?") |> map({:utf8_to_binary, []})
      ])
    )
    |> ignore(ascii_char([?"]))
    |> post_traverse({:join_chars, []})
  )

  defcombinatorp(
    :skip_brackets,
    ignore(string("["))
    |> repeat(
      choice([
        ignore(parsec(:string_literal)),
        parsec(:skip_brackets),
        parsec(:skip_parens),
        parsec(:skip_braces),
        lookahead_not(ascii_char([?], ?[, ?(, ?), ?{, ?}, ?"]))
        |> ignore(utf8_char([]))
      ])
    )
    |> ignore(string("]"))
  )

  defcombinatorp(
    :skip_parens,
    ignore(string("("))
    |> repeat(
      choice([
        ignore(parsec(:string_literal)),
        parsec(:skip_brackets),
        parsec(:skip_parens),
        parsec(:skip_braces),
        lookahead_not(ascii_char([?], ?[, ?(, ?), ?{, ?}, ?"]))
        |> ignore(utf8_char([]))
      ])
    )
    |> ignore(string(")"))
  )

  defcombinatorp(
    :skip_braces,
    ignore(string("{"))
    |> repeat(
      choice([
        ignore(parsec(:string_literal)),
        parsec(:skip_brackets),
        parsec(:skip_parens),
        parsec(:skip_braces),
        lookahead_not(ascii_char([?], ?[, ?(, ?), ?{, ?}, ?"]))
        |> ignore(utf8_char([]))
      ])
    )
    |> ignore(string("}"))
  )

  defcombinatorp(
    :reach_text,
    lookahead(ascii_char([?a..?z, ?A..?Z, ?0..?9, ?_, ?(]))
    |> post_traverse({:take_reach, []})
  )

  defcombinatorp(
    :reach_expr,
    spanned.(parsec(:reach_text), :parse_reaches)
  )

  defcombinatorp(
    :asset_expr,
    spanned.(parsec(:reach_text), :parse_asset_expr)
  )

  defcombinatorp(
    :reach_list,
    parsec(:reach_expr)
    |> repeat(
      ignore(parsec(:spaces))
      |> ignore(string(","))
      |> ignore(parsec(:spaces))
      |> parsec(:reach_expr)
    )
    |> post_traverse({:collect_reaches, []})
  )

  defcombinatorp(
    :reaches_clause,
    spanned.(
      choice([
        string("+A>") |> replace("causal_append"),
        string("+R>") |> replace("causal_remove"),
        string("+>") |> replace("append"),
        string("A>") |> replace("causal"),
        string("R>") |> replace("causal"),
        string("->") |> replace("reaches")
      ])
      |> ignore(parsec(:spaces))
      |> concat(parsec(:reach_list)),
      :finish_reaches
    )
  )

  defcombinatorp(
    :expr_list,
    parsec(:asset_expr)
    |> repeat(
      ignore(parsec(:spaces))
      |> ignore(string(","))
      |> ignore(parsec(:spaces))
      |> parsec(:asset_expr)
    )
    |> post_traverse({:collect_reaches, []})
  )

  defcombinatorp(
    :preconditions,
    spanned.(
      ignore(string("<-"))
      |> ignore(parsec(:spaces))
      |> concat(parsec(:expr_list)),
      :note_preconditions
    )
  )

  defcombinatorp(
    :optional_causal,
    choice([
      spanned.(keyword.("action") |> replace(:action), :note_causal),
      spanned.(keyword.("effect") |> replace(:effect), :note_causal),
      empty() |> replace(nil) |> post_traverse({:note_causal, []})
    ])
  )

  defcombinatorp(
    :tags,
    repeat(
      ignore(parsec(:spaces))
      |> ignore(string("@"))
      |> parsec(:raw_identifier)
    )
    |> post_traverse({:collect_tags, []})
  )

  defcombinatorp(
    :optional_cia,
    choice([
      ignore(string("{"))
      |> repeat(lookahead_not(string("}")) |> utf8_char([]) |> map({:utf8_to_binary, []}))
      |> ignore(string("}"))
      |> post_traverse({:join_chars, []})
      |> post_traverse({:tag_cia, []}),
      empty() |> replace({:cia, nil})
    ])
  )

  defcombinatorp(
    :optional_ttc,
    choice([
      ignore(string("["))
      |> repeat(lookahead_not(string("]")) |> utf8_char([]) |> map({:utf8_to_binary, []}))
      |> ignore(string("]"))
      |> post_traverse({:join_chars, []})
      |> post_traverse({:tag_ttc, []}),
      empty() |> replace({:ttc, nil})
    ])
  )

  defcombinatorp(
    :metas,
    choice([
      spanned.(
        times(
          ignore(parsec(:spaces))
          |> concat(parsec(:raw_identifier))
          |> ignore(parsec(:spaces))
          |> ignore(keyword.("info"))
          |> ignore(parsec(:spaces))
          |> ignore(string(":"))
          |> ignore(parsec(:spaces))
          |> concat(parsec(:string_literal)),
          min: 1
        ),
        :note_meta
      ),
      empty() |> post_traverse({:note_meta_absent, []})
    ])
  )

  defcombinatorp(
    :optional_detector,
    choice([
      ignore(string("!"))
      |> lookahead_not(string("E"))
      |> repeat(
        lookahead_not(
          choice([
            string("->"),
            string("<-"),
            string("+>"),
            string("+A>"),
            string("+R>"),
            string("A>"),
            string("R>"),
            string("|"),
            string("&"),
            string("#"),
            ascii_char([?\n, ?}])
          ])
        )
        |> ignore(utf8_char([]))
      )
      |> replace(:detector),
      empty() |> replace(nil)
    ])
    |> post_traverse({:note_detector, []})
  )

  defcombinatorp(
    :step_tail,
    ignore(parsec(:spaces))
    |> concat(parsec(:optional_causal))
    |> ignore(parsec(:spaces))
    |> concat(parsec(:raw_identifier))
    |> concat(parsec(:tags))
    |> ignore(parsec(:spaces))
    |> concat(parsec(:optional_cia))
    |> ignore(parsec(:spaces))
    |> concat(parsec(:optional_ttc))
    |> concat(parsec(:metas))
    |> ignore(parsec(:spaces))
    |> concat(parsec(:optional_detector))
    |> ignore(parsec(:spaces))
    |> concat(
      choice([
        parsec(:preconditions),
        empty() |> replace({:pre, []})
      ])
    )
    |> ignore(parsec(:spaces))
    |> concat(
      choice([
        parsec(:reaches_clause),
        empty() |> replace({:reaches, [], false})
      ])
    )
    |> post_traverse({:pack_tail, []})
  )

  defcombinatorp(
    :or_and_step,
    spanned.(
      choice([
        string("|") |> replace(:or),
        string("&") |> replace(:and)
      ])
      |> concat(parsec(:step_tail)),
      :build_step
    )
  )

  defcombinatorp(
    :defense_step,
    spanned.(
      ignore(string("#"))
      |> lookahead_not(
        ignore(parsec(:spaces))
        |> concat(parsec(:raw_identifier))
        |> ignore(parsec(:spaces))
        |> string(":")
      )
      |> concat(parsec(:step_tail)),
      :build_defense
    )
  )

  defcombinatorp(
    :existence_step,
    spanned.(
      choice([
        string("!E"),
        string("E") |> lookahead_not(ascii_char([?a..?z, ?A..?Z, ?0..?9, ?_]))
      ])
      |> concat(parsec(:step_tail)),
      :build_existence
    )
  )

  defcombinatorp(
    :let_step,
    spanned.(
      ignore(keyword.("let"))
      |> ignore(parsec(:spaces))
      |> concat(parsec(:raw_identifier))
      |> ignore(parsec(:spaces))
      |> ignore(string("="))
      |> ignore(parsec(:spaces))
      |> concat(parsec(:reach_text)),
      :build_let
    )
  )

  defcombinatorp(
    :asset_item,
    choice([
      parsec(:or_and_step),
      parsec(:defense_step),
      parsec(:existence_step),
      parsec(:let_step)
    ])
  )

  defcombinatorp(
    :extends_clause,
    spanned.(
      ignore(keyword.("extends"))
      |> ignore(parsec(:spaces))
      |> concat(parsec(:raw_identifier))
      |> ignore(parsec(:spaces)),
      :note_extends
    )
  )

  defcombinatorp(
    :asset,
    spanned.(
      optional(
        keyword.("abstract")
        |> ignore(parsec(:spaces))
        |> replace(:abstract)
      )
      |> ignore(keyword.("asset"))
      |> ignore(parsec(:spaces))
      |> concat(parsec(:raw_identifier))
      |> ignore(parsec(:spaces))
      |> concat(optional(parsec(:extends_clause)))
      |> concat(parsec(:metas))
      |> ignore(parsec(:spaces))
      |> post_traverse({:expect_asset_brace, []})
      |> ignore(string("{"))
      |> concat(
        repeat(ignore(parsec(:spaces)) |> parsec(:asset_item))
        |> post_traverse({:collect_steps, []})
      )
      |> ignore(parsec(:spaces))
      |> ignore(string("}")),
      :build_asset
    )
  )

  defcombinatorp(
    :category,
    spanned.(
      ignore(keyword.("category"))
      |> ignore(parsec(:spaces))
      |> concat(parsec(:raw_identifier))
      |> concat(parsec(:metas))
      |> ignore(parsec(:spaces))
      |> post_traverse({:expect_category_brace, []})
      |> ignore(string("{"))
      |> repeat(ignore(parsec(:spaces)) |> parsec(:asset))
      |> ignore(parsec(:spaces))
      |> ignore(string("}")),
      :build_category
    )
  )

  defcombinatorp(
    :multiplicity_atom,
    choice([
      string("*") |> replace(:star),
      integer(min: 1) |> unwrap_and_tag(:int)
    ])
  )

  defcombinatorp(
    :multiplicity,
    spanned.(
      parsec(:multiplicity_atom)
      |> optional(
        ignore(parsec(:spaces))
        |> ignore(string(".."))
        |> ignore(parsec(:spaces))
        |> parsec(:multiplicity_atom)
      ),
      :build_cardinality
    )
  )

  defcombinatorp(
    :association,
    spanned.(
      parsec(:raw_identifier)
      |> ignore(parsec(:spaces))
      |> ignore(string("["))
      |> ignore(parsec(:spaces))
      |> concat(parsec(:raw_identifier))
      |> ignore(parsec(:spaces))
      |> ignore(string("]"))
      |> ignore(parsec(:spaces))
      |> concat(parsec(:multiplicity))
      |> ignore(parsec(:spaces))
      |> ignore(string("<--"))
      |> ignore(parsec(:spaces))
      |> concat(parsec(:raw_identifier))
      |> ignore(parsec(:spaces))
      |> ignore(string("-->"))
      |> ignore(parsec(:spaces))
      |> concat(parsec(:multiplicity))
      |> ignore(parsec(:spaces))
      |> ignore(string("["))
      |> ignore(parsec(:spaces))
      |> concat(parsec(:raw_identifier))
      |> ignore(parsec(:spaces))
      |> ignore(string("]"))
      |> ignore(parsec(:spaces))
      |> concat(parsec(:raw_identifier))
      |> concat(parsec(:metas)),
      :build_association
    )
  )

  defcombinatorp(
    :associations_decl,
    ignore(keyword.("associations"))
    |> ignore(parsec(:spaces))
    |> ignore(string("{"))
    |> repeat(ignore(parsec(:spaces)) |> parsec(:association))
    |> ignore(parsec(:spaces))
    |> ignore(string("}"))
    |> post_traverse({:collect_associations, []})
  )

  defcombinatorp(
    :define,
    spanned.(
      ignore(string("#"))
      |> concat(parsec(:raw_identifier))
      |> ignore(parsec(:spaces))
      |> ignore(string(":"))
      |> ignore(parsec(:spaces))
      |> concat(parsec(:string_literal)),
      :build_define
    )
  )

  defcombinatorp(
    :include_decl,
    spanned.(
      ignore(keyword.("include"))
      |> ignore(parsec(:spaces))
      |> concat(parsec(:string_literal)),
      :note_include
    )
  )

  defcombinatorp(
    :declaration,
    choice([
      parsec(:include_decl),
      parsec(:define),
      parsec(:category),
      parsec(:associations_decl)
    ])
  )

  defparsecp(
    :document,
    ignore(parsec(:spaces))
    |> repeat(parsec(:declaration) |> ignore(parsec(:spaces)))
    |> eos()
    |> post_traverse({:pack, []})
  )
end
