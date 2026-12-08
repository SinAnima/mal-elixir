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
  alias MAL.Language.Reach
  alias MAL.Language.Span

  @doc """
  Parses `source`.

  ## Arguments

  `source` is MAL text.

  ## Options

  `:file` is stored on spans and may be `nil`.

  ## Returns

  `{:ok, raw, errors}` when the text is grammatically a document.
  `raw` is a map with `:defines`, `:categories`, and `:associations`.
  `errors` holds unsupported constructs and is empty when the text is
  in the subset. `{:error, errors}` when the text is not grammatically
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

      iex> {:ok, _raw, [error]} = MAL.Language.Parser.parse(~s(include "other.mal"\\n))
      iex> error.construct
      "include"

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

  defp note_abstract(rest, _args, context, _line, _offset) do
    {span, context} = pop_span(context)
    {rest, [], unsupported(context, "abstract", span)}
  end

  defp note_include(rest, _args, context, _line, _offset) do
    {span, context} = pop_span(context)
    {rest, [], unsupported(context, "include", span)}
  end

  defp note_extends(rest, _args, context, _line, _offset) do
    {span, context} = pop_span(context)
    {rest, [], unsupported(context, "extends", span)}
  end

  defp note_meta(rest, args, context, _line, _offset) do
    context =
      if args == [] do
        context
      else
        {span, context} = pop_span(context)
        unsupported(context, "info", span)
      end

    {rest, [], context}
  end

  defp note_meta_absent(rest, _args, context, _line, _offset) do
    {rest, [], context}
  end

  defp note_causal(rest, [nil], context, _line, _offset) do
    {rest, [], context}
  end

  defp note_causal(rest, [mode], context, _line, _offset) do
    {span, context} = pop_span(context)
    {rest, [], unsupported(context, Atom.to_string(mode), span)}
  end

  defp note_present(rest, args, context, line, offset, construct) do
    context =
      if Enum.any?(args, &(&1 != nil)) do
        unsupported(context, construct, end_span(context, line, offset))
      else
        context
      end

    {rest, [], context}
  end

  defp note_ttc(rest, _args, context, _line, _offset) do
    {span, context} = pop_span(context)
    {rest, [], unsupported(context, "ttc", span)}
  end

  defp note_preconditions(rest, _args, context, _line, _offset) do
    {span, context} = pop_span(context)
    {rest, [], unsupported(context, "precondition", span)}
  end

  defp finish_reaches(rest, [reaches, "reaches"], context, _line, _offset) do
    {_span, context} = pop_span(context)
    {rest, [reaches], context}
  end

  defp finish_reaches(rest, [_reaches, op], context, _line, _offset) do
    {span, context} = pop_span(context)
    {rest, [[]], unsupported(context, op, span)}
  end

  defp build_define(rest, [value, key], context, _line, _offset) do
    {span, context} = pop_span(context)
    {rest, [%Define{key: key, value: value, span: span}], context}
  end

  defp build_category(rest, args, context, _line, _offset) do
    {span, context} = pop_span(context)
    [name | assets] = Enum.reverse(args)
    {rest, [%Category{name: name, assets: assets, span: span}], context}
  end

  defp build_asset(rest, [steps, name], context, _line, _offset) do
    {span, context} = pop_span(context)
    {rest, [%Asset{name: name, steps: steps, span: span}], context}
  end

  defp collect_steps(rest, args, context, _line, _offset) do
    steps = args |> Enum.reverse() |> Enum.filter(&match?(%AttackStep{}, &1))
    {rest, [steps], context}
  end

  defp build_step(rest, [reaches, name, kind], context, _line, _offset) do
    {span, context} = pop_span(context)

    step = %AttackStep{name: name, kind: kind, reaches: reaches, span: span}
    {rest, [step], context}
  end

  defp drop_existence(rest, _args, context, _line, _offset) do
    {span, context} = pop_span(context)
    {rest, [], unsupported(context, "existence", span)}
  end

  defp drop_defense(rest, _args, context, _line, _offset) do
    {span, context} = pop_span(context)
    {rest, [], unsupported(context, "defense", span)}
  end

  defp drop_let(rest, _args, context, _line, _offset) do
    {span, context} = pop_span(context)
    {rest, [], unsupported(context, "let", span)}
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

  defp tag_dot(rest, [name], context, _line, _offset) do
    {rest, [{:dot, name}], context}
  end

  defp fold_reach(rest, args, context, _line, _offset) do
    {span, context} = pop_span(context)
    [name | suffixes] = Enum.reverse(args)

    case suffixes do
      [] ->
        {rest, [%Reach{role: nil, step: name, span: span}], context}

      [{:dot, step}] ->
        {rest, [%Reach{role: name, step: step, span: span}], context}

      _other ->
        {rest, [], unsupported(context, reach_construct(suffixes), span)}
    end
  end

  defp reach_construct(suffixes) do
    cond do
      Enum.any?(suffixes, &(&1 == :star)) -> "transitive"
      Enum.any?(suffixes, &(&1 == :filter)) -> "type_filter"
      Enum.any?(suffixes, &(&1 == :set)) -> "set"
      Enum.any?(suffixes, &(&1 == :call)) -> "call"
      true -> "collect"
    end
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
    :reach_suffix,
    ignore(parsec(:spaces))
    |> choice([
      ignore(string("."))
      |> ignore(parsec(:spaces))
      |> concat(parsec(:raw_identifier))
      |> post_traverse({:tag_dot, []}),
      string("*") |> replace(:star),
      parsec(:skip_brackets) |> replace(:filter),
      parsec(:skip_parens) |> replace(:call),
      choice([
        string("\\/"),
        string("/\\"),
        string("-") |> lookahead_not(string(">"))
      ])
      |> ignore(parsec(:spaces))
      |> concat(parsec(:reach_expr))
      |> replace(:set)
    ])
  )

  defcombinatorp(
    :reach_expr,
    spanned.(
      parsec(:raw_identifier) |> repeat(parsec(:reach_suffix)),
      :fold_reach
    )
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
    :preconditions,
    spanned.(
      ignore(string("<-"))
      |> ignore(parsec(:spaces))
      |> concat(parsec(:reach_list)),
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
    |> post_traverse({:note_present, ["tag"]})
  )

  defcombinatorp(
    :optional_cia,
    choice([
      parsec(:skip_braces) |> replace(:cia),
      empty() |> replace(nil)
    ])
    |> post_traverse({:note_present, ["cia"]})
  )

  defcombinatorp(
    :optional_ttc,
    choice([
      spanned.(parsec(:skip_brackets), :note_ttc),
      empty()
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
          |> concat(keyword.("info"))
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
    |> post_traverse({:note_present, ["detector"]})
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
        empty()
      ])
    )
    |> ignore(parsec(:spaces))
    |> concat(
      choice([
        parsec(:reaches_clause),
        empty() |> replace([])
      ])
    )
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
      :drop_defense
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
      :drop_existence
    )
  )

  defcombinatorp(
    :let_step,
    spanned.(
      keyword.("let")
      |> ignore(parsec(:spaces))
      |> concat(parsec(:raw_identifier))
      |> ignore(parsec(:spaces))
      |> ignore(string("="))
      |> ignore(parsec(:spaces))
      |> concat(parsec(:reach_expr)),
      :drop_let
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
    :abstract_prefix,
    spanned.(
      keyword.("abstract") |> ignore(parsec(:spaces)),
      :note_abstract
    )
  )

  defcombinatorp(
    :extends_clause,
    spanned.(
      keyword.("extends")
      |> ignore(parsec(:spaces))
      |> concat(parsec(:raw_identifier))
      |> ignore(parsec(:spaces)),
      :note_extends
    )
  )

  defcombinatorp(
    :asset,
    optional(parsec(:abstract_prefix))
    |> concat(
      spanned.(
        ignore(keyword.("asset"))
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
      keyword.("include")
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
