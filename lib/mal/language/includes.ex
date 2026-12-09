defmodule MAL.Language.Includes do
  @moduledoc false

  alias MAL.Language.Error
  alias MAL.Language.Parser

  @max_files 32

  @doc false
  @spec expand(map(), keyword()) :: {:ok, map()} | {:error, [Error.t()]}
  def expand(raw, opts) when is_map(raw) and is_list(opts) do
    seen =
      case Keyword.get(opts, :file) do
        file when is_binary(file) -> MapSet.new([Path.expand(file)])
        _other -> MapSet.new()
      end

    case expand_files(raw, opts, seen, 1) do
      {:ok, raw, _count} -> {:ok, raw}
      {:error, errors} -> {:error, errors}
    end
  end

  defp expand_files(%{includes: []} = raw, _opts, _seen, count), do: {:ok, raw, count}

  defp expand_files(%{includes: includes} = raw, opts, seen, count) do
    case fold_includes(includes, opts, seen, count) do
      {:ok, included, count} ->
        {:ok,
         %{
           defines: included.defines ++ raw.defines,
           categories: included.categories ++ raw.categories,
           associations: included.associations ++ raw.associations,
           includes: []
         }, count}

      {:error, errors} ->
        {:error, errors}
    end
  end

  defp fold_includes(includes, opts, seen, count) do
    Enum.reduce_while(includes, {:ok, empty(), count}, fn include, {:ok, acc, count} ->
      case read_include(include, opts, seen, count) do
        {:ok, raw, count} ->
          {:cont, {:ok, append(acc, raw), count}}

        {:error, errors} ->
          {:halt, {:error, errors}}
      end
    end)
  end

  defp read_include({path, span}, opts, seen, count) do
    file = Keyword.get(opts, :file)

    cond do
      not is_binary(file) ->
        {:error, [include_error("include requires a file path", span)]}

      count >= @max_files ->
        {:error, [include_error("include limit of #{@max_files} files exceeded", span)]}

      true ->
        root = Keyword.get(opts, :root) || Path.dirname(Path.expand(file))
        expanded = Path.expand(path, Path.dirname(Path.expand(file)))

        cond do
          escapes?(expanded, root) ->
            {:error, [include_error("include path leaves the source tree", span)]}

          MapSet.member?(seen, expanded) ->
            {:error, [include_error("include cycle: #{Path.basename(expanded)}", span)]}

          true ->
            read_expanded(expanded, span, opts, seen, count, root)
        end
    end
  end

  defp read_expanded(expanded, span, opts, seen, count, root) do
    case File.read(expanded) do
      {:ok, source} ->
        parse_included(source, expanded, span, opts, seen, count, root)

      {:error, reason} ->
        formatted = reason |> :file.format_error() |> List.to_string()
        {:error, [include_error("could not read #{expanded}: #{formatted}", span)]}
    end
  end

  defp parse_included(source, expanded, span, opts, seen, count, root) do
    max_bytes = Keyword.get(opts, :max_bytes, 10_485_760)

    if byte_size(source) > max_bytes do
      {:error,
       [
         %Error{
           construct: "limit",
           message:
             "source #{expanded} is #{byte_size(source)} bytes, above the #{max_bytes} byte limit",
           span: span
         }
       ]}
    else
      case Parser.parse(source, file: expanded) do
        {:ok, raw, []} ->
          opts = opts |> Keyword.put(:file, expanded) |> Keyword.put(:root, root)
          expand_files(raw, opts, MapSet.put(seen, expanded), count + 1)

        {:ok, _raw, errors} ->
          {:error, errors}

        {:error, errors} ->
          {:error, errors}
      end
    end
  end

  defp escapes?(expanded, root) do
    root = Path.expand(root)
    relative = Path.relative_to(expanded, root)
    relative == expanded or String.starts_with?(relative, "..")
  end

  defp append(left, right) do
    %{
      defines: left.defines ++ right.defines,
      categories: left.categories ++ right.categories,
      associations: left.associations ++ right.associations
    }
  end

  defp empty, do: %{defines: [], categories: [], associations: []}

  defp include_error(message, span) do
    %Error{construct: "include", message: message, span: span}
  end
end
