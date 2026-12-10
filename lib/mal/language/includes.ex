defmodule MAL.Language.Includes do
  @moduledoc false

  alias MAL.Language.Error
  alias MAL.Language.Parser

  @max_files 32

  @doc false
  @spec expand(map(), keyword()) :: {:ok, map()} | {:error, [Error.t()]}
  def expand(raw, opts) when is_map(raw) and is_list(opts) do
    chain =
      case Keyword.get(opts, :file) do
        file when is_binary(file) -> MapSet.new([Path.expand(file)])
        _other -> MapSet.new()
      end

    case expand_files(raw, opts, chain, MapSet.new(), 1) do
      {:ok, raw, _count, _loaded} -> {:ok, raw}
      {:error, errors} -> {:error, errors}
    end
  end

  defp expand_files(%{includes: []} = raw, _opts, _chain, loaded, count),
    do: {:ok, raw, count, loaded}

  defp expand_files(%{includes: includes} = raw, opts, chain, loaded, count) do
    case fold_includes(includes, opts, chain, loaded, count) do
      {:ok, included, count, loaded} ->
        {:ok,
         %{
           defines: included.defines ++ raw.defines,
           categories: included.categories ++ raw.categories,
           associations: included.associations ++ raw.associations,
           includes: []
         }, count, loaded}

      {:error, errors} ->
        {:error, errors}
    end
  end

  defp fold_includes(includes, opts, chain, loaded, count) do
    Enum.reduce_while(includes, {:ok, empty(), count, loaded}, fn include,
                                                                  {:ok, acc, count, loaded} ->
      case read_include(include, opts, chain, loaded, count) do
        {:ok, raw, count, loaded} ->
          {:cont, {:ok, append(acc, raw), count, loaded}}

        {:error, errors} ->
          {:halt, {:error, errors}}
      end
    end)
  end

  defp read_include({path, span}, opts, chain, loaded, count) do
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

          MapSet.member?(chain, expanded) ->
            {:error, [include_error("include cycle: #{Path.basename(expanded)}", span)]}

          MapSet.member?(loaded, expanded) ->
            {:ok, empty(), count, loaded}

          true ->
            read_expanded(expanded, span, opts, chain, loaded, count, root)
        end
    end
  end

  defp read_expanded(expanded, span, opts, chain, loaded, count, root) do
    max_bytes = Keyword.get(opts, :max_bytes, 10_485_760)

    case File.stat(expanded) do
      {:ok, %{size: size}} when size > max_bytes ->
        {:error,
         [
           %Error{
             construct: "limit",
             message: "source #{expanded} is #{size} bytes, above the #{max_bytes} byte limit",
             span: span
           }
         ]}

      {:ok, _stat} ->
        case File.read(expanded) do
          {:ok, source} ->
            parse_included(source, expanded, span, opts, chain, loaded, count, root)

          {:error, reason} ->
            formatted = reason |> :file.format_error() |> List.to_string()
            {:error, [include_error("could not read #{expanded}: #{formatted}", span)]}
        end

      {:error, reason} ->
        formatted = reason |> :file.format_error() |> List.to_string()
        {:error, [include_error("could not read #{expanded}: #{formatted}", span)]}
    end
  end

  defp parse_included(source, expanded, _span, opts, chain, loaded, count, root) do
    case Parser.parse(source, file: expanded) do
      {:ok, raw, []} ->
        opts = opts |> Keyword.put(:file, expanded) |> Keyword.put(:root, root)
        chain = MapSet.put(chain, expanded)

        case expand_files(raw, opts, chain, loaded, count + 1) do
          {:ok, raw, count, loaded} -> {:ok, raw, count, MapSet.put(loaded, expanded)}
          {:error, errors} -> {:error, errors}
        end

      {:ok, _raw, errors} ->
        {:error, errors}

      {:error, errors} ->
        {:error, errors}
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
