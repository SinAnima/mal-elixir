defmodule MAL.Language.Archive do
  @moduledoc false

  alias MAL.Language.Error
  alias MAL.Language.Langspec
  alias MAL.Language.Span

  @max_entries 64
  @max_bytes 1_048_576
  @langspec "langspec.json"

  @doc false
  @spec load(String.t(), keyword()) :: {:ok, MAL.Language.t()} | {:error, [Error.t()]}
  def load(path, opts) when is_binary(path) and is_list(opts) do
    max_bytes = Keyword.get(opts, :max_bytes, @max_bytes)

    with {:ok, entries} <- entries(path),
         :ok <- names(entries, path),
         {:ok, spec} <- langspec(path, entries, max_bytes) do
      Langspec.load(spec, path)
    end
  end

  defp entries(path) do
    case :zip.list_dir(String.to_charlist(path)) do
      {:ok, items} ->
        files =
          for {:zip_file, name, info, _comment, offset, comp_size} <- items,
              do: entry(name, info, offset, comp_size)

        if length(files) > @max_entries do
          {:error,
           [error(path, "archive has #{length(files)} entries, limit is #{@max_entries}")]}
        else
          {:ok, files}
        end

      {:error, reason} ->
        {:error, [error(path, "archive could not be read: #{inspect(reason)}")]}
    end
  end

  defp entry(name, info, offset, comp_size) do
    %{
      name: to_string(name),
      size: elem(info, 1),
      directory: elem(info, 2) == :directory,
      offset: offset,
      compressed: comp_size
    }
  end

  defp names(entries, path) do
    cond do
      duplicate?(entries) ->
        {:error, [error(path, "archive entry names must be unique")]}

      Enum.any?(entries, &(not allowed?(&1.name))) ->
        {:error, [error(path, "archive entry path is not langspec.json or icons/")]}

      not Enum.any?(entries, &(&1.name == @langspec)) ->
        {:error, [error(path, "archive is missing langspec.json")]}

      true ->
        :ok
    end
  end

  defp duplicate?(entries) do
    names = Enum.map(entries, & &1.name)
    length(names) != length(Enum.uniq(names))
  end

  defp allowed?(@langspec), do: true
  defp allowed?("icons"), do: true
  defp allowed?("icons/"), do: true
  defp allowed?("icons/" <> rest), do: safe_icon?(rest)
  defp allowed?(_name), do: false

  defp safe_icon?(name) do
    name != "" and not String.starts_with?(name, "/") and not String.contains?(name, "\\") and
      not String.contains?(name, "..")
  end

  defp langspec(path, entries, max_bytes) do
    entry = Enum.find(entries, &(&1.name == @langspec))

    if entry.size > max_bytes do
      {:error, [error(path, "langspec.json is #{entry.size} bytes, limit is #{max_bytes}")]}
    else
      inflate(path, entry, max_bytes)
    end
  end

  defp inflate(path, entry, max_bytes) do
    with {:ok, bytes} <- File.read(path),
         {:ok, method, data} <- local(bytes, entry),
         {:ok, json} <- expand(method, data, entry, max_bytes),
         {:ok, spec} <- Jason.decode(json) do
      if byte_size(json) == entry.size do
        {:ok, spec}
      else
        {:error,
         [
           error(
             path,
             "langspec.json inflated to #{byte_size(json)} bytes, declared #{entry.size}"
           )
         ]}
      end
    else
      :over ->
        {:error, [error(path, "langspec.json exceeds #{max_bytes} bytes")]}

      {:error, %Jason.DecodeError{} = reason} ->
        {:error, [error(path, "langspec.json is not JSON: #{Exception.message(reason)}")]}

      {:error, reason} when is_binary(reason) ->
        {:error, [error(path, reason)]}

      {:error, reason} ->
        {:error, [error(path, "archive could not be read: #{inspect(reason)}")]}
    end
  end

  defp local(bytes, entry) do
    header = binary_part(bytes, entry.offset, 30)

    <<_sig::binary-size(4), _version::16-little, _flag::16-little, method::16-little,
      _time::16-little, _date::16-little, _crc::32-little, _comp::32-little, _uncomp::32-little,
      name_len::16-little, extra_len::16-little>> = header

    start = entry.offset + 30 + name_len + extra_len
    {:ok, method, binary_part(bytes, start, entry.compressed)}
  rescue
    ArgumentError -> {:error, "archive entry #{entry.name} is truncated"}
  end

  defp expand(0, data, entry, max_bytes) do
    if byte_size(data) > max_bytes or byte_size(data) != entry.size do
      :over
    else
      {:ok, data}
    end
  end

  defp expand(8, data, _entry, max_bytes) do
    z = :zlib.open()

    try do
      :zlib.inflateInit(z, -15)
      pump(z, data, [], 0, max_bytes)
    after
      :zlib.close(z)
    end
  end

  defp expand(_method, _data, entry, _max_bytes) do
    {:error, "archive entry #{entry.name} uses an unsupported compression method"}
  end

  defp pump(z, data, acc, size, max_bytes) do
    case :zlib.safeInflate(z, data) do
      {:continue, output} ->
        grow(z, [], acc, output, size, max_bytes, :continue)

      {:finished, output} ->
        grow(z, [], acc, output, size, max_bytes, :finished)
    end
  end

  defp grow(z, _data, acc, output, size, max_bytes, status) do
    grown = size + IO.iodata_length(output)

    cond do
      grown > max_bytes -> :over
      status == :continue -> pump(z, [], [output | acc], grown, max_bytes)
      true -> finish_inflate(z, [output | acc])
    end
  end

  defp finish_inflate(z, chunks) do
    :zlib.inflateEnd(z)
    {:ok, IO.iodata_to_binary(Enum.reverse(chunks))}
  end

  defp error(path, message) do
    %Error{
      construct: "archive",
      message: message,
      span: %Span{file: path, line: nil, column: nil}
    }
  end
end
