defmodule MAL.LivebookTest do
  use ExUnit.Case, async: false

  test "documented elixir examples evaluate" do
    previous = Code.get_compiler_option(:ignore_module_conflict)
    Code.put_compiler_option(:ignore_module_conflict, true)

    on_exit(fn ->
      Code.put_compiler_option(:ignore_module_conflict, previous)
    end)

    paths =
      Path.wildcard("docs/**/*.livemd") ++
        ["README.md" | Path.wildcard("docs/guides/*.md")]

    assert paths != []
    Enum.each(paths, &evaluate!/1)
  end

  defp evaluate!(path) do
    cells = elixir_cells(File.read!(path))

    Enum.reduce(cells, [], fn {index, source}, binding ->
      if skip?(source) do
        binding
      else
        try do
          # Cells may print; keep that output out of the test log.
          {{_value, binding}, _output} =
            ExUnit.CaptureIO.with_io(fn -> Code.eval_string(source, binding) end)

          binding
        rescue
          exception ->
            flunk("""
            #{path} cell #{index} failed
            #{Exception.format(:error, exception, __STACKTRACE__)}

            #{source}
            """)
        end
      end
    end)
  end

  defp elixir_cells(markdown) do
    ~r/```elixir\n(.*?)```/s
    |> Regex.scan(markdown, capture: :all_but_first)
    |> Enum.with_index(1)
    |> Enum.map(fn {[source], index} -> {index, String.trim(source)} end)
    |> Enum.reject(fn {_index, source} -> source == "" end)
  end

  defp skip?(source) do
    String.contains?(source, "Mix.install") or String.contains?(source, "def deps")
  end
end
