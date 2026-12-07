defmodule MAL.LivebookTest do
  use ExUnit.Case, async: false

  test "livebooks evaluate" do
    Code.put_compiler_option(:ignore_module_conflict, true)

    paths = Path.wildcard("docs/**/*.livemd")
    assert paths != []

    Enum.each(paths, &evaluate!/1)
  end

  defp evaluate!(path) do
    cells = elixir_cells(File.read!(path))
    assert cells != [], "no Elixir cells in #{path}"

    Enum.reduce(cells, [], fn {index, source}, binding ->
      if mix_install?(source) do
        binding
      else
        try do
          {_value, binding} = Code.eval_string(source, binding)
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

  defp mix_install?(source), do: String.contains?(source, "Mix.install")
end
