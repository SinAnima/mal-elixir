defmodule MAL.Mermaid do
  @moduledoc """
  Escapes text for a Mermaid node or edge label.

  Mermaid reads entity codes such as `#quot;` inside a quoted label. A
  backslash is not an escape. This module writes one code per character
  in a single pass, so a code's `#` and `;` are not escaped again.

  ## Example

      iex> MAL.Mermaid.escape(~s(say "hi"))
      "say #quot;hi"

  """

  @entities %{
    "\"" => "#quot;",
    "#" => "#35;",
    ";" => "#59;",
    "|" => "#124;",
    "[" => "#91;",
    "]" => "#93;",
    "<" => "#lt;",
    ">" => "#gt;",
    "&" => "#amp;"
  }

  @chars Map.keys(@entities)

  @doc """
  Replaces Mermaid-special characters with entity codes.

  A newline is left unchanged. Callers that want a line break split on
  `"\\n"`, escape each line, and join with `<br/>`.

  ## Examples

      iex> MAL.Mermaid.escape("a#b;c")
      "a#35;b#59;c"

  """
  @spec escape(String.t()) :: String.t()
  def escape(text) when is_binary(text) do
    String.replace(text, @chars, &Map.fetch!(@entities, &1))
  end

  @doc """
  Escapes each line and joins the lines with `<br/>`.

  ## Examples

      iex> MAL.Mermaid.lines("a" <> <<10>> <> "b")
      "a<br/>b"

  """
  @spec lines(String.t()) :: String.t()
  def lines(text) when is_binary(text) do
    text
    |> String.split("\n")
    |> Enum.map_join("<br/>", &escape/1)
  end
end
