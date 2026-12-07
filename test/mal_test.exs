defmodule MALTest do
  use ExUnit.Case, async: true

  test "loads the MAL application" do
    assert Code.ensure_loaded?(MAL)
    assert Application.spec(:mal, :vsn) == ~c"0.0.1"
  end

  test "exampleLang oracle matches the recorded compiler hashes" do
    dir = Path.expand("fixtures/upstream/exampleLang", __DIR__)

    assert sha256(Path.join(dir, "exampleLang.mal")) ==
             "e855c48df29fff07e38b8b5a8bdf22a6f04f3033e0289f1566c3290bc2e67def"

    assert sha256(Path.join(dir, "exampleLang.yml")) ==
             "46f896655d28c331c84eb67797b498be30a26f4ca50d507b553ecaf41bf176f9"
  end

  defp sha256(path) do
    digest = :crypto.hash(:sha256, File.read!(path))
    Base.encode16(digest, case: :lower)
  end
end
