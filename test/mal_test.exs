defmodule MALTest do
  use ExUnit.Case, async: true

  test "loads the MAL application" do
    assert Code.ensure_loaded?(MAL)
    assert Application.spec(:mal, :vsn) == ~c"0.1.0"
  end

  test "exampleLang oracle matches the recorded compiler hashes" do
    dir = Path.expand("fixtures/upstream/exampleLang", __DIR__)

    assert sha256(Path.join(dir, "exampleLang.mal")) ==
             "e855c48df29fff07e38b8b5a8bdf22a6f04f3033e0289f1566c3290bc2e67def"

    assert sha256(Path.join(dir, "exampleLang.yml")) ==
             "46f896655d28c331c84eb67797b498be30a26f4ca50d507b553ecaf41bf176f9"

    assert sha256(Path.join(dir, "exampleLang.json")) ==
             "604bc7ff70dc4dc9c9d53c5c74dfa155c7fb1dc8b1c1e9639516ad8cafd30d36"
  end

  test "association_lang oracle matches the recorded compiler hashes" do
    dir = Path.expand("fixtures/upstream/mal-toolbox", __DIR__)

    assert sha256(Path.join(dir, "association_lang.mal")) ==
             "840dfe7cf36e588608ff5f4b4c9e75b7da27880798896b2b461c18158742cf88"

    assert sha256(Path.join(dir, "association_lang.yml")) ==
             "f4b8f911c48bd720191c5be0186db16d1a00f78ac10688a8898e21df92e9e3c0"

    assert sha256(Path.join(dir, "association_lang.json")) ==
             "78a9079ab8586372dcda8031d3d8ad20c66e838de77e05212da78ef39bf61dc6"
  end

  defp sha256(path) do
    digest = :crypto.hash(:sha256, File.read!(path))
    Base.encode16(digest, case: :lower)
  end
end
