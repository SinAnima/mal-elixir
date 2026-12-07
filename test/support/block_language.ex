defmodule MAL.BlockLanguage do
  @moduledoc """
  A language whose reaches are declared with the `reaches/1` block form.
  """

  use MAL.Language

  define(id: "block", version: "0.0.1")

  category "C" do
    asset "A" do
      step "s", :or do
        reaches("t")
        reaches("role.u")
      end

      step("t", :and)
    end

    asset "B" do
      step("u", :or)
    end
  end

  association("Rel", {"A", "near", 1}, {"B", "role", :star})
end
