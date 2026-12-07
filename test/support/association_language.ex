defmodule MAL.AssociationLanguage do
  @moduledoc """
  `association_lang.mal` declared with `use MAL.Language`.
  """

  use MAL.Language

  define(id: "test-associations", version: "0.0.0")

  category "Test" do
    asset "AssetA" do
      step("attackC", :or, reaches: ["c_of_A.hack"])
      step("attackB", :or, reaches: ["b_of_A.hack"])
    end

    asset "AssetB" do
      step("hack", :or)
      step("attackC", :or, reaches: ["c_of_B.hack"])
      step("attackB", :or, reaches: ["b_of_B.hack"])
    end

    asset "AssetC" do
      step("hack", :or)
      step("attackC", :or, reaches: ["c_of_C.hack"])
      step("attackB", :or, reaches: ["b_of_C.hack"])
    end

    asset "AssetD" do
      step("attackC", :or, reaches: ["c_of_D.hack"])
      step("attackB", :or, reaches: ["b_of_D.hack"])
    end
  end

  association("AssocAC", {"AssetA", "a", :star}, {"AssetC", "c_of_A", :star})
  association("AssocBC", {"AssetB", "b", :star}, {"AssetC", "c_of_B", :star})
  association("AssocCC", {"AssetC", "c", :star}, {"AssetC", "c_of_C", :star})
  association("AssocDC", {"AssetD", "d", :star}, {"AssetC", "c_of_D", :star})
  association("AssocAB", {"AssetA", "a", :star}, {"AssetB", "b_of_A", :star})
  association("AssocBB", {"AssetB", "b", :star}, {"AssetB", "b_of_B", :star})
  association("AssocCB", {"AssetC", "c", :star}, {"AssetB", "b_of_C", :star})
  association("AssocDB", {"AssetD", "d", :star}, {"AssetB", "b_of_D", :star})
end
