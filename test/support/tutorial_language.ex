defmodule MAL.TutorialLanguage do
  @moduledoc """
  The derived exampleLang subset, declared with `use MAL.Language`.
  """

  use MAL.Language

  define(id: "exampleLang", version: "2.0.0")

  category "System" do
    asset "Machine" do
      step("connect", :or, reaches: ["authCompromise"])
      step("authenticate", :or, reaches: ["authCompromise"])
      step("authCompromise", :and, reaches: ["compromise"])
      step("compromise", :or, reaches: ["storesCreds.access", "networks.communicate"])
    end

    asset "Credentials" do
      step("access", :or, reaches: ["useUnencrypted", "crack"])
      step("useUnencrypted", :and, reaches: ["use"])
      step("crack", :or, reaches: ["use"])
      step("use", :or, reaches: ["authenticates.authenticate"])
    end

    asset "Network" do
      step("communicate", :or, reaches: ["parties.connect"])
    end
  end

  association("Communication", {"Machine", "parties", :star}, {"Network", "networks", :star})
  association("Storage", {"Machine", "storedOn", {0, 1}}, {"Credentials", "storesCreds", :star})

  association(
    "Access",
    {"Machine", "authenticates", {0, 1}},
    {"Credentials", "authCreds", :star}
  )
end
