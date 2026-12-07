# Declaring a MAL language

Version 0.1.0 loads defines, categories, assets, OR and AND attack steps, `->` reaches, and associations. `MAL.Language.load/1` reads a file. `load_string/2` reads a binary. Both return `{:ok, language}` or `{:error, errors}`. An error carries a construct name, a message, and, when the failure has a location, a 1-based span.

The worked example, including the same language as source text, is [Declaring a language](../examples/declaring-a-language.livemd).

```elixir
source = """
#id: "demo"
#version: "1.0.0"

category System {
  asset Machine {
    | connect
      -> compromise
    | compromise
  }
}
"""

{:ok, language} = MAL.Language.load_string(source)
{:ok, asset} = MAL.Language.fetch_asset(language, "Machine")
MAL.Language.steps(asset)
```

Names are binaries. `MAL.Language.defines/1` keeps every `#key: "value"` in source order. `fetch_define/2` returns the effective value, and a later `#id` or `#version` replaces the earlier one. Both defines are required. `#id` must be non-empty. `#version` must match the mal-toolbox pattern `\d+\.\d+\.\d+` at the start of the string, so `1.2.3-rc` is accepted and `1` is not.

A reach is a step on the same asset, or one hop `role.step`. The role is the far field of an association: the name on the other side from the asset that contains the step. `*` is minimum 0 and no maximum. `0..1` is minimum 0 and maximum 1. `1` and `1..*` are different.

`MAL.Language.project/1` is the shape compared with mal-toolbox. A local reach has `association` and `field` set to `nil`. A hop names the target asset, the target step, the association, and the field written in the source.

## Elixir declarations

`use MAL.Language` builds the same structure. Atoms used as names become binaries. The module defines `language/0` after validation. A module that fails validation raises `CompileError`. An attack step kind other than `:or` or `:and` raises `ArgumentError` when the macro expands.

```elixir
defmodule Tutorial do
  use MAL.Language

  define id: "tutorial", version: "1.0.0"

  category "System" do
    asset "Machine" do
      step "connect", :or, reaches: ["compromise"]
      step "compromise", :or, reaches: ["storesCreds.access"]
    end

    asset "Credentials" do
      step "access", :or
    end
  end

  association "Storage",
    {"Machine", "storedOn", {0, 1}},
    {"Credentials", "storesCreds", :star}
end
```

`:star` and `"*"` are minimum 0 and no maximum. An integer is an exact count. `{min, max}` is a range, and `max` may be `:star` or `nil`.

`MAL.Language.normalize/1` drops spans. The tests check that the macro module and the parsed `.mal` file normalize to the same map.

## What fails closed

The checked-in exampleLang file does not load. It contains `# encrypted` and `[HardAndCertain]`. The errors name the constructs `defense` and `ttc` and point at those lines. `test/fixtures/derived/example_subset.mal` is that language with those two constructs removed. It is marked as derived in the file header. It is not a verbatim copy.

`include`, `abstract`, `extends`, `+>`, `let`, info strings, existence steps, `<-`, set operators, transitive `*`, type filters, `action` and `effect`, `A>` and `R>`, detectors, `@` tags, and `{C,I,A}` are the same kind of error. The list and the tests are in `../COMPATIBILITY.md`.
