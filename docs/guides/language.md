# Declaring a MAL language

Version 0.4.0 loads the language subset in `docs/COMPATIBILITY.md`, including coreLang 1.0.0. `MAL.Language.load/1` reads a `.mal` file or a mal-langspec 1.0.0 `.mar` archive. `load_string/2` reads a binary. Both return `{:ok, language}` or `{:error, errors}`. An error carries a construct name, a message, and, when the failure has a location, a 1-based span. DynaMAL and detectors are still errors. The coreLang walk-through is [Using coreLang](corelang.md).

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

A reach is a step on the same asset, or a hop `role.step`. The role is the far field of an association: the name on the other side from the asset that contains the step. coreLang also uses collect, union, intersection, difference, transitive `*`, `let`, and type filters. Those forms are in [Using coreLang](corelang.md). The near role, the bracket name on the asset that contains the step, is rejected. `*` is minimum 0 and no maximum. `0..1` is minimum 0 and maximum 1. `1` and `1..*` are different. `5..2` is accepted, with minimum 5 and maximum 2.

## Grammar

The subset is defines, comments, categories, assets, `|` and `&` steps, `->` reaches of one local step or one `role.step` hop, and associations. Identifiers are `[A-Za-z0-9_]+`, including a name that is only digits. A string keeps the characters between the quotes, including backslashes. `| action` and `| effect` are syntax errors, because those words are keywords and leave the step without a name.

## Diagnostics

A syntax error reports the furthest point the parser reached. This file fails on the hyphen, at line 4:

```elixir
{:error, [error]} =
  MAL.Language.load_string("""
  #id: "x"
  #version: "1.0.0"
  category C {
      asset asset-name { | s }
  }
  """)

true = error.construct == "syntax" and error.span.line == 4 and error.span.column == 16
```

## Constructors

`MAL.Language.validate/1` checks a language built with the constructors. A missing span does not raise.

```elixir
language =
  MAL.Language.new(
    [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
    [MAL.Language.category("C", [MAL.Language.asset("A", [MAL.Language.attack_step("s", :or, [])])])],
    []
  )

{:ok, language} = MAL.Language.validate(language)
```

`MAL.Language.project/1` is the shape compared with mal-toolbox. A local reach has `association` and `field` set to `nil`. A hop names the target asset, the target step, the association, and the field written in the source.

## Elixir declarations

`use MAL.Language` builds defines, categories, assets, associations, and steps. It does not build every field the text frontend stores. `step/3` accepts `:or`, `:and`, and `:defense`, and forwards `ttc`, `tags`, `cia`, `info`, and `append`. Reaches stay one hop. `:existence` and `:absence` stay in the text, which is where `<-` preconditions are written. Atoms used as names become binaries. Write `:System`, not `System`: a capitalized word without a colon is an Elixir alias and is rejected. The module defines `language/0` after validation. A module that fails validation raises `CompileError` with the file name. Another attack step kind raises `ArgumentError` when the macro expands. An unknown step option raises `CompileError`. `asset` outside `category`, `step` outside `asset`, and `reaches` outside `step` raise `CompileError`. An invalid name raises `CompileError`.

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

`MAL.Language.normalize/1` drops spans. The tests check that the macro module and the parsed `.mal` file normalize to the same map. `fetch_asset/2` returns the first asset when a name is repeated. `project/1` keeps the last.

## What fails closed

exampleLang loads. `# encrypted` is a defense and `[HardAndCertain]` is the compiler value `%{"type" => "function", "name" => "HardAndCertain", "arguments" => []}`. `test/fixtures/derived/example_subset.mal` is that language with those two constructs removed. It is marked as derived in the file header. It remains the overlap check against the compiler steps that do not use them.

`action`, `effect`, `A>`, `R>`, and detectors are still errors. A bracket that is outside the time-to-compromise grammar is a syntax error. The list and the tests are in `../COMPATIBILITY.md`.

A file that already contains a deferred construct is not checked for missing steps or fields. Those semantic errors appear after the deferred constructs are removed.
