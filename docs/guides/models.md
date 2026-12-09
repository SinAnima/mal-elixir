# Instance models

An instance model names particular assets. The language says an application can execute other applications. The model says OS App executes Program 1, Program 2, and IDPS 1.

`MAL.Model.load/1` reads a `.yml`, `.yaml`, or `.json` file in the mal-toolbox shape. `load_string/2` reads the same document from a binary, with `:yaml` or `:json`. Both return `{:ok, model}` or `{:error, errors}`. Loading does not check the model against a language. `MAL.Model.validate/2` does.

## What is stored

Each asset has an integer id, a binary name, and a language type. `associated_assets` is a role pointing at a list of `%{id, name}`. Defense values are floats. Attackers have entry points, and each entry point names an asset id and attack-step names. Metadata keeps `langID`, `langVersion`, the model name, and any other header keys.

```elixir
step = MAL.Language.attack_step("connect", :or, [])
defense = MAL.Language.attack_step("notPresent", :defense, [])
machine = MAL.Language.asset("Machine", [defense, step])

language =
  MAL.Language.new(
    [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
    [MAL.Language.category("System", [machine])],
    []
  )

source = """
metadata:
  langID: demo
  langVersion: "1.0.0"
  name: Demo
assets:
  "1":
    name: host
    type: Machine
    defenses:
      notPresent: 1.0
attackers:
  "2":
    name: Attacker
    entry_points:
      host:
        asset_id: 1
        attack_steps: [connect]
"""

{:ok, model} = MAL.Model.load_string(source, :yaml)
model.metadata.lang_id
```

JSON may write the ids as strings. They are stored as integers.

## Checking it against a language

```elixir
{:ok, model} = MAL.Model.validate(model, language)
hd(model.assets).name
```

Validation rejects a model when a type is missing or abstract, a role is not a far field of that type, the other end is not the opposite asset or one of its subtypes, the number of links falls outside the far cardinality, or the inverse role does not point back. A defense name must be a defense step. An entry point must name an asset and steps that exist on its type. `langID` and `langVersion` must match the language defines when those defines are present.

A model that fails this check is not analyzed. `MAL.AttackGraph.generate/3` runs the same check and returns the errors.

## Declaring one in Elixir

`use MAL.Model, language: SomeLanguage` checks the declaration while the module compiles. `SomeLanguage` must define `language/0`. Atoms used as names need a colon.

```elixir
defmodule DemoLanguage do
  def language do
    step = MAL.Language.attack_step("connect", :or, [])
    defense = MAL.Language.attack_step("notPresent", :defense, [])
    machine = MAL.Language.asset("Machine", [defense, step])

    MAL.Language.new(
      [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      [MAL.Language.category("System", [machine])],
      []
    )
  end
end

defmodule DemoModel do
  use MAL.Model, language: DemoLanguage

  metadata "demo", "1.0.0", "Demo"

  asset 1, "host", "Machine" do
    defense "notPresent", 1.0
  end

  attacker 2, "Attacker" do
    entry_point "host", 1, ["connect"]
  end
end

DemoModel.model().metadata.name
```

`DemoModel.model/0` is the same struct `MAL.Model.new/3` builds.
