defmodule MAL.ModelTest do
  use ExUnit.Case, async: true

  test "the simple example model matches coreLang" do
    assert {:ok, language} = MAL.Language.load("test/fixtures/upstream/coreLang/main.mal")

    assert {:ok, model} =
             MAL.Model.load("test/fixtures/upstream/mal-toolbox/simple_example_model.yml")

    assert {:ok, model} = MAL.Model.validate(model, language)
    assert length(model.assets) == 14
    assert length(model.attackers) == 2
    assert model.metadata.lang_id == "org.mal-lang.coreLang"
    assert model.metadata.lang_version == "1.0.0"
    assert model.metadata.name == "Simple Example Model"
    assert model.metadata.extras["MAL-Toolbox Version"] == "0.2.0"

    {:ok, os} = MAL.Model.fetch_asset(model, 0)
    assert Enum.map(os.associations["appExecutedApps"], & &1.id) == [1, 2, 3]
    {:ok, program} = MAL.Model.fetch_asset(model, 1)
    assert program.defenses["notPresent"] == 1.0
    {:ok, attacker} = MAL.Model.fetch_attacker(model, 14)

    assert Enum.map(attacker.entry_points, &{&1.asset_id, &1.name}) == [
             {0, "OS App"},
             {6, "Credentials:6"},
             {7, "Credentials:7"},
             {9, "Credentials:9"}
           ]

    assert Enum.find(attacker.entry_points, &(&1.name == "Credentials:6")).steps == [
             "attemptCredentialsReuse"
           ]
  end

  test "json uses the same structs, including string ids" do
    yaml = File.read!("test/fixtures/upstream/mal-toolbox/simple_example_model.yml")
    assert {:ok, from_yaml} = MAL.Model.load_string(yaml, :yaml)
    encoded = Jason.encode!(model_to_json(from_yaml))
    assert {:ok, from_json} = MAL.Model.load_string(encoded, :json)
    assert from_json == from_yaml
  end

  test "validation reports type, cardinality, inverse, defense, and entry point" do
    language = association_language()

    over =
      pair(language, [
        {0, "appExecutedApps", [1, 2]},
        {1, "hostApp", [0]},
        {2, "hostApp", [0]}
      ])

    assert {:ok, _} = MAL.Model.validate(over, language)

    too_many =
      pair(language, [
        {0, "appExecutedApps", [1]},
        {1, "hostApp", [0, 2]},
        {2, "appExecutedApps", []}
      ])

    assert {:error, errors} = MAL.Model.validate(too_many, language)
    assert Enum.any?(errors, &(&1.construct == "cardinality" and &1.asset_id == 1))

    one_way =
      pair(language, [
        {0, "appExecutedApps", [1]},
        {1, "hostApp", []}
      ])

    assert {:error, errors} = MAL.Model.validate(one_way, language)
    assert Enum.any?(errors, &(&1.construct == "field"))

    unknown = MAL.Model.new([MAL.Model.asset(4, "x", "Missing")], [], meta())
    assert {:error, [%{construct: "asset", asset_id: 4}]} = MAL.Model.validate(unknown, language)

    defended =
      MAL.Model.new(
        [MAL.Model.asset(1, "host", "Application", defenses: %{"connect" => 1.0})],
        [],
        meta()
      )

    assert {:error, [%{construct: "defense", asset_id: 1}]} =
             MAL.Model.validate(defended, language)

    attacker =
      MAL.Model.new(
        [MAL.Model.asset(1, "host", "Application")],
        [MAL.Model.attacker(2, "Attacker", [MAL.Model.entry_point("host", 1, ["missing"])])],
        meta()
      )

    assert {:error, [error]} = MAL.Model.validate(attacker, language)
    assert error.construct == "attack_step"
    assert error.step == "missing"
    assert error.asset_id == 2
  end

  test "an abstract asset cannot be instantiated" do
    parent = MAL.Language.asset("Information", [], abstract: true)
    child = MAL.Language.asset("Data", [], parent: "Information")

    language =
      MAL.Language.new(
        [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
        [MAL.Language.category("C", [parent, child])],
        []
      )

    abstract = MAL.Model.new([MAL.Model.asset(1, "info", "Information")], [], meta())
    assert {:error, [%{construct: "asset"}]} = MAL.Model.validate(abstract, language)
    concrete = MAL.Model.new([MAL.Model.asset(1, "row", "Data")], [], meta())
    assert {:ok, _} = MAL.Model.validate(concrete, language)
  end

  test "a missing file and a broken document are errors" do
    assert {:error, [%{construct: "file"}]} = MAL.Model.load("test/fixtures/missing-model.yml")
    assert {:error, [%{construct: "syntax"}]} = MAL.Model.load_string("{", :json)
    assert {:error, [%{construct: "syntax"}]} = MAL.Model.load_string("assets: [", :yaml)

    path = Path.join(System.tmp_dir!(), "mal-model-#{System.unique_integer([:positive])}.txt")
    File.write!(path, "{}")
    assert {:error, [%{construct: "syntax", message: message}]} = MAL.Model.load(path)
    assert message =~ "unsupported model extension"
  end

  test "a document that is not the model shape names the field" do
    alias MAL.Model.Decode

    assert {:error, [%{message: "YAML document is empty"}]} = Decode.yaml("")

    assert {:error, [%{message: "YAML document must contain one document"}]} =
             Decode.yaml("a: 1\n---\nb: 2\n")

    assert {:ok, %{"flag" => true, "empty" => nil}} = Decode.yaml("flag: true\nempty: null\n")
    assert {:error, [%{message: "JSON document must be an object"}]} = Decode.json("[]")
    assert {:error, [%{message: "model document must be an object"}]} = Decode.model([])
    assert {:error, [%{message: "model is missing assets"}]} = Decode.model(%{})

    assert {:error, [%{message: "assets must be an object"}]} =
             Decode.model(shell(%{"assets" => []}))

    assert {:error, [%{message: "model is missing attackers"}]} = Decode.model(%{"assets" => %{}})

    assert {:error, [%{message: "attackers must be an object"}]} =
             Decode.model(shell(%{"assets" => %{}, "attackers" => []}))

    assert {:error, [%{message: "model is missing metadata"}]} =
             Decode.model(%{"assets" => %{}, "attackers" => %{}})

    assert {:error, [%{message: "metadata must be an object"}]} =
             Decode.model(shell(%{"assets" => %{}, "attackers" => %{}, "metadata" => []}))

    asset = %{"name" => "host", "type" => "Machine"}

    assert {:error, [%{message: "associated_assets must be an object"}]} =
             Decode.model(shell(%{"assets" => %{"1" => Map.put(asset, "associated_assets", [])}}))

    assert {:error, [%{message: "defenses must be an object"}]} =
             Decode.model(shell(%{"assets" => %{"1" => Map.put(asset, "defenses", [])}}))

    assert {:error, [%{message: "asset 1 must be an object"}]} =
             Decode.model(shell(%{"assets" => %{"1" => []}}))

    assert {:error, [%{message: "asset 1 is missing name"}]} =
             Decode.model(shell(%{"assets" => %{"1" => %{"type" => "Machine"}}}))

    assert {:error, [%{message: "asset 1 name must be a string"}]} =
             Decode.model(shell(%{"assets" => %{"1" => %{"name" => 1, "type" => "Machine"}}}))

    assert {:error, [%{message: "asset 1 name must be a string"}]} =
             Decode.model(
               shell(%{"assets" => %{"1" => %{"name" => [0x110000], "type" => "Machine"}}})
             )

    assert {:error, [%{message: "asset id must be an integer"}]} =
             Decode.model(shell(%{"assets" => %{"nope" => asset}}))

    assert {:error, [%{message: "asset id must be an integer"}]} =
             Decode.model(shell(%{"assets" => %{1.5 => asset}}))

    assert {:error, [%{message: "defense off must be a number"}]} =
             Decode.model(
               shell(%{"assets" => %{"1" => Map.put(asset, "defenses", %{"off" => "no"})}})
             )

    assert {:error, [%{message: "defense off must be a number"}]} =
             Decode.model(
               shell(%{"assets" => %{"1" => Map.put(asset, "defenses", %{"off" => :no})}})
             )

    attacker = %{"name" => "Attacker"}

    assert {:error, [%{message: "entry_points must be an object"}]} =
             Decode.model(
               shell(%{"attackers" => %{"2" => Map.put(attacker, "entry_points", [])}})
             )

    assert {:error, [%{message: "attack_steps must be a list"}]} =
             Decode.model(
               shell(%{
                 "attackers" => %{
                   "2" =>
                     Map.put(attacker, "entry_points", %{
                       "start" => %{"asset_id" => 1, "attack_steps" => "go"}
                     })
                 }
               })
             )

    assert {:ok, parts} =
             Decode.model(%{
               ~c"assets" => %{
                 ~c"1" => %{
                   :name => ~c"host",
                   "type" => "Machine",
                   "associated_assets" => %{:role => %{"2" => "other"}},
                   "defenses" => %{"on" => 1, "off" => "0.5"}
                 }
               },
               :attackers => %{
                 2 => %{
                   "name" => :Attacker,
                   "entry_points" => %{
                     :start => %{"asset_id" => ~c"1", "attack_steps" => ["go", ~c"next"]}
                   }
                 }
               },
               "metadata" => %{"langID" => "demo", "langVersion" => "1.0.0", "name" => "Demo"}
             })

    assert hd(parts.assets).name == "host"
    assert hd(parts.assets).defenses == %{"on" => 1.0, "off" => 0.5}
    assert hd(parts.attackers).name == "Attacker"
  end

  test "validation names a bad link, a duplicate, and a mismatched header" do
    language = association_language()
    host = MAL.Model.asset(0, "app 0", "Application")

    unknown_role =
      MAL.Model.asset(1, "app 1", "Application",
        associations: %{"nope" => [%{id: 0, name: "app 0"}]}
      )

    assert {:error, errors} =
             MAL.Model.validate(MAL.Model.new([host, unknown_role], [], meta()), language)

    assert Enum.any?(errors, &(&1.message =~ "is not a field"))

    missing =
      MAL.Model.asset(1, "app 1", "Application",
        associations: %{"hostApp" => [%{id: 9, name: "gone"}]}
      )

    assert {:error, errors} =
             MAL.Model.validate(MAL.Model.new([host, missing], [], meta()), language)

    assert Enum.any?(errors, &(&1.message =~ "missing asset 9"))

    renamed =
      MAL.Model.asset(1, "app 1", "Application",
        associations: %{"hostApp" => [%{id: 0, name: "wrong"}]}
      )

    back =
      MAL.Model.asset(0, "app 0", "Application",
        associations: %{"appExecutedApps" => [%{id: 1, name: "app 1"}]}
      )

    assert {:error, errors} =
             MAL.Model.validate(MAL.Model.new([back, renamed], [], meta()), language)

    assert Enum.any?(errors, &(&1.message =~ "which is 'app 0'"))

    other = MAL.Model.asset(3, "note", "Note")

    typed =
      MAL.Model.new(
        [
          MAL.Model.asset(0, "app 0", "Application",
            associations: %{"appExecutedApps" => [%{id: 3, name: "note"}]}
          ),
          other
        ],
        [],
        meta()
      )

    assert {:error, errors} = MAL.Model.validate(typed, typed_language())
    assert Enum.any?(errors, &(&1.message =~ "expected 'Application'"))

    twice =
      MAL.Model.asset(0, "app 0", "Application",
        associations: %{
          "appExecutedApps" => [%{id: 1, name: "app 1"}, %{id: 1, name: "app 1"}]
        }
      )

    peer =
      MAL.Model.asset(1, "app 1", "Application",
        associations: %{"hostApp" => [%{id: 0, name: "app 0"}]}
      )

    assert {:error, errors} =
             MAL.Model.validate(MAL.Model.new([twice, peer], [], meta()), language)

    assert Enum.any?(errors, &(&1.message =~ "more than once"))

    assert {:error, errors} =
             MAL.Model.validate(MAL.Model.new([host], [], meta()), required_language())

    assert Enum.any?(errors, &(&1.message =~ "minimum is 1"))

    or_defense =
      MAL.Model.asset(1, "host", "Application", defenses: %{"fullAccess" => 1.0})

    assert {:error, errors} =
             MAL.Model.validate(MAL.Model.new([or_defense], [], meta()), language)

    assert Enum.any?(errors, &(&1.message =~ "is not a defense"))

    attacker =
      MAL.Model.attacker(2, "Attacker", [MAL.Model.entry_point("host", 9, ["fullAccess"])])

    assert {:error, errors} =
             MAL.Model.validate(MAL.Model.new([host], [attacker], meta()), language)

    assert Enum.any?(errors, &(&1.construct == "entry_point"))

    wrong_meta = MAL.Model.metadata("other", "1.0.0", "Demo")
    assert {:error, errors} = MAL.Model.validate(MAL.Model.new([host], [], wrong_meta), language)
    assert Enum.any?(errors, &(&1.construct == "metadata"))

    bare =
      MAL.Language.new(
        [],
        [MAL.Language.category("C", [MAL.Language.asset("Application", [])])],
        []
      )

    assert {:ok, _} = MAL.Model.validate(MAL.Model.new([host], [], meta()), bare)

    duplicate = MAL.Model.new([host, %{host | name: "again"}], [], meta())
    assert {:error, errors} = MAL.Model.validate(duplicate, language)
    assert Enum.any?(errors, &(&1.message =~ "Duplicate asset id 0"))

    duplicate_attacker =
      MAL.Model.new(
        [host],
        [MAL.Model.attacker(2, "A", []), MAL.Model.attacker(2, "B", [])],
        meta()
      )

    assert {:error, errors} = MAL.Model.validate(duplicate_attacker, language)
    assert Enum.any?(errors, &(&1.message =~ "Duplicate attacker id 2"))

    child = MAL.Model.asset(1, "row", "Data", defenses: %{"notPresent" => 0.0})
    assert {:ok, _} = MAL.Model.validate(MAL.Model.new([child], [], meta()), inherited_language())

    model = MAL.Model.new([], [MAL.Model.attacker(2, "Attacker", [])], meta())
    assert MAL.Model.fetch_attacker(model, 9) == :error
  end

  test "the model declaration rejects a bad header, a bad value, and a bad type" do
    previous = Code.get_compiler_option(:ignore_module_conflict)
    Code.put_compiler_option(:ignore_module_conflict, true)

    on_exit(fn -> Code.put_compiler_option(:ignore_module_conflict, previous) end)

    code = ~s"""
    defmodule DeclLang do
      def language do
        step = MAL.Language.attack_step("notPresent", :defense, [])
        machine = MAL.Language.asset("Machine", [step])
        MAL.Language.new(
          [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
          [MAL.Language.category("C", [machine])],
          []
        )
      end
    end
    """

    assert [{DeclLang, _}] = Code.compile_string(code)

    good = ~s"""
    defmodule DeclGood do
      use MAL.Model, language: DeclLang
      metadata :demo, :"1.0.0", :Demo
      asset 1, :host, :Machine do
        link :missing, 2, :other
        defense :notPresent, 1
      end
    end
    """

    assert_raise CompileError, ~r/is not a field/, fn -> Code.compile_string(good) end

    assert_raise CompileError, ~r/a model needs metadata/, fn ->
      Code.compile_string(~s"""
      defmodule DeclNoMeta do
        use MAL.Model, language: DeclLang
        asset 1, "host", "Machine" do
        end
      end
      """)
    end

    assert_raise CompileError, ~r/asset id must be an integer/, fn ->
      Code.compile_string(~s"""
      defmodule DeclBadId do
        use MAL.Model, language: DeclLang
        metadata "demo", "1.0.0", "Demo"
        asset "no", "host", "Machine" do
        end
      end
      """)
    end

    assert_raise CompileError, ~r/asset name must be a binary/, fn ->
      Code.compile_string(~s"""
      defmodule DeclBadName do
        use MAL.Model, language: DeclLang
        metadata "demo", "1.0.0", "Demo"
        asset 1, 1, "Machine" do
        end
      end
      """)
    end

    assert_raise CompileError, ~r/defense value must be a number/, fn ->
      Code.compile_string(~s"""
      defmodule DeclBadDefense do
        use MAL.Model, language: DeclLang
        metadata "demo", "1.0.0", "Demo"
        asset 1, "host", "Machine" do
          defense "notPresent", "on"
        end
      end
      """)
    end

    assert_raise CompileError, ~r/attack steps must be a list/, fn ->
      Code.compile_string(~s"""
      defmodule DeclBadSteps do
        use MAL.Model, language: DeclLang
        metadata "demo", "1.0.0", "Demo"
        asset 1, "host", "Machine" do
        end
        attacker 2, "Attacker" do
          entry_point "host", 1, "connect"
        end
      end
      """)
    end
  end

  defp association_language do
    left = MAL.Language.endpoint("Application", "hostApp", MAL.Language.cardinality(0, 1))

    right =
      MAL.Language.endpoint("Application", "appExecutedApps", MAL.Language.cardinality(0, nil))

    assoc = MAL.Language.association("AppExecution", left, right)
    defense = MAL.Language.attack_step("notPresent", :defense, [])
    step = MAL.Language.attack_step("fullAccess", :or, [])
    app = MAL.Language.asset("Application", [defense, step])

    MAL.Language.new(
      [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      [MAL.Language.category("C", [app])],
      [assoc]
    )
  end

  defp pair(_language, links) do
    assets =
      Enum.map([0, 1, 2], fn id ->
        associations =
          for {^id, role, targets} <- links, into: %{} do
            {role, Enum.map(targets, &%{id: &1, name: "app #{&1}"})}
          end

        MAL.Model.asset(id, "app #{id}", "Application", associations: associations)
      end)

    MAL.Model.new(assets, [], meta())
  end

  defp meta, do: MAL.Model.metadata("demo", "1.0.0", "Demo")

  defp shell(overrides) do
    Map.merge(
      %{
        "assets" => %{},
        "attackers" => %{},
        "metadata" => %{"langID" => "demo", "langVersion" => "1.0.0", "name" => "Demo"}
      },
      overrides
    )
  end

  defp typed_language do
    left = MAL.Language.endpoint("Application", "hostApp", MAL.Language.cardinality(0, 1))

    right =
      MAL.Language.endpoint("Application", "appExecutedApps", MAL.Language.cardinality(0, nil))

    app = MAL.Language.asset("Application", [])
    note = MAL.Language.asset("Note", [])

    MAL.Language.new(
      [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      [MAL.Language.category("C", [app, note])],
      [MAL.Language.association("AppExecution", left, right)]
    )
  end

  defp required_language do
    left = MAL.Language.endpoint("Application", "hostApp", MAL.Language.cardinality(1, 1))

    right =
      MAL.Language.endpoint("Application", "appExecutedApps", MAL.Language.cardinality(0, nil))

    app = MAL.Language.asset("Application", [])

    MAL.Language.new(
      [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      [MAL.Language.category("C", [app])],
      [MAL.Language.association("AppExecution", left, right)]
    )
  end

  defp inherited_language do
    defense = MAL.Language.attack_step("notPresent", :defense, [])
    parent = MAL.Language.asset("Information", [defense], abstract: true)
    child = MAL.Language.asset("Data", [], parent: "Information")

    MAL.Language.new(
      [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      [MAL.Language.category("C", [parent, child])],
      []
    )
  end

  defp model_to_json(model) do
    %{
      "metadata" =>
        Map.merge(model.metadata.extras, %{
          "langID" => model.metadata.lang_id,
          "langVersion" => model.metadata.lang_version,
          "name" => model.metadata.name
        }),
      "assets" => Map.new(model.assets, &{Integer.to_string(&1.id), asset_json(&1)}),
      "attackers" => Map.new(model.attackers, &{Integer.to_string(&1.id), attacker_json(&1)})
    }
  end

  defp asset_json(asset) do
    %{
      "name" => asset.name,
      "type" => asset.type,
      "associated_assets" =>
        Map.new(asset.associations, fn {role, links} ->
          {role, Map.new(links, &{Integer.to_string(&1.id), &1.name})}
        end),
      "defenses" => asset.defenses
    }
  end

  defp attacker_json(attacker) do
    %{
      "name" => attacker.name,
      "entry_points" =>
        Map.new(attacker.entry_points, fn point ->
          {point.name, %{"asset_id" => point.asset_id, "attack_steps" => point.steps}}
        end)
    }
  end
end
