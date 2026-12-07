defmodule MAL.LanguageTest do
  use ExUnit.Case, async: true

  alias MAL.CompilerProjection
  alias MAL.Language
  alias MAL.Language.Error

  @association "test/fixtures/upstream/mal-toolbox/association_lang.mal"
  @association_json "test/fixtures/upstream/mal-toolbox/association_lang.json"
  @example "test/fixtures/upstream/exampleLang/exampleLang.mal"
  @example_json "test/fixtures/upstream/exampleLang/exampleLang.json"
  @derived "test/fixtures/derived/example_subset.mal"

  test "association_lang matches the compiler projection" do
    assert {:ok, language} = Language.load(@association)
    assert {:ok, asset_a} = Language.fetch_asset(language, "AssetA")
    assert Enum.map(Language.steps(asset_a), & &1.name) == ["attackC", "attackB"]

    ours = language |> Language.project() |> CompilerProjection.sort()
    theirs = @association_json |> File.read!() |> Jason.decode!() |> CompilerProjection.project()

    assert ours.assets == theirs.assets
    assert ours.associations == theirs.associations
    assert ours.id == "test-associations"
    assert ours.version == "0.0.0"
  end

  test "the association macro normalizes equal to the parsed file" do
    assert {:ok, parsed} = Language.load(@association)

    assert Language.normalize(MAL.AssociationLanguage.language()) ==
             Language.normalize(parsed)
  end

  test "the tutorial macro normalizes equal to the derived source" do
    assert {:ok, parsed} = Language.load(@derived)

    assert Language.normalize(MAL.TutorialLanguage.language()) == Language.normalize(parsed)
    assert Language.normalize(MAL.BlockLanguage.language()) == Language.normalize(block_source())
  end

  test "the derived subset agrees with the exampleLang compiler on shared steps" do
    assert {:ok, language} = Language.load(@derived)
    ours = language |> Language.project() |> CompilerProjection.sort()
    theirs = @example_json |> File.read!() |> Jason.decode!() |> CompilerProjection.project()

    assert CompilerProjection.overlaps?(ours, theirs)
    assert ours.assets["Machine"]["authCompromise"].type == "and"

    assert ours.assets["Credentials"]["crack"].reaches == [
             %{asset: "Credentials", step: "use", association: nil, field: nil}
           ]

    storage = Enum.find(ours.associations, &(&1.name == "Storage"))
    assert storage.left == %{asset: "Machine", field: "storedOn", min: 0, max: 1}
    refute Map.has_key?(ours.assets["Credentials"], "encrypted")
  end

  test "exampleLang fails on the defense and the time-to-compromise" do
    assert {:error, errors} = Language.load(@example)
    assert error?(errors, "defense", 51)
    assert error?(errors, "ttc", 45)
    assert Enum.all?(errors, &(&1.span.file == @example))
  end

  test "required messages match the recorded compiler text" do
    assert {:error, [%Error{message: "Asset 'A' previously defined at 4"}]} =
             Language.load_string("""
             #id: "test-lang"
             #version: "0.0.0"
             category Dup {
                 asset A { | s }
                 asset A { | s }
             }
             """)

    assert {:error,
            [%Error{message: "Attack step 'nonExistingStep' not defined for asset 'asset'"}]} =
             Language.load_string("""
             #id: "test-lang"
             #version: "0.0.0"
             category TestCategory {
                 asset asset {
                     | step1 -> nonExistingStep
                 }
             }
             """)

    assert {:error, [%Error{message: "Missing required define '#id: \"\"'"}]} =
             Language.load_string(~s(#version: "1.0.0"\n))

    assert {:error, [%Error{message: "Missing required define '#version: \"\"'"}]} =
             Language.load_string(~s(#id: "x"\n))
  end

  test "rejects empty id, a non-semver version, and a repeated define" do
    assert {:error, [%Error{message: "Define 'id' cannot be empty"}]} =
             Language.load_string(~s(#id: ""\n#version: "1.0.0"\n))

    assert {:error, [error]} = Language.load_string(~s(#id: "x"\n#version: "1"\n))

    assert error.message ==
             "Define 'version' must be valid semantic versioning without pre-release identifier and build metadata"

    assert {:ok, language} =
             Language.load_string(
               ~s(#id: "x"\n#version: "1.2.3-rc"\ncategory C { asset A { | s } }\n)
             )

    assert {:ok, "1.2.3-rc"} = Language.fetch_define(language, "version")

    assert {:error, [%Error{message: "Define 'key' previously defined at line 3"}]} =
             Language.load_string(~s(#id: "x"\n#version: "1.0.0"\n#key: "a"\n#key: "b"\n))
  end

  test "the later id and version definitions win" do
    assert {:ok, language} =
             Language.load_string(
               ~s(#id: "first"\n#id: "second"\n#version: "1.0.0"\n#version: "2.0.0"\n)
             )

    assert {:ok, "second"} = Language.fetch_define(language, "id")
    assert {:ok, "2.0.0"} = Language.fetch_define(language, "version")
    assert length(Language.defines(language)) == 4
  end

  test "illegal asset names are syntax errors with a location" do
    for name <- ["asset-name", "asset.name", "asset name", "asset$"] do
      source = """
      #id: "test-lang"
      #version: "0.0.0"
      category TestCategory {
          asset #{name} {
              | step1
          }
      }
      """

      assert {:error, [%Error{construct: "syntax", span: span}]} =
               Language.load_string(source, file: "illegal.mal")

      assert span.file == "illegal.mal"
      assert span.line >= 1
      assert span.column >= 1
    end
  end

  test "a valid identifier and an empty category load" do
    assert {:ok, language} =
             Language.load_string("""
             #id: "test-lang"
             #version: "0.0.0"
             category TestCategory {
                 asset Valid_Asset { | step1 }
             }
             category Empty {}
             """)

    assert {:ok, asset} = Language.fetch_asset(language, "Valid_Asset")
    assert hd(Language.steps(asset)).kind == :or
    assert Enum.map(Language.categories(language), & &1.name) == ["TestCategory", "Empty"]
  end

  test "trailing junk is a syntax error" do
    assert {:error, [%Error{construct: "syntax", span: %{line: line}}]} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C { asset A { | s } }
             !!!
             """)

    assert line >= 1
  end

  test "deferred constructs are reported with file, line, and name" do
    samples = [
      {"include", ~s(include "other.mal"\n), "include"},
      {"abstract", "category C {\nabstract asset A { | s }\n}\n", "abstract"},
      {"extends", "category C {\nasset A { | s }\nasset B extends A { | t }\n}\n", "extends"},
      {"append", "category C { asset A { | s +> t } }\n", "append"},
      {"let", "category C { asset A {\nlet x = b\n| s } }\n", "let"},
      {"info", ~s(category C { asset A user info: "hi" { | s } }\n), "info"},
      {"defense", "category C { asset A { # encrypted } }\n", "defense"},
      {"ttc", "category C { asset A { | s [HardAndCertain] } }\n", "ttc"},
      {"existence", "category C { asset A { E present\n!E absent } }\n", "existence"},
      {"precondition", "category C { asset A { | s <- t } }\n", "precondition"},
      {"set", "category C { asset A { | s -> a \\/ b } }\n", "set"},
      {"transitive", "category C { asset A { | s -> a* } }\n", "transitive"},
      {"type_filter", "category C { asset A { | s -> a[T].b } }\n", "type_filter"},
      {"action", "category C { asset A { | action s } }\n", "action"},
      {"effect", "category C { asset A { | effect s } }\n", "effect"},
      {"causal", "category C { asset A { | s A> t } }\n", "causal"},
      {"causal_remove", "category C { asset A { | s R> t } }\n", "causal"},
      {"detector", "category C { asset A { | s ! det.name } }\n", "detector"},
      {"tag", "category C { asset A { | s @tag } }\n", "tag"},
      {"cia", "category C { asset A { | s {C,I,A} } }\n", "cia"},
      {"collect", "category C { asset A { | s -> a.b.c } }\n", "collect"}
    ]

    for {label, body, construct} <- samples do
      source = ~s(#id: "x"\n#version: "1.0.0"\n) <> body

      assert {:error, errors} = Language.load_string(source, file: label <> ".mal"),
             label

      assert Enum.any?(errors, fn error ->
               error.construct == construct and error.span.file == label <> ".mal" and
                 error.span.line >= 1
             end),
             label
    end
  end

  test "inheritance fixtures fail on extends and append" do
    for path <- [
          "test/fixtures/upstream/mal-toolbox/attackstep_inherit.mal",
          "test/fixtures/upstream/mal-toolbox/attackstep_override.mal"
        ] do
      assert {:error, errors} = Language.load(path)
      assert Enum.any?(errors, &(&1.construct == "extends"))
      assert Enum.any?(errors, &(&1.construct == "append"))
    end
  end

  test "association endpoints, duplicate steps, and missing fields use the compiler text" do
    assert {:error, [%Error{message: "Right asset 'A' is not defined"}]} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C { asset A { | s } }
             associations { A [a] * <-- Rel --> * [b] Missing }
             """)

    assert {:error, [%Error{message: "Left asset 'X' is not defined"}]} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C { asset A { | s } }
             associations { X [a] * <-- Rel --> * [b] A }
             """)

    assert {:error, [%Error{message: "Attack step 's' previously defined at 3"}]} =
             Language.load_string(
               ~s(#id: "x"\n#version: "1.0.0"\ncategory C { asset A { | s | s } }\n)
             )

    assert {:error, [%Error{message: message}]} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C { asset A { | s -> noSuch.b } }
             """)

    assert message ==
             "Field 'noSuch' not defined for asset 'A'\nLine 3: All expressions in reaches ('->') must point to a valid attack step"
  end

  test "exact and unbounded cardinalities stay distinct" do
    assert {:ok, language} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C {
               asset A { | s }
               asset B { | t }
             }
             associations { A [a] 1 <-- Rel --> 1..* [b] B }
             """)

    [association] = Language.associations(language)
    assert association.left.cardinality.min == 1
    assert association.left.cardinality.max == 1
    assert association.right.cardinality.min == 1
    assert association.right.cardinality.max == nil
  end

  test "constructors reject a negative cardinality and build a loadable language" do
    assert_raise ArgumentError, fn -> Language.cardinality(0, -1) end

    language =
      Language.new(
        [Language.define("id", "hand"), Language.define("version", "1.0.0")],
        [
          Language.category("C", [
            Language.asset("A", [
              Language.attack_step("s", :or, [Language.reach("t")]),
              Language.attack_step("t", :and, [])
            ])
          ])
        ],
        []
      )

    assert {:ok, "hand"} = Language.fetch_define(language, "id")
    assert :error = Language.fetch_asset(language, "missing")
    assert Language.project(language).assets["A"]["s"].type == "or"
  end

  test "comments and string escapes round-trip" do
    assert {:ok, language} =
             Language.load_string("""
             // leading
             /* block
                comment */
             #id: "a\\"b"
             #version: "1.0.0"
             category C { asset A { | s } }
             """)

    assert {:ok, "a\"b"} = Language.fetch_define(language, "id")
  end

  defp block_source do
    {:ok, language} =
      Language.load_string("""
      #id: "block"
      #version: "0.0.1"
      category C {
        asset A {
          | s
            -> t,
               role.u
          & t
        }
        asset B { | u }
      }
      associations { A [near] 1 <-- Rel --> * [role] B }
      """)

    language
  end

  defp error?(errors, construct, line) do
    Enum.any?(errors, &(&1.construct == construct and &1.span.line == line))
  end
end
