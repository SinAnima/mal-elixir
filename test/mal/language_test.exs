defmodule MAL.LanguageTest do
  use ExUnit.Case, async: true

  alias MAL.CompilerProjection
  alias MAL.Language
  alias MAL.Language.Error
  alias MAL.Language.TTC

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

  test "coreLang matches the compiler language graph" do
    assert_projection(
      "test/fixtures/upstream/coreLang/main.mal",
      "test/fixtures/upstream/coreLang/main.json"
    )
  end

  test "the pinned coreLang archive matches its compiler graph" do
    assert_projection(
      "test/fixtures/upstream/mal-toolbox/org.mal-lang.coreLang-1.0.0.mar",
      "test/fixtures/upstream/mal-toolbox/coreLang-1.0.0.json"
    )
  end

  test "toolbox expression languages match their compiler graphs" do
    for name <-
          ~w(set_ops set_ops_adv set_ops_collect_left transitive transitive_advanced inherited_vars interleaved_vars subtype_attack_step shared_assoc_sibling prob_dists) do
      assert_projection(
        "test/fixtures/upstream/mal-toolbox/languages/#{name}.mal",
        "test/fixtures/upstream/mal-toolbox/languages/#{name}.json"
      )
    end
  end

  test "unknown bracket syntax is a syntax error" do
    assert {:error, [error]} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C { asset A { | s [not a ttc] } }
             """)

    assert error.construct == "syntax"
    assert error.message =~ "invalid time-to-compromise"
  end

  test "time-to-compromise uses the compiler sentences" do
    assert {:error, [error]} = load_step("| s [Exponentail(0.1)]")
    assert error.construct == "ttc"
    assert error.message =~ "A.s: Distribution Exponentail is not supported"
    assert error.span.line

    assert {:error, [range]} = load_step("| s [Bernoulli(7)]")
    assert range.construct == "ttc"

    assert range.message =~
             "7.0 is not in valid range '0 <= probability <= 1', for Bernoulli distribution"

    assert ttc_message("# d [Exponential(0.1)]") =~
             "Defense A.d may only have 'Enabled', 'Disabled', or 'Bernoulli(p)' as TTC"

    assert ttc_message("# d [1 + Bernoulli(0.5)]") =~
             "Defense A.d may not have advanced TTC expressions"

    assert ttc_message("| s [Enabled]") =~
             "Distributions 'Enabled' or 'Disabled' may not be used as TTC values in '&' and '|' attack steps"

    assert ttc_message("| s [1 - Bernoulli(0.5)]") =~
             "TTC distribution 'Bernoulli' is not available in subtraction, division or exponential expressions."

    assert ttc_message("E e [Exponential(0.1)] <- s\n    | s") =~
             "Attack step of type 'exist' must not have TTC"

    assert ttc_message("!E e [Zero]\n    | s") =~
             "Attack step of type 'notExist' must not have TTC"
  end

  test "named distributions accept empty parentheses" do
    assert {:ok, _} = load_step("# d [Enabled()]")
    assert {:ok, _} = load_step("| s [HardAndCertain()]")
    assert {:ok, _} = load_step("| s [EasyAndCertain]")
  end

  test "exponentiation is right associative and accepts a leading or trailing dot" do
    assert {:ok, %{"rhs" => %{"type" => "exponentiation"}}} = TTC.parse("2^3^2")
    assert {:ok, %{"type" => "number", "value" => 0.5}} = TTC.parse(".5")
    assert {:ok, %{"type" => "number", "value" => 5.0}} = TTC.parse("5.")
    assert {:error, _} = TTC.parse(%{"type" => "bogus"})
  end

  test "distribution arguments require commas and reject a trailing comma" do
    for text <- ["Binomial(10 0.1)", "Gamma(1,,2)", "Exponential(0.1,)"] do
      assert {:error, [error]} = load_step("| s [#{text}]")
      assert error.construct == "syntax"
    end
  end

  test "a langspec string time-to-compromise is checked like the compiler" do
    spec =
      langspec(%{
        "assets" => [
          %{
            "name" => "A",
            "category" => "C",
            "isAbstract" => false,
            "attackSteps" => [%{"name" => "s", "type" => "or", "ttc" => "Bernoulli(7)"}]
          }
        ]
      })

    assert {:error, [error]} = Language.load(zip_mar([{"langspec.json", spec}]))
    assert error.construct == "ttc"
    assert error.message =~ "A.s"
    assert error.message =~ "Bernoulli"
  end

  test "an archive rejects a bad langspec, a lying size, and too many entries" do
    bad = zip_mar([{"langspec.json", "not-json"}])
    assert {:error, [%Error{construct: "archive", message: message}]} = Language.load(bad)
    assert message =~ "not JSON"

    wrong = zip_mar([{"langspec.json", ~s({"formatVersion":"9"})}])
    assert {:error, [%Error{construct: "langspec"}]} = Language.load(wrong)

    assert {:error, [%Error{construct: "limit"}]} =
             Language.load("test/fixtures/upstream/mal-toolbox/org.mal-lang.coreLang-1.0.0.mar",
               max_bytes: 100
             )

    padded = zip_mar([{"langspec.json", String.duplicate(" ", 20_000)}])
    lied = shrink_declared!(padded, "langspec.json", 32)

    assert {:error, [%Error{construct: "archive", message: over}]} =
             Language.load(lied, max_inflated_bytes: 1_000)

    assert over =~ "exceeds"

    names = [{"langspec.json", "{}"} | Enum.map(1..64, &{"icons/#{&1}", "x"})]

    assert {:error, [%Error{construct: "archive", message: count}]} =
             Language.load(zip_mar(names))

    assert count =~ "entries"
  end

  test "an archive rejects paths outside langspec.json and icons" do
    path = Path.join(System.tmp_dir!(), "mal-archive-#{System.unique_integer([:positive])}.mar")

    on_exit(fn -> File.rm(path) end)

    {:ok, {_name, bytes}} =
      :zip.create(~c"bad.mar", [{~c"../langspec.json", "{}"}, {~c"icons/", ""}], [:memory])

    File.write!(path, bytes)

    assert {:error, [error]} = Language.load(path)
    assert error.construct == "archive"
    assert error.message =~ "langspec.json or icons/"
  end

  test "a langspec rejects a document that is not an object" do
    assert {:error, [error]} = Language.load(zip_mar([{"langspec.json", "[]"}]))
    assert error.construct == "langspec"
    assert error.message =~ "must be an object"
  end

  test "a langspec rejects an asset without attackSteps" do
    spec =
      langspec(%{
        "assets" => [%{"name" => "Host", "category" => "C", "isAbstract" => false}]
      })

    assert {:error, [error]} = Language.load(zip_mar([{"langspec.json", spec}]))
    assert error.construct == "langspec"
    assert error.message =~ "asset Host"
    assert error.message =~ "attackSteps"
  end

  test "a langspec rejects an asset that is not an object" do
    spec = langspec(%{"assets" => ["Host"]})
    assert {:error, [error]} = Language.load(zip_mar([{"langspec.json", spec}]))
    assert error.construct == "langspec"
    assert error.message =~ "asset must be an object"
  end

  test "a langspec rejects a category without a name" do
    spec = langspec(%{"categories" => [%{"meta" => %{}}]})
    assert {:error, [error]} = Language.load(zip_mar([{"langspec.json", spec}]))
    assert error.construct == "langspec"
    assert error.message =~ "category name"
  end

  test "a langspec rejects a define value that is not a string or a number" do
    spec = langspec(%{"defines" => %{"id" => "x", "version" => "1.0.0", "note" => %{"a" => 1}}})
    assert {:error, [error]} = Language.load(zip_mar([{"langspec.json", spec}]))
    assert error.construct == "langspec"
    assert error.message =~ "define note"
  end

  test "a langspec rejects an association without a multiplicity" do
    spec =
      langspec(%{
        "associations" => [
          %{
            "name" => "Link",
            "leftAsset" => "A",
            "leftField" => "b",
            "rightAsset" => "B",
            "rightField" => "a"
          }
        ]
      })

    assert {:error, [error]} = Language.load(zip_mar([{"langspec.json", spec}]))
    assert error.construct == "langspec"
    assert error.message =~ "association Link"
    assert error.message =~ "multiplicity"
  end

  test "a langspec rejects an asset in an unknown category" do
    spec =
      langspec(%{
        "assets" => [
          %{
            "name" => "Host",
            "category" => "Missing",
            "isAbstract" => false,
            "attackSteps" => []
          }
        ]
      })

    assert {:error, [error]} = Language.load(zip_mar([{"langspec.json", spec}]))
    assert error.construct == "langspec"
    assert error.message =~ "asset Host"
    assert error.message =~ "unknown category"
  end

  test "archive risk letters match the CIA tags in main.mal" do
    {:ok, text} = Language.load("test/fixtures/upstream/coreLang/main.mal")

    {:ok, archive} =
      Language.load("test/fixtures/upstream/mal-toolbox/org.mal-lang.coreLang-1.0.0.mar")

    declared = risk_steps()

    assert length(declared) == 29
    assert Enum.all?(declared, &Map.has_key?(cia_sets(text), &1))
    assert cia_sets(text) == cia_sets(archive)

    stored =
      for asset <- Language.assets(archive),
          step <- asset.steps,
          step.cia,
          do: step.cia

    assert "C, I, A" in stored

    assert Enum.all?(
             stored,
             &(&1 == Enum.join(Regex.scan(~r/[CIA]/, &1) |> List.flatten(), ", "))
           )
  end

  test "an archive rejects a duplicate entry name" do
    body = langspec(%{})
    path = zip_mar([{"langspec.json", body}, {"icons/a", "x"}])
    duplicated = duplicate_entry!(path, "icons/a")

    assert {:error, [error]} = Language.load(duplicated)
    assert error.construct == "archive"
    assert error.message =~ "unique"
  end

  test "an archive rejects a deflate stream that is not valid" do
    path = zip_mar([{"langspec.json", langspec(%{})}], compress: :all)
    corrupt = patch_local!(path, "langspec.json", &corrupt_deflate/1)

    assert {:error, [error]} = Language.load(corrupt)
    assert error.construct == "archive"
    assert error.message =~ "deflate"
  end

  test "an archive rejects a CRC mismatch that still decodes as JSON" do
    path = zip_mar([{"langspec.json", langspec(%{})}])
    flipped = patch_central_crc!(path, "langspec.json")

    assert {:error, [error]} = Language.load(flipped)
    assert error.construct == "archive"
    assert error.message =~ "CRC-32"
  end

  test "an archive rejects a local header whose name does not match" do
    path = zip_mar([{"langspec.json", langspec(%{})}])
    renamed = patch_local_name!(path, "langspec.json", "langspec.jsoN")

    assert {:error, [error]} = Language.load(renamed)
    assert error.construct == "archive"
    assert error.message =~ "local header"
  end

  test "a zip is an archive whatever its extension" do
    source = zip_mar([{"langspec.json", langspec(%{})}])
    upper = Path.join(System.tmp_dir!(), "mal-upper-#{System.unique_integer([:positive])}.MAR")
    other = Path.join(System.tmp_dir!(), "mal-zip-#{System.unique_integer([:positive])}.txt")
    plain = Path.join(System.tmp_dir!(), "mal-plain-#{System.unique_integer([:positive])}.mar")
    on_exit(fn -> Enum.each([upper, other, plain], &File.rm/1) end)
    File.cp!(source, upper)
    File.cp!(source, other)
    File.write!(plain, ~s(#id: "x"\n))

    assert {:ok, _} = Language.load(upper)
    assert {:ok, _} = Language.load(other)
    assert {:error, [error]} = Language.load(plain)
    assert error.construct == "archive"
    assert error.message =~ "not a zip"
  end

  test "exampleLang loads defenses and stores time-to-compromise text" do
    assert {:ok, language} = Language.load(@example)
    {:ok, credentials} = Language.fetch_asset(language, "Credentials")
    encrypted = Enum.find(credentials.steps, &(&1.name == "encrypted"))
    crack = Enum.find(credentials.steps, &(&1.name == "crack"))
    assert encrypted.kind == :defense
    assert crack.ttc == %{"type" => "function", "name" => "HardAndCertain", "arguments" => []}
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
    for {name, column, message} <- [
          {"asset-name", 16, "invalid character '-' in identifier"},
          {"asset.name", 16, "invalid character '.' in identifier"},
          {"asset name", 17, "expected '{' after asset name"},
          {"asset$", 16, "invalid character '$' in identifier"}
        ] do
      source = """
      #id: "test-lang"
      #version: "0.0.0"
      category TestCategory {
          asset #{name} {
              | step1
          }
      }
      """

      assert {:error, [%Error{construct: "syntax", message: ^message, span: span}]} =
               Language.load_string(source, file: "illegal.mal")

      assert span.file == "illegal.mal"
      assert span.line == 4
      assert span.column == column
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
    assert {:error, [%Error{construct: "syntax", span: %{line: 4, column: 1}}]} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C { asset A { | s } }
             !!!
             """)
  end

  test "deferred constructs are reported with file, line, and name" do
    samples = [
      {"action", "category C { asset A { | action s } }\n", "action", 3, 26},
      {"effect", "category C { asset A { | effect s } }\n", "effect", 3, 26},
      {"causal", "category C { asset A { | s A> t } }\n", "causal", 3, 28},
      {"causal_remove", "category C { asset A { | s R> t } }\n", "causal", 3, 28},
      {"detector", "category C { asset A { | s ! det.name } }\n", "detector", 3, 39}
    ]

    for {label, body, construct, line, column} <- samples do
      source = ~s(#id: "x"\n#version: "1.0.0"\n) <> body

      assert {:error, errors} = Language.load_string(source, file: label <> ".mal"),
             label

      assert Enum.any?(errors, fn error ->
               error.construct == construct and error.span.file == label <> ".mal" and
                 error.span.line == line and error.span.column == column
             end),
             label
    end
  end

  test "coreLang 1.0.0 loads through include, extends, and transitive reaches" do
    assert {:ok, language} = Language.load("test/fixtures/upstream/coreLang/main.mal")
    assert Language.fetch_define(language, "id") == {:ok, "org.mal-lang.coreLang"}
    assert Language.fetch_define(language, "version") == {:ok, "1.0.0"}

    {:ok, iam} = Language.fetch_asset(language, "IAMObject")
    assert iam.abstract
    assert iam.parent == "Information"

    {:ok, credentials} = Language.fetch_asset(language, "Credentials")
    propagate = Enum.find(credentials.steps, &(&1.name == "propagateOneCredentialCompromised"))
    [reach] = propagate.reaches
    assert reach.step == "oneCredentialCompromised"

    assert reach.expr ==
             {:dot, {:dot, {:star, {:var, "credentials"}}, {:var, "identities"}}, {:var, "users"}}

    assert length(Language.assets(language)) == 19
  end

  test "include stays inside the source tree and rejects a cycle" do
    dir = Path.join(System.tmp_dir!(), "mal-include-#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)

    File.write!(Path.join(dir, "other.mal"), "category C { asset A { | s } }\n")

    File.write!(Path.join(dir, "main.mal"), """
    #id: "x"
    #version: "1.0.0"
    include "other.mal"
    """)

    assert {:ok, language} = Language.load(Path.join(dir, "main.mal"))
    assert {:ok, _asset} = Language.fetch_asset(language, "A")

    File.write!(Path.join(dir, "escape.mal"), """
    #id: "x"
    #version: "1.0.0"
    include "../outside.mal"
    """)

    assert {:error, errors} = Language.load(Path.join(dir, "escape.mal"))
    assert Enum.any?(errors, &(&1.construct == "include"))

    File.write!(Path.join(dir, "loop.mal"), """
    #id: "x"
    #version: "1.0.0"
    include "loop.mal"
    """)

    assert {:error, errors} = Language.load(Path.join(dir, "loop.mal"))
    assert Enum.any?(errors, &(&1.message =~ "cycle"))
  end

  test "inheritance fixtures resolve extends and append" do
    assert {:ok, inherited} =
             Language.load("test/fixtures/upstream/mal-toolbox/attackstep_inherit.mal")

    {:ok, bb} = Language.fetch_asset(inherited, "BB")
    s1 = Enum.find(bb.steps, &(&1.name == "s1"))
    assert Enum.map(s1.reaches, &{&1.role, &1.step}) == [{"c_of_A", "s2"}, {"c_of_B", "s2"}]

    assert {:ok, overridden} =
             Language.load("test/fixtures/upstream/mal-toolbox/attackstep_override.mal")

    {:ok, final} = Language.fetch_asset(overridden, "FinalChild")
    attack = Enum.find(final.steps, &(&1.name == "attackstep"))

    assert Enum.map(attack.reaches, & &1.step) == [
             "target1",
             "target1",
             "target2",
             "target3",
             "target4"
           ]
  end

  test "association endpoints, duplicate steps, and missing fields use the compiler text" do
    assert {:error,
            [
              %Error{
                message: "Right asset 'A' is not defined. The missing asset is 'Missing'."
              }
            ]} =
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

    assert {:ok, ^language} = Language.validate(language)
    assert {:ok, "hand"} = Language.fetch_define(language, "id")
    assert :error = Language.fetch_asset(language, "missing")
    assert :error = Language.fetch_define(language, "missing")
    assert Language.project(language).assets["A"]["s"].type == "or"
  end

  test "comments and raw string text are kept" do
    assert {:ok, language} =
             Language.load_string("""
             // leading
             /* block
                comment */
             #id: "a\\"b"
             #version: "1.0.0"
             #note: "a\\nb\\t\\q"
             category C { asset A { | s } }
             """)

    assert {:ok, "a\\\"b"} = Language.fetch_define(language, "id")
    assert {:ok, "a\\nb\\t\\q"} = Language.fetch_define(language, "note")
  end

  test "a duplicate asset with an association does not invent a field error" do
    assert {:error, [%Error{construct: "asset", message: "Asset 'A' previously defined at 4"}]} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C {
                 asset A { | s }
                 asset A { | s }
                 asset B { | t }
             }
             associations { A [a] * <-- L --> * [b] B }
             """)
  end

  test "constructor-built languages validate without spans" do
    duplicate =
      Language.new(
        [Language.define("id", "x"), Language.define("version", "1.0.0")],
        [
          Language.category("C", [
            Language.asset("A", [
              Language.attack_step("s", :or, []),
              Language.attack_step("s", :or, [])
            ])
          ])
        ],
        []
      )

    assert {:error,
            [%Error{construct: "attack_step", message: "Attack step 's' previously defined"}]} =
             Language.validate(duplicate)

    unresolved =
      Language.new(
        [Language.define("id", "x"), Language.define("version", "1.0.0")],
        [
          Language.category("C", [
            Language.asset("A", [Language.attack_step("s", :or, [Language.reach("q.z")])])
          ])
        ],
        []
      )

    assert {:error, [%Error{construct: "field"}]} = Language.validate(unresolved)
  end

  test "reach errors stay in source order" do
    assets = Enum.map_join(1..40, "\n", fn i -> "    asset A#{i} { | s -> missing }" end)

    assert {:error, errors} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C {
             #{assets}
             }
             """)

    assert Enum.map(errors, & &1.span.line) == Enum.to_list(4..43)
  end

  test "a missing file is a tagged error" do
    assert {:error, [%Error{construct: "file", span: nil, message: message}]} =
             Language.load("nope.mal")

    assert message =~ "nope.mal"
  end

  test "a source over the byte limit is not parsed" do
    assert {:error, [%Error{construct: "limit"}]} =
             Language.load_string("abcd", max_bytes: 3)

    assert {:error, [%Error{construct: "limit"}]} =
             Language.load(@association, max_bytes: 10)
  end

  test "parse errors skip later semantic checks" do
    assert {:error, errors} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C {
             asset A { | s A> missing }
             }
             """)

    assert Enum.map(errors, & &1.construct) == ["causal"]
  end

  test "forward references resolve" do
    assert {:ok, language} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C {
               asset Early {
                 | go -> next, far.step
                 | next
               }
               asset Later { | step }
             }
             associations { Early [near] * <-- Rel --> * [far] Later }
             """)

    {:ok, early} = Language.fetch_asset(language, "Early")
    [go, _next] = Language.steps(early)
    assert Enum.map(go.reaches, &{&1.role, &1.step}) == [{nil, "next"}, {"far", "step"}]
  end

  test "a self-association reach uses both far roles" do
    assert {:ok, language} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C { asset A { | s -> x.s, y.s } }
             associations { A [x] * <-- S --> * [y] A }
             """)

    reaches = language |> Language.project() |> Map.fetch!(:assets) |> Map.fetch!("A")
    assert Enum.map(reaches["s"].reaches, & &1.field) == ["x", "y"]
  end

  test "a near-role reach does not resolve to the same asset" do
    assert {:error, [%Error{construct: "field", message: message}]} =
             Language.load_string("""
             #id: "near"
             #version: "1.0.0"
             category C {
               asset A { | s -> a.s }
               asset B { | t }
             }
             associations { A [a] * <-- L --> * [b] B }
             """)

    assert message =~ "Field 'a' not defined for asset 'A'"
  end

  test "an all-digit asset name loads" do
    assert {:ok, language} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C { asset 123 { | s } }
             """)

    assert {:ok, _asset} = Language.fetch_asset(language, "123")
  end

  test "steps named action or effect are syntax errors" do
    assert {:error, [%Error{construct: "syntax", message: "expected identifier", span: span}]} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C {
               asset A {
                 | action
               }
             }
             """)

    assert span.line == 6
  end

  test "a field that repeats an attack step is rejected" do
    assert {:error, [%Error{construct: "field", message: message}]} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C {
               asset A { | s }
               asset B { | t }
             }
             associations { A [x] * <-- Rel --> * [s] B }
             """)

    assert message =~ "Field s previously defined as an attack step"
  end

  test "a macro step with ttc and tags matches the text frontend" do
    previous = Code.get_compiler_option(:ignore_module_conflict)
    Code.put_compiler_option(:ignore_module_conflict, true)

    [{mod, _bin}] =
      Code.compile_string("""
      defmodule MacroStepFields do
        use MAL.Language

        define id: "demo", version: "1.0.0"

        category "System" do
          asset "Machine" do
            step :compromise, :and

            step :connect, :or,
              reaches: ["compromise"],
              ttc: "EasyAndCertain",
              tags: ["Account"],
              cia: "C, A",
              append: true
          end
        end
      end
      """)

    Code.put_compiler_option(:ignore_module_conflict, previous)

    {:ok, text} =
      Language.load_string("""
      #id: "demo"
      #version: "1.0.0"
      category System {
        asset Machine {
          & compromise
          | connect @Account {C, A} [EasyAndCertain] +> compromise
        }
      }
      """)

    {:ok, macro_asset} = Language.fetch_asset(mod.language(), "Machine")
    {:ok, text_asset} = Language.fetch_asset(text, "Machine")
    [macro_step] = Enum.filter(Language.steps(macro_asset), &(&1.name == "connect"))
    [text_step] = Enum.filter(Language.steps(text_asset), &(&1.name == "connect"))

    assert step_fields(macro_step) == step_fields(text_step)
  end

  test "the macro rejects an unknown step option and an existence step" do
    assert_raise CompileError, ~r/does not accept :bogus/, fn ->
      defmodule BadStepOption do
        use MAL.Language

        define id: "x", version: "1.0.0"

        category "C" do
          asset "A" do
            step "s", :or, bogus: true
          end
        end
      end
    end

    assert_raise ArgumentError, ~r/text-only/, fn ->
      defmodule ExistenceStep do
        use MAL.Language

        define id: "x", version: "1.0.0"

        category "C" do
          asset "A" do
            step "s", :existence
          end
        end
      end
    end
  end

  test "a repeated far field is rejected" do
    assert {:error, [%Error{construct: "field", message: message}]} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C {
               asset A { | s }
               asset B { | t }
             }
             associations {
               A [x] * <-- L --> * [b] B
               A [y] * <-- M --> * [b] B
             }
             """)

    assert message =~ "Field A.b previously defined"
  end

  test "a cardinality with min greater than max is kept" do
    assert {:ok, language} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C {
               asset A { | s }
               asset B { | t }
             }
             associations { A [a] 5..2 <-- Rel --> * [b] B }
             """)

    [association] = Language.associations(language)
    assert association.left.cardinality.min == 5
    assert association.left.cardinality.max == 2
  end

  test "multiplicity_lang and assocChainLang fail on deferred constructs" do
    assert {:error, errors} =
             Language.load("test/fixtures/upstream/mal-toolbox/multiplicity_lang.mal")

    assert Enum.any?(errors, &(&1.construct == "causal"))

    assert {:ok, _language} =
             Language.load("test/fixtures/upstream/mal-toolbox/assocChainLang.mal")
  end

  test "the derived file differs from exampleLang only by the documented edits" do
    upstream = File.read!(@example)

    expected =
      upstream
      |> String.replace(
        " * limitations under the License.\n */\n",
        """
         * limitations under the License.
         *
         * Derived from exampleLang.mal for the Stage 01 subset.
         * The defense step (# encrypted) and the time-to-compromise
         * annotation ([HardAndCertain]) were removed. This file is not a
         * verbatim copy of the upstream source.
         */
        """
      )
      |> String.replace("| crack [HardAndCertain]\n", "| crack\n")
      |> String.replace(
        "\n\n        # encrypted\n            -> useUnencrypted\n",
        "\n"
      )

    expected = if String.ends_with?(expected, "\n"), do: expected, else: expected <> "\n"
    assert File.read!(@derived) == expected
  end

  test "the dsl rejects misplaced declarations and bad names" do
    assert_raise CompileError, ~r/asset\/2 must be inside category\/2/, fn ->
      defmodule OutsideAsset do
        use MAL.Language

        asset "Lost" do
        end
      end
    end

    assert_raise CompileError, ~r/step\/3 must be inside asset\/2/, fn ->
      defmodule OutsideStep do
        use MAL.Language

        step "s", :or
      end
    end

    assert_raise CompileError, ~r/reaches\/1 must be inside step\/3/, fn ->
      defmodule OutsideReach do
        use MAL.Language

        reaches "t"
      end
    end

    assert_raise CompileError, ~r/invalid MAL name/, fn ->
      defmodule BadName do
        use MAL.Language

        define id: "x", version: "1.0.0"

        category "C" do
          asset "asset-name" do
            step "s", :or
          end
        end
      end
    end

    assert_raise ArgumentError, ~r/attack step kind/, fn ->
      defmodule BadKind do
        use MAL.Language

        define id: "x", version: "1.0.0"

        category "C" do
          asset "A" do
            step "s", :not_a_kind
          end
        end
      end
    end

    assert_raise ArgumentError, ~r/invalid association cardinality/, fn ->
      defmodule BadCard do
        use MAL.Language

        association "Rel", {"A", "a", :nope}, {"B", "b", :star}
      end
    end

    assert_raise CompileError, ~r/role\.step/, fn ->
      defmodule BadReach do
        use MAL.Language

        define id: "x", version: "1.0.0"

        category "C" do
          asset "A" do
            step "s", :or, reaches: ["a.b.c"]
          end
        end
      end
    end

    defmodule AtomReach do
      use MAL.Language

      define id: "x", version: "1.0.0"

      category "C" do
        asset "A" do
          step "s", :or, reaches: [:t]
          step "t", :or
        end
      end
    end

    assert {:ok, language} = Language.validate(AtomReach.language())
    {:ok, asset} = Language.fetch_asset(language, "A")
    assert hd(Language.steps(asset)).reaches |> hd() |> Map.fetch!(:step) == "t"

    assert_raise CompileError, ~r/missing-define\.ex/, fn ->
      Code.compile_string(
        """
        defmodule MissingDefine do
          use MAL.Language

          category "C" do
          end
        end
        """,
        "missing-define.ex"
      )
    end
  end

  test "extends names a missing parent and a cycle" do
    assert {:error, [error]} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C {
               asset A extends Missing { | s }
             }
             """)

    assert error.construct == "extends"
    assert error.message =~ "undefined asset 'Missing'"

    assert {:error, errors} =
             Language.load_string("""
             #id: "x"
             #version: "1.0.0"
             category C {
               asset A extends B { | s }
               asset B extends A { | t }
             }
             """)

    assert Enum.all?(errors, &(&1.construct == "extends"))
    assert Enum.any?(errors, &(&1.message =~ "inheritance cycle"))
  end

  test "include reports a missing file and a file that is too large" do
    dir = Path.join(System.tmp_dir!(), "mal-include-#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    path = Path.join(dir, "main.mal")
    File.write!(path, ~s|include "gone.mal"\n|)
    assert {:error, [error]} = Language.load(path)
    assert error.construct == "include"
    assert error.message =~ "gone.mal"

    included = Path.join(dir, "body.mal")
    File.write!(included, String.duplicate("\n", 200) <> "category C { asset A { | s } }\n")
    File.write!(path, ~s|#id: "x"\n#version: "1.0.0"\ninclude "body.mal"\n|)
    parent = File.read!(path)
    assert {:error, [error]} = Language.load(path, max_bytes: byte_size(parent))
    assert error.construct == "limit"
    assert error.message =~ "body.mal"

    File.write!(included, "{\n")
    assert {:error, [%Error{construct: "syntax"}]} = Language.load(path)
  end

  test "project requires id and version" do
    language = Language.new([], [], [])
    assert_raise ArgumentError, ~r/no #id define/, fn -> Language.project(language) end
  end

  defp step_fields(step) do
    %{
      name: step.name,
      kind: step.kind,
      tags: step.tags,
      cia: step.cia,
      ttc: step.ttc,
      append: step.append,
      reaches: Enum.map(step.reaches, & &1.step)
    }
  end

  defp load_step(step) do
    Language.load_string("""
    #id: "x"
    #version: "1.0.0"
    category C {
      asset A {
        #{step}
      }
    }
    """)
  end

  defp ttc_message(step) do
    assert {:error, errors} = load_step(step)
    error = Enum.find(errors, &(&1.construct == "ttc"))
    error.message
  end

  defp risk_steps do
    {:ok, [{_name, json}]} =
      :zip.extract(
        ~c"test/fixtures/upstream/mal-toolbox/org.mal-lang.coreLang-1.0.0.mar",
        [:memory, {:file_list, [~c"langspec.json"]}]
      )

    spec = Jason.decode!(json)

    for asset <- spec["assets"],
        step <- asset["attackSteps"],
        risk = step["risk"],
        is_map(risk),
        risk["isConfidentiality"] or risk["isIntegrity"] or risk["isAvailability"] do
      {asset["name"], step["name"]}
    end
  end

  defp cia_sets(language) do
    for asset <- Language.assets(language),
        step <- asset.steps,
        step.cia,
        into: %{} do
      {{asset.name, step.name}, Regex.scan(~r/[CIA]/, step.cia) |> List.flatten()}
    end
  end

  defp zip_mar(entries, options \\ []) do
    files = Enum.map(entries, fn {name, body} -> {String.to_charlist(name), body} end)
    zip_options = [:memory | zip_options(options)]

    {:ok, {_name, bytes}} = :zip.create(~c"archive.mar", files, zip_options)

    write_mar(bytes)
  end

  defp zip_options(compress: :all), do: [{:compress, :all}]
  defp zip_options([]), do: []

  defp langspec(overrides) do
    %{
      "formatVersion" => "1.0.0",
      "defines" => %{"id" => "x", "version" => "1.0.0"},
      "categories" => [%{"name" => "C"}],
      "assets" => [],
      "associations" => []
    }
    |> Map.merge(overrides)
    |> Jason.encode!()
  end

  defp write_mar(bytes) do
    path = Path.join(System.tmp_dir!(), "mal-mar-#{System.unique_integer([:positive])}.mar")
    File.write!(path, bytes)
    on_exit(fn -> File.rm(path) end)
    path
  end

  defp duplicate_entry!(path, name) do
    bytes = File.read!(path)
    at = central_at(bytes, name, 0)
    header = central_slice(bytes, at)
    {eocd, _} = :binary.match(bytes, "PK\x05\x06")
    <<head::binary-size(^eocd), record::binary>> = bytes
    write_mar(head <> header <> bump_eocd(record, byte_size(header)))
  end

  defp bump_eocd(
         <<sig::binary-size(4), disk::16-little, cd_disk::16-little, entries::16-little,
           total::16-little, size::32-little, offset::32-little, rest::binary>>,
         added
       ) do
    <<sig::binary, disk::16-little, cd_disk::16-little, entries + 1::16-little,
      total + 1::16-little, size + added::32-little, offset::32-little, rest::binary>>
  end

  defp central_slice(bytes, at) do
    name_len = integer_at(bytes, at + 28, 2)
    extra_len = integer_at(bytes, at + 30, 2)
    comment_len = integer_at(bytes, at + 32, 2)
    binary_part(bytes, at, 46 + name_len + extra_len + comment_len)
  end

  defp central_at(bytes, name, offset) do
    {at, _} = :binary.match(bytes, "PK\x01\x02", scope: {offset, byte_size(bytes) - offset})
    name_len = integer_at(bytes, at + 28, 2)
    entry = binary_part(bytes, at + 46, name_len)

    if entry == name do
      at
    else
      central_at(bytes, name, at + 4)
    end
  end

  defp integer_at(bytes, offset, size) do
    bytes |> binary_part(offset, size) |> :binary.decode_unsigned(:little)
  end

  defp patch_local!(path, name, fun) do
    bytes = File.read!(path)
    offset = local_offset(bytes, name)

    <<_sig::binary-size(4), _version::16-little, _flag::16-little, _method::16-little,
      _time::16-little, _date::16-little, _crc::32-little, comp::32-little, _uncomp::32-little,
      name_len::16-little, extra_len::16-little>> = binary_part(bytes, offset, 30)

    start = offset + 30 + name_len + extra_len
    data = binary_part(bytes, start, comp)
    patched = fun.(data)
    write_mar(replace_span(bytes, start, data, patched))
  end

  defp patch_central_crc!(path, name) do
    bytes = File.read!(path)
    at = central_at(bytes, name, 0)
    <<head::binary-size(^at), prefix::binary-size(16), _crc::32-little, tail::binary>> = bytes
    write_mar(head <> prefix <> <<0::32-little>> <> tail)
  end

  defp corrupt_deflate(<<byte, rest::binary>>), do: <<Bitwise.bxor(byte, 0xFF), rest::binary>>

  defp patch_local_name!(path, name, renamed) do
    bytes = File.read!(path)
    offset = local_offset(bytes, name)
    start = offset + 30
    write_mar(replace_span(bytes, start, name, renamed))
  end

  defp local_offset(bytes, name) do
    at = central_at(bytes, name, 0)
    integer_at(bytes, at + 42, 4)
  end

  defp replace_span(bytes, start, old, patched) do
    old_size = byte_size(old)
    <<head::binary-size(^start), _old::binary-size(^old_size), tail::binary>> = bytes
    head <> patched <> tail
  end

  defp shrink_declared!(path, name, size) do
    bytes = File.read!(path)
    patched = shrink_central(bytes, name, size, 0)
    out = Path.join(System.tmp_dir!(), "mal-mar-#{System.unique_integer([:positive])}.mar")
    File.write!(out, patched)
    on_exit(fn -> File.rm(out) end)
    out
  end

  defp shrink_central(bytes, _name, _size, offset) when offset >= byte_size(bytes), do: bytes

  defp shrink_central(bytes, name, size, offset) do
    case :binary.match(bytes, "PK\x01\x02", scope: {offset, byte_size(bytes) - offset}) do
      :nomatch ->
        bytes

      {at, _len} ->
        name_len = bytes |> binary_part(at + 28, 2) |> :binary.decode_unsigned(:little)
        entry = binary_part(bytes, at + 46, name_len)

        next =
          if entry == name do
            <<head::binary-size(^at + 24), _old::32-little, tail::binary>> = bytes
            <<head::binary, size::32-little, tail::binary>>
          else
            bytes
          end

        shrink_central(next, name, size, at + 4)
    end
  end

  defp assert_projection(source, json) do
    assert {:ok, language} = Language.load(source)
    ours = language |> Language.project() |> CompilerProjection.sort()
    theirs = json |> File.read!() |> Jason.decode!() |> CompilerProjection.project()
    assert ours == theirs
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
end
