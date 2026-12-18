defmodule MAL.MixProject do
  use Mix.Project

  @version "0.5.0"
  @source_url "https://github.com/SinAnima/mal-elixir"

  def project do
    [
      app: :mal,
      version: @version,
      elixir: "~> 1.17",
      start_permanent: Mix.env() == :prod,
      elixirc_paths: elixirc_paths(Mix.env()),
      aliases: aliases(),
      deps: deps(),
      description: description(),
      package: package(),
      name: "MAL",
      source_url: @source_url,
      homepage_url: @source_url,
      docs: docs(),
      test_coverage: [
        summary: [threshold: 90],
        ignore_modules: [
          MAL.AssociationLanguage,
          MAL.BlockLanguage,
          MAL.TutorialLanguage,
          MAL.CompilerProjection,
          Mix.Tasks.Mal.Threat.Translate
        ]
      ]
    ]
  end

  def application do
    [
      extra_applications: [:logger]
    ]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_env), do: ["lib"]

  defp deps do
    [
      {:nimble_parsec, "~> 1.4", runtime: false},
      {:ex_datalog, "~> 0.6.0"},
      {:yamerl, "~> 0.10"},
      {:jason, "~> 1.4"},
      {:ex_doc, "~> 0.38", only: :dev, runtime: false},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:doctor, "~> 0.23", only: [:dev, :test], runtime: false}
    ]
  end

  # Keep this list aligned with the Mix steps in `.github/workflows/ci.yml`.
  defp aliases do
    [
      ci: &ci/1
    ]
  end

  defp description do
    """
    Parser, instance models, logical attack graphs, seeded Monte Carlo under policy :parallel, and pytm threat findings for a documented subset of the Meta Attack Language.
    """
  end

  defp package do
    [
      name: "mal",
      licenses: ["Apache-2.0"],
      links: %{"GitHub" => @source_url},
      files:
        ~w(lib priv .formatter.exs mix.exs README.md LICENSE NOTICE CHANGELOG.md docs/articles docs/guides docs/examples docs/images docs/COMPATIBILITY.md docs/UPSTREAM.md)
    ]
  end

  # Sidebar order: Intro, Our MAL in Detail, Guides, Examples & Livebooks,
  # then the Modules tab under API, then CHANGELOG.
  defp docs do
    [
      main: "readme",
      assets: %{"docs/images" => "docs/images"},
      extras: [
        "README.md",
        "docs/articles/language-model-attack-graph.md",
        "docs/articles/datalog-and-mal.md",
        "docs/articles/beam-semantics.md",
        "docs/articles/architectural-findings.md",
        "docs/articles/published-language.md",
        "docs/articles/probabilistic-simulation.md",
        "docs/COMPATIBILITY.md",
        "docs/UPSTREAM.md",
        "docs/guides/language.md",
        "docs/guides/models.md",
        "docs/guides/attack-graphs.md",
        "docs/guides/threat-models.md",
        "docs/guides/reference-tooling.md",
        {"docs/guides/corelang.md", [filename: "corelang"]},
        "docs/guides/simulation.md",
        "docs/examples/declaring-a-language.livemd",
        {"docs/examples/corelang.livemd", [filename: "corelang-notebook"]},
        "docs/examples/threat-model.livemd",
        {"docs/examples/simulation.livemd", [filename: "simulation-notebook"]},
        "CHANGELOG.md"
      ],
      groups_for_extras: [
        Intro: ["README.md"],
        "Our MAL in Detail": [
          "docs/articles/language-model-attack-graph.md",
          "docs/articles/datalog-and-mal.md",
          "docs/articles/beam-semantics.md",
          "docs/articles/architectural-findings.md",
          "docs/articles/published-language.md",
          "docs/articles/probabilistic-simulation.md",
          "docs/COMPATIBILITY.md",
          "docs/UPSTREAM.md"
        ],
        Guides: [
          "docs/guides/language.md",
          "docs/guides/models.md",
          "docs/guides/attack-graphs.md",
          "docs/guides/threat-models.md",
          "docs/guides/reference-tooling.md",
          "docs/guides/corelang.md",
          "docs/guides/simulation.md"
        ],
        "Examples & Livebooks": [
          "docs/examples/declaring-a-language.livemd",
          "docs/examples/corelang.livemd",
          "docs/examples/threat-model.livemd",
          "docs/examples/simulation.livemd"
        ],
        CHANGELOG: ["CHANGELOG.md"]
      ],
      groups_for_modules: [
        API: ~r/^MAL(\.|$)/
      ],
      nest_modules_by_prefix: [
        MAL.Language,
        MAL.Model,
        MAL.AttackGraph,
        MAL.Simulation,
        MAL.Threat,
        MAL.ThreatModel
      ],
      source_ref: "v#{@version}"
    ]
  end

  defp ci(_) do
    steps = [
      {"compile --warnings-as-errors", :dev},
      {"format --check-formatted", :dev},
      {"credo --strict", :dev},
      {"doctor", :dev},
      {"test --cover", :test},
      {"docs --warnings-as-errors", :dev}
    ]

    Enum.each(steps, &run_mix/1)

    Mix.shell().info(
      IO.ANSI.format([:green, :bright, "\nAll verification checks passed!", :reset])
    )
  end

  defp run_mix({task, env}) do
    Mix.shell().info(IO.ANSI.format([:bright, "==> mix #{task}", :reset]))

    mix_executable =
      System.find_executable("mix") ||
        Mix.raise("Could not find `mix` executable on PATH")

    {_, exit_code} =
      System.cmd(mix_executable, String.split(task),
        env: [{"MIX_ENV", to_string(env)}],
        into: IO.stream(:stdio, :line),
        stderr_to_stdout: true
      )

    if exit_code != 0 do
      Mix.raise("mix #{task} failed (exit code #{exit_code})")
    end
  end
end
