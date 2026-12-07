defmodule MAL.MixProject do
  use Mix.Project

  @version "0.0.1"
  @source_url "https://github.com/SinAnima/mal-elixir"

  def project do
    [
      app: :mal,
      version: @version,
      elixir: "~> 1.17",
      start_permanent: Mix.env() == :prod,
      aliases: aliases(),
      deps: deps(),
      description: description(),
      package: package(),
      name: "MAL",
      source_url: @source_url,
      homepage_url: @source_url,
      docs: docs(),
      test_coverage: [summary: [threshold: 0]]
    ]
  end

  def application do
    [
      extra_applications: [:logger]
    ]
  end

  defp deps do
    [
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
    Elixir library for the Meta Attack Language. Version 0.0.1 is a
    reference baseline only and does not parse or analyze MAL.
    """
  end

  defp package do
    [
      name: "mal",
      licenses: ["Apache-2.0"],
      links: %{"GitHub" => @source_url},
      files:
        ~w(lib .formatter.exs mix.exs README.md LICENSE NOTICE CHANGELOG.md UPSTREAM.md COMPATIBILITY.md)
    ]
  end

  defp docs do
    [
      main: "readme",
      extras: [
        "README.md",
        "CHANGELOG.md",
        "UPSTREAM.md",
        "COMPATIBILITY.md",
        "docs/guides/reference-tooling.md",
        "docs/articles/language-model-attack-graph.md"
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
