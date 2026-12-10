#!/usr/bin/env bash
# Build the Hex package and compile it from a throwaway consumer.
# Quality gate 4: a clean project must compile MAL and call the report.

set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
pkg="$tmp/mal"
consumer="$tmp/consumer"

cleanup() {
  rm -rf "$tmp"
}
trap cleanup EXIT

cd "$root"
mix hex.build --unpack -o "$pkg"

mix new "$consumer" --sup
if [[ -f "$root/.tool-versions" ]]; then
  cp "$root/.tool-versions" "$consumer/.tool-versions"
fi
cd "$consumer"

# path deps are relative to the consumer mix.exs
cat > mix.exs <<EOF
defmodule Consumer.MixProject do
  use Mix.Project

  def project do
    [
      app: :consumer,
      version: "0.1.0",
      elixir: "~> 1.17",
      start_permanent: Mix.env() == :prod,
      deps: deps()
    ]
  end

  def application do
    [extra_applications: [:logger]]
  end

  defp deps do
    [{:mal, path: "$pkg"}]
  end
end
EOF

mix deps.get
mix compile --warnings-as-errors
mix run --no-start -e 'model = MAL.ThreatModel.new(name: "consumer") |> MAL.ThreatModel.server("Web"); {:ok, analysis} = MAL.Threat.evaluate(model); IO.puts(MAL.Threat.Report.render(analysis))'
