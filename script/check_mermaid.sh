#!/usr/bin/env bash
# Parse generated Mermaid with @mermaid-js/mermaid-cli.
# This script is not part of mix ci. It needs Node and network for npx.

set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$(mktemp -d)"

cleanup() {
  rm -rf "$out"
}
trap cleanup EXIT

cd "$root"

mix run --no-start -e '
model =
  MAL.ThreatModel.new(name: "mermaid", is_ordered: true)
  |> MAL.ThreatModel.actor("User")
  |> MAL.ThreatModel.server("Web")
  |> MAL.ThreatModel.flow("Request", "User", "Web")

{:ok, dfd} = MAL.ThreatModel.to_dfd_mermaid(model)
{:ok, sequence} = MAL.ThreatModel.to_sequence_mermaid(model)
File.write!("'"$out"'/dfd.mmd", dfd)
File.write!("'"$out"'/sequence.mmd", sequence)

step = MAL.Language.attack_step("connect", :or, [])
asset = MAL.Language.asset("Machine", [step])
language =
  MAL.Language.new(
    [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
    [MAL.Language.category("System", [asset])],
    []
  )

instance =
  MAL.Model.new(
    [MAL.Model.asset(1, "host", "Machine")],
    [MAL.Model.attacker(2, "Attacker", [MAL.Model.entry_point("host", 1, ["connect"])])],
    MAL.Model.metadata("demo", "1.0.0", "Demo")
  )

{:ok, graph} = MAL.AttackGraph.generate(instance, language)
File.write!("'"$out"'/attack.mmd", MAL.AttackGraph.to_mermaid(graph))
'

for name in dfd sequence attack; do
  npx --yes @mermaid-js/mermaid-cli -i "$out/$name.mmd" -o "$out/$name.svg"
done

echo "parsed dfd, sequence, and attack diagrams"
