# Architectural findings

An attack graph answers a reachability question: from these entry points, which attack steps of which assets follow, given the defenses and the existence facts. An architectural finding answers a different question: given this data-flow diagram, which pytm threats apply to which elements.

The two results are not joined. A pytm `Server` is not a coreLang asset, and a finding does not receive an attack-step id. `MAL.AttackGraph.generate/3` does not read a threat model. `MAL.Threat.evaluate/2` does not build a graph.

## What a finding is

The rules are the 114 entries in the OWASP pytm v1.4.1 catalog. One of them, AC22, is deprecated and is not evaluated. Each active rule names the element classes it applies to and a condition. The condition is an expression over attributes, controls, and a few calls (`hasDataLeaks`, `checkTLSVersion`). It is parsed when the catalog is translated. It is not evaluated as Elixir source.

A match becomes a finding: the threat id, the element, the severity, the condition text, and the mitigations. Many of those texts describe CAPEC attack patterns. The CAPEC grant and disclaimer are reproduced in `NOTICE`. An assumption can move a finding to the excluded list. An override can force a finding on an element that is not a flow, and it can replace the response fields that were set on that finding. A flow's own overrides do not force a finding: preparation replaces them with the ends' overrides and then removes those ids. An element outside the model scope is not judged.

Empty open findings, with nothing left incomplete, means no finding. A rule that cannot be judged is reported as incomplete rather than as a clean miss.

## What this is not

Preparation copies the defaults pytm copies, including a flow's protocol from one of its ends. The comparison with pytm is that result: the same threat id on the same element, with the same severity, either open or excluded. It is not a statement about how likely the threat is, and it does not sample time-to-compromise. Reachability in the attack graph remains a separate answer.
