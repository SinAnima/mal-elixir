# A language, a model, and an attack graph

The Meta Attack Language, specified by the mal-lang project, separates three artifacts that are easy to fold together. Version 0.2.0 implements the language subset in `../COMPATIBILITY.md`, loads an instance model, and builds the logical attack graph. The compiler fixtures under `test/fixtures/upstream/` are output from mal-toolbox, not from this library. The attack graph for the simple example is compared with a fresh mal-toolbox run.

## Domain language

A `.mal` file defines kinds of things and how attacks on those kinds relate. exampleLang's `Machine`, `Credentials`, and `Network` are asset types inside the category `System`. `connect` and `compromise` are attack steps on the type `Machine`. The association `Communication` says a machine may be linked to networks. It does not say that any particular machine exists.

The official syntax description is the MAL specification wiki. The compiler that currently accepts these files is mal-toolbox, using the tree-sitter-mal grammar. Those two sources do not describe the same set of constructs. The gap is listed in `../COMPATIBILITY.md` and is left unresolved on purpose.

## Instance model

An instance model names individual assets and the association instances between them. "This host stores these credentials" is a model. "A machine can store credentials" is the language. `MAL.Model.load/1` reads the mal-toolbox YAML and JSON shape. `MAL.Model.validate/2` checks it against a language.

## Attack graph

Given a language and a model, an attack graph is the set of concrete attack steps and the prerequisite relationships among them. In exampleLang, the type-level step `Machine.compromise` reaches `storesCreds.access`. On a model with one machine and one credential, that becomes a specific step on that credential. OR and AND, written `|` and `&` in the language, change which parents are required. `MAL.AttackGraph.generate/3` builds that graph and the set of steps reachable from the attackers. The guide is `../guides/attack-graphs.md`.

## Later stages

Navigator diagrams are not part of this release. Version 0.3.0 evaluates pytm findings separately from the attack graph. That split is [Architectural findings](architectural-findings.md). Time-to-compromise is stored on the step. Version 0.5.0 samples it in [What a trial answers](probabilistic-simulation.md). `MAL.AttackGraph.generate/3` does not.

## What 0.2.0 contains

A Mix library that loads the language subset, including coreLang 1.0.0, loads an instance model, and computes the logical attack graph with `ex_datalog`. DynaMAL and detectors are still errors. The pins, the inventories, and the captured mal-toolbox compilations are still here.
