# A language, a model, and an attack graph

The Meta Attack Language, specified by the mal-lang project, separates three artifacts that are easy to fold together. Version 0.1.0 implements the language subset in `../COMPATIBILITY.md` and implements neither instance models nor attack graphs. The compiler fixtures under `test/fixtures/upstream/` are output from mal-toolbox, not from this library.

## Domain language

A `.mal` file defines kinds of things and how attacks on those kinds relate. exampleLang's `Machine`, `Credentials`, and `Network` are asset types inside the category `System`. `connect` and `compromise` are attack steps on the type `Machine`. The association `Communication` says a machine may be linked to networks. It does not say that any particular machine exists.

The official syntax description is the MAL specification wiki. The compiler that currently accepts these files is mal-toolbox, using the tree-sitter-mal grammar. Those two sources do not describe the same set of constructs. The gap is listed in `../COMPATIBILITY.md` and is left unresolved on purpose.

## Instance model

An instance model names individual assets and the association instances between them. "This host stores these credentials" is a model. "A machine can store credentials" is the language. mal-toolbox keeps instance models in JSON and YAML files under its test data. None of those files are loaded by this package.

The same split is why a Navigator data-flow diagram is not a MAL model. Navigator stores nodes and edges for a workspace. A later adapter would have to translate that diagram. The core library does not link against Navigator.

## Attack graph

Given a language and a model, an attack graph is the set of concrete attack steps and the prerequisite relationships among them. In exampleLang, the type-level step `Machine.compromise` reaches `storesCreds.access`. On a model with one machine and one credential, that becomes a specific step on that credential. OR and AND, written `|` and `&` in the language, change which parents are required. Defenses and time-to-compromise change whether and when a step is treated as compromised during simulation.

Those are properties of the graph and of the simulator. mal-simulator 3.3.1 is the pinned oracle for the simulation half, and it has not been run. ex_datalog is the intended inference engine for a later version. Its current provenance keeps one derivation per fact and does not yet ground conjunctions. That limitation is inventoried in `docs/inventory/ex-datalog.md`. It is not worked around here.

pytm-style findings sit beside this picture. A pytm finding says a catalog rule matched an architectural element. It does not say an attack step is reachable, and it does not state a measured risk. The catalog remains in the OWASP pytm repository.

## What 0.1.0 contains

A Mix library that loads the language subset: defines, categories, assets, OR and AND steps, reaches, and associations. `MAL.Language.load/1` returns that structure or a list of errors. Defenses, distributions, inheritance, and DynaMAL syntax are errors, including when they appear in the checked-in exampleLang file. The pins, the inventories, and the captured mal-toolbox compilations are still here. Nothing in this version builds an instance model or an attack graph.
