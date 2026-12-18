# Bringing MAL to the BEAM

A loaded language is a struct. Version 0.2.0 also stores an instance model and an attack graph, in `MAL.Model` and `MAL.AttackGraph`. This page is what the language struct stores.

## Names stay binaries

Asset names, step names, association names, roles, and define keys are binaries copied from the source text. The parser does not call `String.to_atom/1`. A macro that is written with an atom, such as `define id: "exampleLang"`, converts that atom with `Atom.to_string/1` before the language is built. A capitalized name is written `:System`. `System` without the colon is an Elixir alias and is rejected. The constructor `MAL.Language.define/3` only accepts binaries.

That choice keeps a `.mal` file from creating atoms. It also means two assets compare equal by their binary names, not by identity of an atom table.

## Spans are 1-based

`MAL.Language.Span` records `file`, `line`, and `column`. Line 1 is the first line of the file. mal-toolbox prints tree-sitter's 0-based row, so the same token is one line higher in an Elixir diagnostic than in a mal-toolbox diagnostic. The duplicate-asset message in the tests uses the 1-based line on purpose.

A missing `#id` or `#version` has no span. The message is the compiler's text, and `span` is `nil`.

## Failure is a list of errors

`load/1` does not return a language that silently skipped a deferred construct. If the parser recognizes DynaMAL or a detector, it records an `MAL.Language.Error` and keeps going when the rest of the file is still recognizable. Semantic validation runs only when the parser reported no errors. Any non-empty list is `{:error, errors}`. Defenses, existence steps, and `extends` load. Time-to-compromise is stored on the step. `MAL.Simulation` samples it. The language loader does not.

## The parser is compile-time code

NimbleParsec generates the parser while this library compiles. The dependency is `runtime: false`. Applications call `MAL.Language.load_string/2`.

## What differs from mal-toolbox

The differences are recorded in [Compatibility](../COMPATIBILITY.md). Line numbers are 1-based. Illegal asset names are syntax errors instead of the compiler's `TypeError`. String values keep the raw text between the quotes, which is what mal-toolbox keeps. A reach through the near role is rejected: `maltoolbox compile` on `asset A { | s -> a.s }` with `A [a] * <-- L --> * [b] B` raised `LookupError: Failed to find field a on asset A` and wrote no JSON. `asset 123` compiled. `| action` and `| effect` raised `MalCompilerError: expected text for name, found empty`.

The language this port follows is described by Johnson, Lagerström, and Ekstedt in "A Meta Language for Threat Modeling and Attack Simulations", ARES 2018. The oracles for this version are the mal-lang projects pinned in [Upstream](../UPSTREAM.md): mal-toolbox 2.11.0, tree-sitter-mal 1.3.1, and exampleLang.

## Projection is for comparison

`MAL.Language.project/1` turns steps into `%{type, reaches}` and associations into ends with `min` and `max`. `max` is `nil` where the compiler JSON has `null`. The tests sort reaches and association names before comparing. The projection is not a second copy of the compiler's asset map: it does not include `ttc`, detectors, parents, or `overrides`.
