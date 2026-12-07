# What the BEAM representation holds

A loaded language is a struct. It is not an attack graph and it is not an instance model. Those two artifacts are still out of scope. This page is what version 0.1.0 does store.

## Names stay binaries

Asset names, step names, association names, roles, and define keys are binaries copied from the source text. The parser does not call `String.to_atom/1`. A macro that is written with an atom, such as `define id: "exampleLang"`, converts that atom with `Atom.to_string/1` before the language is built. The constructor `MAL.Language.define/3` only accepts binaries.

That choice keeps a `.mal` file from creating atoms. It also means two assets compare equal by their binary names, not by identity of an atom table.

## Spans are 1-based

`MAL.Language.Span` records `file`, `line`, and `column`. Line 1 is the first line of the file. mal-toolbox prints tree-sitter's 0-based row, so the same token is one line higher in an Elixir diagnostic than in a mal-toolbox diagnostic. The duplicate-asset message in the tests uses the 1-based line on purpose.

A missing `#id` or `#version` has no span. The message is the compiler's text, and `span` is `nil`.

## Failure is a list of errors

`load/1` does not return a language that silently skipped a defense, a distribution, or an `extends`. If the parser recognizes a deferred construct, it records an `MAL.Language.Error` and keeps going when the rest of the file is still recognizable. exampleLang therefore reports both the defense and the time-to-compromise annotation. Validation errors are appended. Any non-empty list is `{:error, errors}`.

## The parser is compile-time code

NimbleParsec generates the parser while this library compiles. The dependency is `runtime: false`. The generated entry point is private. `MAL.Language.Parser.parse/2` is the function tests and `load_string/2` call.

## Projection is for comparison

`MAL.Language.project/1` turns steps into `%{type, reaches}` and associations into ends with `min` and `max`. `max` is `nil` where the compiler JSON has `null`. The tests sort reaches and association names before comparing. The projection is not a second copy of the compiler's asset map: it does not include `ttc`, detectors, parents, or `overrides`.
