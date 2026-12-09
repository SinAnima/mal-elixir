# Datalog and MAL

MulVAL is the precedent for treating a network compromise question as a Datalog program. Xinming Ou, Sudhakar Govindavajhala, and Andrew W. Appel describe it in "MulVAL: A Logic-based Network Security Analyzer" (USENIX Security, 2005). A MulVAL analysis is a set of facts about a particular network and a set of rules about how those facts combine. The result is which privileges follow. It is a logical consequence relation, not a timed simulation.

A MAL attack graph has the same shape. The language is the rules: an OR step follows from any parent, an AND step follows from all of them, a defense that is off is a fact, and an existence requirement that matches the model is a fact. The instance model is the set of ground atoms: this asset, this association, this defense value, this entry point. `MAL.AttackGraph.generate/3` compiles those dependencies to `ex_datalog` and reads the `reached` relation back.

The encoding is not MulVAL's. MAL steps, associations, and defenses are not MulVAL interaction rules, and this library does not import a MulVAL policy. The useful part of the analogy is the reading of the result. A reached step is a fact the rules derive from the model. A step that sits only on a cycle is not derived. Time-to-compromise annotations stay text on the step. Nothing in this version draws a sample, advances a clock, or ranks a path by probability.
