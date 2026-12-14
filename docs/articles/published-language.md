# A published language is the threat vocabulary

A MAL language is the set of nouns and verbs an analysis is allowed to use. coreLang 1.0.0 is that set for a general enterprise model: applications, networks, identities, data, hardware, and the attack steps those assets already name. Version 0.5.0 loads that release and grounds models written against it. The library does not invent a second vocabulary beside it.

## The language is the contract

`main.mal` in coreLang `v1.0.0` (`3d783d28784c628b1d0a11f2416e556db5123bc8`) defines 19 assets, 530 attack steps, and 48 associations. `Application`, `Network`, `Identity`, and `Data` are types. `reverseReach` and `attemptReverseReach` are steps on `Application`. `AppExecution` says one application may execute another. A model that names an asset type outside this file is rejected. A model that names a step the asset does not have is rejected. The analysis can talk about what the language published, and it stops there.

The same release is also shipped as `org.mal-lang.coreLang-1.0.0.mar`. That archive is a zip of `langspec.json` in mal-langspec format 1.0.0, plus an empty `icons/` entry. `MAL.Language.load/1` reads that document into the same structs as the `.mal` sources. The two files are both called coreLang 1.0.0 and they are not the same graph. The archive's compile leaves two `Network` steps without the `VeryHardAndUncertain` time-to-compromise that `main.mal` has, omits six `@Override` tags that `main.mal` writes, and carries `mitre` info entries that `main.mal` does not. The guide and the attack-graph fixtures use `main.mal`. The archive test uses the archive's own compiler JSON.

Icons are not part of the meaning. A path outside `langspec.json` and `icons/` is rejected. A declared size and the bytes actually inflated both have to stay under the cap.

## The model uses the vocabulary

An instance model does not define new attack steps. It picks assets, gives them ids and names, and records which association fields point at which other assets. The toolbox example `application_model.yml` has two applications. Application 1's `appExecutedApps` points at Application 2, and Application 2's `hostApp` points back. That is the whole model. There is no attacker. `MAL.Model.load/1` accepts the missing `attackers` object as an empty list.

`MAL.AttackGraph.generate/3` then builds one node for every attack step of every asset. The `AppExecution` hop becomes an edge from `Application 1:reverseReach` to `Application 2:attemptReverseReach`, and seven other edges between the two assets. The structural graph has 142 nodes. Which of those nodes an attacker can reach is a separate question, and this model names no attacker.

## Two answers about what is possible

`reached` is the entry-point fixpoint. A defense value of `0.0` is off and can satisfy a parent. A value in `(0.0, 1.0]` is on and does not. An unset `[Enabled]` defense is on. An unset `[Disabled]` defense, or a defense with no annotation, is off. A cycle that no entry point feeds is outside the set.

`viable` is the pass in mal-simulator 3.3.1 `calculate_viability`, with sampling off and an empty impossible set. A defense counts as enabled only when its value is `1.0` or its unset annotation is `[Enabled]`. A step with no parents is viable. An unseeded cycle stays viable, because the pass starts from every node and only removes a node that a parent has made impossible. On the application model that is 134 viable nodes and 6 reached nodes. On the toolbox simple example it is 459 viable nodes. The simple-example YAML has no reached field. Issue 79 on mal-toolbox was closed because reachability is not a toolbox result. Viability is the oracle this version compares, and it is not a claim that those steps were reached from an entry point.

## What stays outside the vocabulary

DynaMAL actions and effects, detectors, `.sCAD`, and the historical model files from before the current mal-toolbox shape are unsupported. `upgrade-model` is not implemented. Time-to-compromise is stored as the compiler value — a function such as `Exponential(0.01)`, or arithmetic of those functions. `MAL.Simulation` samples Bernoulli, Binomial, Exponential, Gamma, LogNormal, and Uniform. `MAL.AttackGraph.generate/3` does not sample. A defense whose annotation is a distribution is a validation error until the model sets the value. The set value is stored as `Bernoulli`.

The walk-through is [Using coreLang](../guides/corelang.md). The status of each construct is [Compatibility](../COMPATIBILITY.md).

## Why reuse a published language

Reuse coreLang when the project should share one vocabulary with mal-toolbox and mal-simulator. A model written against these assets loads in those tools and in this library without a translation step. The upstream project maintains the assets, the steps, and the associations, so a later coreLang release is the change to review instead of a private fork that has drifted. Steps in the published archive already carry MITRE info. Other languages are built on coreLang, and a model that names `Application` or `Network` can sit next to those languages.

Write a project language when the system is not that enterprise model. The assets are not applications, networks, and identities, the attack steps would be a different set, or the project must not take an upstream change to coreLang as its own vocabulary. A published language is the contract above. A private language is a different contract, and the two should not be mixed in one model.
