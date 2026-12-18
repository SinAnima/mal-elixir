# mal-simulator fixtures

mal-simulator 3.3.1 `e416f83da2bfa9a34a3344672ac121193f6a71f7`. mal-toolbox 2.11.0 comes from the development venv. The script adds `upstream/mal-simulator` to `sys.path` and does not install packages.

```shell
.cache/mal-toolbox-venv/bin/python script/sample_simulation_fixtures.py
```

The command took 83.4s. The venv freeze sha256 is `40dfe82264dc4de1185ada2a1a37d7b528edb956ba87f88d89de1b49b4f8d026` (numpy 2.5.5, scipy 1.18.1, networkx 3.7, PyYAML 6.0.4).

`weird_ttc_lang.mal` is the file at `upstream/mal-simulator/tests/testdata/langs/weird_ttc_lang.mal`. sha256 `7044fe7201d4064757670799a6a730fab28a2b1cd70e891a521391df1e68bb89`.

`weird_ttc_summaries.json` is the expected duration, the quartiles, and the 5,000 `TTCDist.sample_value` draws for that language, seeded with `numpy` `default_rng(1)`. The draws add about 1 MB. A step is rejected when its time-to-compromise expression contains `"type": "subtraction"`. `selfMadeComboSubtract` is rejected because its upstream mean is `-0.9`. sha256 `8b5ddf43bddc304a9fada0abd0c4dff9ddaec7a376b23a70bc09f6c0a4bc97a3`.

`simple_example_frequencies.json` is 10,000 seeds of `get_impossible_attack_steps`, `get_pre_enabled_defenses(sample=True)`, and `calculate_viability` on `simple_example_model.yml` with coreLang `main.mal`. sha256 `cc53fd70ae43f28c78a2ced92cc283e47d6e1542fed9856dbf6ff9af143b8313`.
