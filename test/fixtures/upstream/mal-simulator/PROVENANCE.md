# mal-simulator fixtures

mal-simulator 3.3.1 `e416f83da2bfa9a34a3344672ac121193f6a71f7`. mal-toolbox 2.11.0 comes from the development venv. The script adds `upstream/mal-simulator` to `sys.path` and does not install packages.

```shell
.cache/mal-toolbox-venv/bin/python script/sample_simulation_fixtures.py
```

`weird_ttc_lang.mal` is the file at `upstream/mal-simulator/tests/testdata/langs/weird_ttc_lang.mal`. sha256 `7044fe7201d4064757670799a6a730fab28a2b1cd70e891a521391df1e68bb89`.

`weird_ttc_summaries.json` is the expected duration and 5,000 `TTCDist.sample_value` summaries for that language, seeded with `numpy` `default_rng(1)`. `selfMadeComboSubtract` is recorded as rejected here because its upstream mean is `-0.9`. sha256 `0ca2dbc303c80ec1347fd43ac847a3814411cfb936f71b882227a461048d2f46`.

`simple_example_frequencies.json` is 400 seeds of `get_impossible_attack_steps`, `get_pre_enabled_defenses(sample=True)`, and `calculate_viability` on `simple_example_model.yml` with coreLang `main.mal`. sha256 `bb60bae7ce64c616e66d933a8bb66e91e6d69bd4a3cbdd1775119acd880caf5a`.
