defmodule MAL.Simulation.Comparison do
  @moduledoc """
  Paired defense scenarios from `MAL.Simulation.compare/3`.

  ## Fields

  `scenarios` keeps each scenario's `MAL.Simulation.Report`. `pairs` compares
  every later scenario with the first. A pair target's `difference` is the
  mean of the per-trial compromise indicators, left minus right.
  `standard_error` is the sample standard error of those differences, or
  `nil` when there is one trial. The horizon fields use the indicator
  `T <= horizon`.

  ## Example

      iex> %MAL.Simulation.Comparison{
      ...>   seed: 1,
      ...>   trials: 2,
      ...>   horizon: :infinity,
      ...>   policy: :parallel,
      ...>   assumptions: [],
      ...>   model_uncertainty: [],
      ...>   scenarios: [],
      ...>   pairs: []
      ...> }.trials
      2

  """

  @enforce_keys [
    :seed,
    :trials,
    :horizon,
    :policy,
    :assumptions,
    :model_uncertainty,
    :scenarios,
    :pairs
  ]
  defstruct [
    :seed,
    :trials,
    :horizon,
    :policy,
    :assumptions,
    :model_uncertainty,
    :scenarios,
    :pairs
  ]

  @type pair_target :: %{
          id: non_neg_integer(),
          asset_id: integer(),
          step: String.t(),
          difference: float(),
          standard_error: float() | nil,
          by_horizon_difference: float(),
          by_horizon_standard_error: float() | nil
        }

  @type pair :: %{left: String.t(), right: String.t(), targets: [pair_target()]}

  @type scenario :: %{name: String.t(), report: MAL.Simulation.Report.t()}

  @type t :: %__MODULE__{
          seed: integer(),
          trials: pos_integer(),
          horizon: float() | :infinity,
          policy: :parallel,
          assumptions: [String.t()],
          model_uncertainty: [String.t()],
          scenarios: [scenario()],
          pairs: [pair()]
        }
end
