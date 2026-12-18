defmodule MAL.Simulation.Report do
  @moduledoc """
  The result of `MAL.Simulation.estimate/2`.

  ## Fields

  - `seed`, `trials`, `horizon`, and `policy` are the run that produced the rows.
  - `assumptions` are the sampling assumptions.
  - `model_uncertainty` lists differences from the pinned simulator. It is not
    the Monte Carlo interval.
  - `targets` is one map per requested node, in the requested order.

  A target map holds one field per line:

  - `by_horizon` is the share of trials whose time is at most `:horizon`.
  - `viable` is the number of trials in which the node is viable.
  - `viable_probability` is `viable` divided by the trial count.
  - `horizons` maps each requested horizon to `%{probability, interval}`.
  - `0.25`, `0.5`, `0.75`, and `0.9` are the quantile keys.
  - `nil` is the conditional quantile when no trial has `T <= horizon`.
  - `:censored` and `:infinity` are unconditional quantile ranks.

  `compromised`, `infinity`, and `censored` are counts. `probability` counts
  a censored trial as reached. Both intervals are Wilson intervals.

  ## Example

      iex> %MAL.Simulation.Report{
      ...>   seed: 1,
      ...>   trials: 1,
      ...>   horizon: :infinity,
      ...>   policy: :parallel,
      ...>   assumptions: [],
      ...>   model_uncertainty: [],
      ...>   targets: []
      ...> }.policy
      :parallel

  """

  @enforce_keys [
    :seed,
    :trials,
    :horizon,
    :policy,
    :assumptions,
    :model_uncertainty,
    :targets
  ]
  defstruct [
    :seed,
    :trials,
    :horizon,
    :policy,
    :assumptions,
    :model_uncertainty,
    :targets
  ]

  @type quantile :: float() | :infinity | :censored | nil

  @type horizon_summary :: %{probability: float(), interval: interval()}

  @type interval :: %{
          method: :wilson,
          level: float(),
          low: float(),
          high: float()
        }

  @type target :: %{
          id: non_neg_integer(),
          asset_id: integer(),
          asset_name: String.t(),
          step: String.t(),
          compromised: non_neg_integer(),
          infinity: non_neg_integer(),
          censored: non_neg_integer(),
          viable: non_neg_integer(),
          probability: float(),
          by_horizon: float(),
          viable_probability: float(),
          probability_interval: interval(),
          by_horizon_interval: interval(),
          horizons: %{optional(float()) => horizon_summary()},
          conditional_quantiles: %{optional(float()) => quantile()},
          unconditional_quantiles: %{optional(float()) => quantile()}
        }

  @type t :: %__MODULE__{
          seed: integer(),
          trials: pos_integer(),
          horizon: float() | :infinity,
          policy: :parallel,
          assumptions: [String.t()],
          model_uncertainty: [String.t()],
          targets: [target()]
        }
end
