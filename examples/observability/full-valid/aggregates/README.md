# Full multidimensional aggregation fixture

This invented, inert fixture exercises the Full aggregation contract without running
any benchmark workload. `inputs.json` contains explicit metric observations, a
partially observed matched uncertainty population, reviewer receipt references,
stage dispositions, and four separately declared Pareto axes.

The `expected-*.json` files are deterministic outputs of the allowlisted aggregation
functions. They preserve observed zero, censored and structurally missing values,
reviewer disagreement, Pareto ties, tradeoffs, and incomparable missing axes. No
scalar score, universal winner, or ranking is emitted.
