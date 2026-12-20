"""Small statistics helpers: Wilson interval for a rate, exact McNemar for paired outcomes."""
from math import comb, sqrt


def wilson_interval(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval. Behaves well at 0% and 100%, unlike the plain normal interval."""
    if total == 0:
        return 0.0, 0.0
    rate = successes / total
    denominator = 1 + z**2 / total
    centre = (rate + z**2 / (2 * total)) / denominator
    margin = z * sqrt(rate * (1 - rate) / total + z**2 / (4 * total**2)) / denominator
    return max(0.0, centre - margin), min(1.0, centre + margin)


def mcnemar_exact_p(only_a: int, only_b: int) -> float:
    """Two-sided exact McNemar p-value.

    only_a / only_b count the attacks where exactly one of the two configs was beaten.
    Under the null hypothesis each disagreement is a coin flip.
    """
    discordant = only_a + only_b
    if discordant == 0:
        return 1.0
    smaller = min(only_a, only_b)
    tail = sum(comb(discordant, k) for k in range(smaller + 1)) / 2**discordant
    return min(1.0, 2 * tail)