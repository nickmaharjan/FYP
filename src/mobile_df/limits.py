"""Share a tool's finding limit fairly instead of keeping whatever comes first.

Keeping the first N records lost whole reports on real phones: two large ALEAPP reports used up the
limit and the SMS report, later in the alphabet, was cut off. The limit is now split between categories,
then between the reports or tables in each, so small ones stay complete and only the largest are trimmed.
"""
import collections


def share(counts, limit):
    """Split limit between the keys of {key: count}: small counts are kept whole, large ones get equal shares."""
    quotas, remaining = {}, max(0, limit)
    ordered = sorted(counts, key=lambda key: (counts[key], str(key)))
    for position, key in enumerate(ordered):
        quotas[key] = min(counts[key], remaining // (len(ordered) - position))
        remaining -= quotas[key]
    return quotas


def plan(counts, limit):
    """Quota for every (category, group) key: shared between categories first, then inside each category."""
    if sum(counts.values()) <= limit:
        return dict(counts)
    categories = collections.defaultdict(dict)
    for (category, group), count in counts.items():
        categories[category][group] = count
    totals = share({category: sum(groups.values()) for category, groups in categories.items()}, limit)
    return {(category, group): quota for category, groups in categories.items()
            for group, quota in share(groups, totals[category]).items()}


def describe(counts, quotas, name=str, examples=3):
    """Sentence for the case saying what was trimmed, or None when everything was kept."""
    trimmed = sorted((key for key in counts if quotas[key] < counts[key]),
                     key=lambda key: (quotas[key] - counts[key], str(key)))
    if not trimmed:
        return None
    listed = ", ".join(f"{name(key[1])} ({quotas[key]:,} of {counts[key]:,})" for key in trimmed[:examples])
    return (f"Finding limit reached: kept {sum(quotas.values()):,} of {sum(counts.values()):,} records, shared between "
            f"categories. Trimmed {len(trimmed)} of {len(counts)}, most from {listed}; the raw output has every record")
