"""Names for the unnamed functions of a sample, taken from the labelled functions they matched (#337).

A match report says which functions of the corpus each function of a sample looks like. Where one
of those carries a name, that name is a suggestion for the function it matched. Everything here
works on what was loaded for the whole sample at once - the report's function matches and the
naming of the functions involved, see StorageInterface.getFunctionNamingByIds - so nothing is
looked up per function.
"""

import datetime
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import mcrit.matchers.MatcherFlags as MatcherFlags
from mcrit.storage.FunctionLabelEntry import FunctionLabelEntry

# other names the matches of a function carry, listed next to the suggested one
MAX_ALTERNATIVES = 5
LABEL_TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%S"


def unnamedFunctionIds(own_naming: Dict[int, Dict[str, Any]]) -> Set[int]:
    """The functions that go by no name: neither a real name of their own nor a real label."""
    return {function_id for function_id, naming in own_naming.items() if FunctionLabelEntry.currentLabel(naming["function_name"], naming["function_labels"]) is None}


def usableMatches(function_match: Dict[str, Any], sample_id: int, min_score: float) -> List[Tuple[int, float, int]]:
    """The matches of one function of a report that may suggest a name, as (function id, score, flags).

    Those into other samples that reach min_score. The report lists a matched function once per
    function, so there is nothing to merge.
    """
    return [(match[2], float(match[3]), int(match[4])) for match in function_match["matches"] if match[1] != sample_id and match[3] >= min_score]


def foreignFunctionIds(function_matches: Iterable[Dict[str, Any]], unnamed: Set[int], sample_id: int, min_score: float) -> Set[int]:
    """The ids of every function that may give one of the unnamed functions its name."""
    function_ids: Set[int] = set()
    for function_match in function_matches:
        if function_match["fid"] in unnamed:
            function_ids.update(match[0] for match in usableMatches(function_match, sample_id, min_score))
    return function_ids


def _hasChangedSince(label_entry: Optional[FunctionLabelEntry], matched_at: Optional[datetime.datetime]) -> Optional[bool]:
    # None when it cannot be told: a name no label records, or a job without a finishing time.
    # By the second, as stored labels are, and a label from the second the match finished in counts
    # as changed: saying so once too often is the safe side.
    if label_entry is None or matched_at is None:
        return None
    return label_entry.timestamp.replace(microsecond=0) >= matched_at.replace(microsecond=0)


def suggestLabels(
    function_matches: Iterable[Dict[str, Any]],
    own_naming: Dict[int, Dict[str, Any]],
    foreign_naming: Dict[int, Dict[str, Any]],
    sample_id: int,
    min_score: float = 0,
    matched_at: Optional[datetime.datetime] = None,
) -> List[Dict[str, Any]]:
    """One suggestion per unnamed function that has a named match, ordered by offset.

    The name comes from the best named match: an exact (PicHash) match before a MinHash one, then
    the higher score. Where several matches are equally good and disagree, the name most of them
    carry wins, then the name that sorts first; the source is the function with the lowest id that
    carries it. The same report and the same labels therefore always give the same suggestions.
    Only names PUT /functions/{function_id} takes are suggested, as it would store them.

    function_matches is the "functions" list of a match report, own_naming and foreign_naming what
    getFunctionNamingByIds answers for the sample's functions and for the matched ones, matched_at
    when the match finished (UTC), which decides source_label_changed.
    """
    unnamed = unnamedFunctionIds(own_naming)
    suggestions = []
    for function_match in function_matches:
        function_id = function_match["fid"]
        if function_id not in unnamed:
            continue
        # (is_pichash, score, name, matched function id, flags, label entry)
        candidates = []
        for matched_function_id, score, flags in usableMatches(function_match, sample_id, min_score):
            naming = foreign_naming.get(matched_function_id)
            current = FunctionLabelEntry.currentLabel(naming["function_name"], naming["function_labels"]) if naming is not None else None
            # a name a rename would refuse could not be accepted, so it is not suggested
            name = FunctionLabelEntry.asRenameName(current[0]) if current is not None else None
            if current is not None and name is not None:
                candidates.append((bool(flags & MatcherFlags.IS_PICHASH_FLAG), score, name, matched_function_id, flags, current[1]))
        if not candidates:
            continue
        best_rank = max(candidate[:2] for candidate in candidates)
        best = [candidate for candidate in candidates if candidate[:2] == best_rank]
        votes = Counter(candidate[2] for candidate in best)
        chosen_name = min(votes, key=lambda name: (-votes[name], name))
        is_pichash, score, _, source_function_id, flags, label_entry = min((candidate for candidate in best if candidate[2] == chosen_name), key=lambda candidate: candidate[3])
        source_naming = foreign_naming[source_function_id]
        # every other name the matches carry, each by its best match, in the order the choice was made
        alternatives: Dict[str, Tuple[bool, float, int]] = {}
        num_matches_by_name = Counter(candidate[2] for candidate in candidates)
        for candidate in sorted(candidates, key=lambda candidate: (not candidate[0], -candidate[1], candidate[2], candidate[3])):
            if candidate[2] != chosen_name and candidate[2] not in alternatives:
                alternatives[candidate[2]] = (candidate[0], candidate[1], candidate[3])
        label_source: Dict[str, Any] = {"type": FunctionLabelEntry.SOURCE_MATCH, "function_id": source_function_id, "score": score, "is_pichash": is_pichash}
        suggestions.append(
            {
                "function_id": function_id,
                "offset": function_match["offset"],
                "function_name": own_naming[function_id]["function_name"],
                "function_label": chosen_name,
                "score": score,
                "is_pichash": is_pichash,
                "is_minhash": bool(flags & MatcherFlags.IS_MINHASH_FLAG),
                "is_library": bool(flags & MatcherFlags.IS_LIBRARY_FLAG),
                "source": {
                    "function_id": source_function_id,
                    "sample_id": source_naming["sample_id"],
                    "family_id": source_naming["family_id"],
                    # who gave the source its name and when, None for a name no label records
                    "username": label_entry.username if label_entry is not None else None,
                    "timestamp": label_entry.timestamp.strftime(LABEL_TIMESTAMP_FORMAT) if label_entry is not None else None,
                },
                "source_label_changed": _hasChangedSince(label_entry, matched_at),
                # what PUT /functions/{function_id} takes as label_source when the name is accepted
                "label_source": label_source,
                "num_named_matches": len(candidates),
                "num_agreeing_matches": num_matches_by_name[chosen_name],
                "alternatives": [
                    {"function_label": name, "score": alternative[1], "is_pichash": alternative[0], "function_id": alternative[2], "num_matches": num_matches_by_name[name]}
                    for name, alternative in list(alternatives.items())[:MAX_ALTERNATIVES]
                ],
            }
        )
    suggestions.sort(key=lambda suggestion: (suggestion["offset"] or 0, suggestion["function_id"]))
    return suggestions
