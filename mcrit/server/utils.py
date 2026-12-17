import functools
import json
import logging
from timeit import default_timer as timer

import falcon
from bson import json_util

from mcrit.index.MatchingParameters import MatchingParameterError, applyMatchingPreset, resolveMatchingParams
from mcrit.storage.UniqueBlocksResult import parseBlockHash

LOGGER = logging.getLogger(__name__)


def get_username(req):
    """The user a request was made for, as MCRITweb and McritClient send it, or None."""
    return req.get_header("username", default=None)


def db_log_msg(index, req, message, level=None):
    username = get_username(req) or "anonymous"
    if level is None:
        LOGGER.info(f"{username} - {message}")
    index._storage.dbLogEvent(message, username=username)
    return


# band_df_cutoff ends up in a MongoDB query ({"df": {"$lte": cutoff}}), whose integers end here;
# shortlist_size shares the bound so the two knobs accept the same range
_MATCHING_KNOB_MAX = 2**63 - 1


def _parseJobKnob(key, value):
    """shortlist_size or band_df_cutoff as an int, refusing what no job could apply (#217).

    Refused rather than ignored, unlike the older options: an ignored value is replaced by the
    configured one, so the caller would get a result computed under a setting they did not ask for,
    with nothing in the response to say so.
    """
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise MatchingParameterError(f"{key} must be an integer, not {value!r}.") from None
    if number < 0 or number > _MATCHING_KNOB_MAX:
        raise MatchingParameterError(f"{key} must be an integer from 0 (off) to {_MATCHING_KNOB_MAX}.")
    return number


def getMatchingParams(req_params, config=None, with_shortlist=True):
    """The matching options of a request, as keyword arguments for the matching jobs.

    Given the server's config, every matching knob the request leaves out is filled in with the
    value the job will run with (see mcrit.index.MatchingParameters, which MinHashIndex applies to
    direct callers as well). `with_shortlist=False` is for matches restricted to the samples they
    name, which take no shortlist. `preset` names a bundle of knobs (MATCHING_PRESETS) that fills in
    the ones the request leaves out.

    Raises MatchingParameterError for an unusable shortlist_size or band_df_cutoff, for a
    shortlist_size on a match that takes none, and for an unknown preset.
    """
    parameters = {}
    preset = None
    for key, value in req_params.items():
        if key in ("shortlist_size", "band_df_cutoff"):
            parameters[key] = _parseJobKnob(key, value)
            continue
        if key == "preset":
            # refused when unknown, like the two knobs above, rather than ignored
            preset = value
            continue
        try:
            if key == "pichash_size":
                pichash_size = int(value)
                pichash_size = max(0, pichash_size)
                parameters["pichash_size"] = pichash_size
                # self.index.updatePicHashSize(pichash_size)
            if key == "minhash_score":
                minhash_score = int(value)
                minhash_score = max(0, min(100, minhash_score))
                parameters["minhash_threshold"] = minhash_score
            if key == "force_recalculation":
                if value.lower() == "true":
                    parameters["force_recalculation"] = True
            if key == "sample_group_only":
                if value.lower() == "true":
                    parameters["sample_group_only"] = True
            if key == "band_matches_required":
                band_matches_required = int(value)
                band_matches_required = max(0, band_matches_required)
                parameters["band_matches_required"] = band_matches_required
        except (AttributeError, TypeError, ValueError):
            LOGGER.warning(f"Failed to handle request parameter: {key}: {value}")
    with_shortlist = with_shortlist and not parameters.get("sample_group_only")
    if not with_shortlist and "shortlist_size" in parameters:
        # refused, not dropped, for the reason an unusable value is: the caller asked for something
        # this match does not do, and a silently different answer would not say so
        raise MatchingParameterError("shortlist_size does not apply to a match restricted to the samples it names (one against another, a group or a cross compare).")
    if preset is not None:
        # expanded into knob values here, so the job is keyed on the values it runs with and a preset
        # request shares its job with the equivalent explicit one
        parameters = applyMatchingPreset(parameters, preset, with_shortlist=with_shortlist, config=config)
    if config is not None:
        parameters = resolveMatchingParams(parameters, config, with_shortlist=with_shortlist)
    return parameters


def readMatchingParams(index, req, resp, handler, with_shortlist=True):
    """getMatchingParams for a resource: the parameters, or None after answering a 400 for them."""
    try:
        return getMatchingParams(req.params, index.config, with_shortlist=with_shortlist)
    except MatchingParameterError as error:
        resp.status = falcon.HTTP_400
        resp.data = jsonify({"status": "failed", "data": {"message": str(error)}})
        db_log_msg(index, req, f"{handler} - failed - {error}")
        return None


def getUniqueBlocksParams(req_params):
    parameters = {}
    for key, value in req_params.items():
        try:
            if key == "covers_required":
                # k of the k-of-n cover: every sample must be reached by this many selected blocks
                parameters["covers_required"] = max(1, int(value))
            if key == "min_instructions":
                # blocks shorter than this are dropped before the cover is chosen
                parameters["min_instructions"] = max(0, int(value))
            # the opt-in directions of #283, see Worker.getUniqueBlocks
            if key == "max_blocks_per_function":
                # 0 is no cap, as when omitted, and left out so both make the same job
                if int(value) > 0:
                    parameters["max_blocks_per_function"] = int(value)
            if key in ("gentle_length_score", "demote_generic_blocks") and value.lower() == "true":
                parameters[key] = True
        except (AttributeError, TypeError, ValueError):
            LOGGER.warning(f"Failed to handle request parameter: {key}: {value}")
    return parameters


def getExcludedPicBlockHashes(body):
    """The negative set of a unique-blocks POST body, as sorted distinct integers; ValueError otherwise.

    The body is {"exclude_picblockhashes": [...]}, each hash as parseBlockHash reads it, e.g. from
    mcrit.storage.UniqueBlocksResult.picBlockHashesOfReport for reports that are not in the index.
    Sorted and without repeats, so the same set always makes the same job.
    """
    if not isinstance(body, dict) or not isinstance(body.get("exclude_picblockhashes"), list):
        raise ValueError('the body must be {"exclude_picblockhashes": [...]}')
    unknown = sorted(set(body) - {"exclude_picblockhashes"})
    if unknown:
        # shortened as parseBlockHash shortens a value, since the message is answered and logged
        shown = ", ".join(key if len(key) <= 40 else key[:37] + "..." for key in unknown)
        raise ValueError(f"unknown keys in the body: {shown} - other parameters go in the query string")
    return sorted({parseBlockHash(block_hash) for block_hash in body["exclude_picblockhashes"]})


def _bsonDefault(obj):
    """What json.dumps cannot encode itself, encoded the way json_util.dumps encodes it.

    json_util.dumps walks the whole payload first, rebuilding every dict and list to convert the
    few BSON values in it - ObjectIds and datetimes of job documents, mostly - before handing the
    copy to json.dumps. json.dumps calls this for those values alone. The checks run in
    json_util's order: a mapping becomes a dict, another iterable (a set, a generator) a list,
    and the rest goes to json_util's own encoder.
    """
    if hasattr(obj, "items"):
        return {key: value for key, value in obj.items()}
    if hasattr(obj, "__iter__") and not isinstance(obj, (str, bytes)):
        return list(obj)
    try:
        return json_util.default(obj)
    except TypeError:
        # json_util hands an unknown type on to json.dumps, which refuses it with this message
        raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable") from None


def _dumps(content) -> str:
    """json_util.dumps(content), without its copy of the payload (#328).

    The output is the same: json_util only rewrites values json.dumps cannot encode, which reach
    _bsonDefault, and non-finite floats, which json.dumps writes as NaN or Infinity without asking.
    allow_nan=False makes those raise, and such a payload is encoded by json_util itself. The one
    value encoded differently would be bson's Code, a str that json_util wraps in {"$code": ...};
    MCRIT stores none. Measured on a million tuples, the shape of a PicHash query: 3.9 s through
    json_util, 0.39 s this way. Job documents gain little, their values being mostly BSON.
    """
    try:
        return json.dumps(content, default=_bsonDefault, allow_nan=False)
    except ValueError:
        return json_util.dumps(content)


def jsonify(content, debug_print=False):
    serialized = _dumps(content).encode("utf-8")
    if debug_print:
        print(content)
        print(serialized)
    return serialized


def timing(func):
    # wraps keeps the responder's name and docstring, which the API reference is generated from
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        start = timer()
        func(*args, **kwargs)
        end = timer()
        LOGGER.info("  *** this took: %s sec" % (end - start))

    return wrapper
