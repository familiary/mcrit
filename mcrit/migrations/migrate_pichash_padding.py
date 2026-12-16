#!/usr/bin/env python3
"""Store pichashes zero-padded so that their hex order is their numeric order (#145).

`functions._pichash` and `functions._picblockhashes[].hash` (and the same fields of
`query_functions`) hold 64 bit values as hex strings. Written with `hex()`, they have a
variable width ("0x4d2"), so a range condition or a sort on them orders "0x99" after
"0x1000". Padding every value to 16 digits ("0x00000000000004d2") makes string order numeric
order; the storage then allows range operators and sorting by pichash, which the search
cursor needs to page a pichash-sorted function search.

Modes:
  pad     - the migration: rewrite every unpadded value in place, batched by function_id
            (resumable: progress is a keyset cursor in a state document, a killed run costs
            one batch). A second walk over function_id, the sweep, catches documents the first
            did not see; --no-sweep skips it when nothing could have written meanwhile. Then the
            settings flag `pichash_padded` is set, which switches every reader and writer of the
            instance to the padded shape, and verify runs, unless --no-verify is given.
  verify  - count the values of each width and check the flag against them; exits 1 when the
            flag says padded but unpadded values remain, when it says unpadded but padded
            values with a leading zero remain (the ones `hex()` never writes, which a reader
            of the old width misses), or when values outside 0..2**64-1 are stored, which
            neither mode can rewrite.
  unpad   - rollback: rewrite every value with `hex()` again and clear the flag; it sweeps
            and verifies as pad does.

Stop the mcrit server and its workers before `pad` and `unpad`. Both refuse to start while the
job queue holds queued or in-progress jobs, unless --force is given. The queue checked is the
configured queue collection in the database being migrated, where MCRIT keeps it by default; an
idle server holds no jobs and so passes the check, which does not replace stopping it. A queue
kept in another database (QUEUE_MONGODB_DBNAME) is not checked. A server left running keeps
writing the old width. The sweep catches what it wrote before the sweep reached it, but not what
it writes after, nor what a process not restarted after the flag change writes; `verify` reports
both. Its answers are not reliable meanwhile: a lookup of a value with a leading zero reads
both spellings in two index scans, and misses the holders rewritten between
them (on a production copy, 438 of 39,251 holders of one value during `pad`). Storage reads the
flag once per process, so restart them afterwards.

Two derived indexes are keyed on the stored spelling and would silently disagree with the
rewritten functions: the PicHash count index (`pichash_counts`, MINHASH_PICHASH_MAX_MATCHES),
whose lookups would miss every count and drop every PicHash match, and the inverted
picblockhash index (`picblockhashes`, getUniqueBlocks), whose lookups would miss every block
and report blocks as unique that are not. `pad` and `unpad` mark both incomplete and drop them.
Both readers then fall back to the functions collection, correct but slow (and they warn),
until rebuildPicHashCountIndex and rebuildPicBlockHashIndex (GET /rebuild_picblockhash_index)
have run again; `verify` reports an index that is marked complete but holds the other width.

It connects the way MCRIT does, with the credentials and flags it is configured with
(STORAGE_MONGODB_USERNAME, _PASSWORD, _FLAGS). --uri takes a complete MongoDB URI instead; the
database is then --db, else the one the URI names, else the configured one.

Usage:
    python -m mcrit.migrations.migrate_pichash_padding --mode pad
    python -m mcrit.migrations.migrate_pichash_padding --mode verify
    python -m mcrit.migrations.migrate_pichash_padding --mode unpad
"""

import argparse
import json
import sys
import time
from datetime import UTC, datetime
from typing import Any, Dict, List, Optional

from pymongo import ASCENDING, MongoClient, UpdateOne

from mcrit.config.McritConfig import McritConfig
from mcrit.libs.mongoqueue import MongoQueue
from mcrit.storage.MongoDbStorage import PICHASH_HEX_DIGITS, PICHASH_MAX_VALUE, MongoDbStorage, encode_pichash_value

STATE_COLLECTION = "pichash_padding_state"
PICHASH_COUNT_COLLECTION = MongoDbStorage._PICHASH_COUNT_COLLECTION
PICHASH_COUNT_SETTING = MongoDbStorage._PICHASH_COUNT_SETTING
PICBLOCKHASH_INDEX_COLLECTION = MongoDbStorage._PICBLOCKHASH_INDEX_COLLECTION
PICBLOCKHASH_INDEX_SETTING = MongoDbStorage._PICBLOCKHASH_INDEX_SETTING
# the derived indexes keyed on the stored spelling: (collection, key field, completeness flag)
DERIVED_INDEXES = (
    (PICHASH_COUNT_COLLECTION, "_pichash", PICHASH_COUNT_SETTING),
    (PICBLOCKHASH_INDEX_COLLECTION, "_id", PICBLOCKHASH_INDEX_SETTING),
)
COLLECTIONS = ("functions", "query_functions")
PROJECTION = {"function_id": 1, "_pichash": 1, "_picblockhashes.hash": 1, "_id": 0}


def log(message):
    print("%s %s" % (datetime.now(UTC).strftime("%H:%M:%S"), message), flush=True)


def unpadded_query(prefix: str = "", field: str = "_pichash") -> Dict[str, Any]:
    """Values of fewer than 16 digits; anchored, so the index on the field serves it."""
    return {prefix + field: {"$regex": "^0x[0-9a-f]{1,%d}$" % (PICHASH_HEX_DIGITS - 1)}}


def leading_zero_query(field: str) -> Dict[str, Any]:
    """Padded values with a leading zero, the ones `hex()` never writes."""
    return {field: {"$regex": "^0x0[0-9a-f]{%d}$" % (PICHASH_HEX_DIGITS - 1)}}


def unpadded_block_query() -> Dict[str, Any]:
    return {"_picblockhashes.hash": {"$regex": "^0x[0-9a-f]{1,%d}$" % (PICHASH_HEX_DIGITS - 1)}}


def padded_query() -> Dict[str, Any]:
    return {"_pichash": {"$regex": "^0x[0-9a-f]{%d}$" % PICHASH_HEX_DIGITS}}


def padded_block_query() -> Dict[str, Any]:
    return {"_picblockhashes.hash": {"$regex": "^0x[0-9a-f]{%d}$" % PICHASH_HEX_DIGITS}}


# what either width spells: a value of 0..PICHASH_MAX_VALUE in 1 to 16 hex digits
SPELLABLE_PATTERN = "^0x[0-9a-f]{1,%d}$" % PICHASH_HEX_DIGITS


def unspellable_query() -> Dict[str, Any]:
    """Pichashes no width spells: negative ("-0x5"), 2**64 or more, or not a hex string at all."""
    return {"_pichash": {"$ne": None, "$not": {"$regex": SPELLABLE_PATTERN}}}


def unspellable_block_query() -> Dict[str, Any]:
    return {"_picblockhashes": {"$elemMatch": {"hash": {"$not": {"$regex": SPELLABLE_PATTERN}}}}}


def respell(stored: Any, padded: bool) -> Any:
    """A stored value in the requested width; one no width spells is left as it is, for verify to report.

    Submissions and imports could store a pichash unchecked, so an instance can hold "-0x5"
    (hex() of -5), which the padded format would turn into the undecodable "0x-000000000000005".
    """
    if not isinstance(stored, str):
        return stored
    try:
        value = int(stored, 16)
    except ValueError:
        return stored
    if not 0 <= value <= PICHASH_MAX_VALUE:
        return stored
    return encode_pichash_value(value, padded)


def rewrite(document: Dict[str, Any], padded: bool) -> Optional[UpdateOne]:
    """The update that brings one document to the requested width, or None if it is there."""
    update: Dict[str, Any] = {}
    # each value written only where the document still holds the one read: a write that came
    # in between, by a server left running, is not overwritten with the old value respelled
    condition: Dict[str, Any] = {"function_id": document["function_id"]}
    pichash = document.get("_pichash")
    if isinstance(pichash, str):
        wanted = respell(pichash, padded)
        if wanted != pichash:
            update["_pichash"] = wanted
            condition["_pichash"] = pichash
    block_entries = document.get("_picblockhashes")
    if block_entries:
        wanted_hashes = [respell(entry.get("hash"), padded) for entry in block_entries]
        if wanted_hashes != [entry.get("hash") for entry in block_entries]:
            # positional per-element $set keeps offset/length untouched and the array order stable
            for position, wanted in enumerate(wanted_hashes):
                if wanted != block_entries[position].get("hash"):
                    update["_picblockhashes.%d.hash" % position] = wanted
                    condition["_picblockhashes.%d.hash" % position] = block_entries[position].get("hash")
    if not update:
        return None
    return UpdateOne(condition, {"$set": update})


def get_state(db, key):
    return db[STATE_COLLECTION].find_one({"_id": key}) or {"_id": key, "last_function_id": None, "seen": 0, "rewritten": 0, "started_at": None}


def put_state(db, state):
    db[STATE_COLLECTION].replace_one({"_id": state["_id"]}, state, upsert=True)


def keyset_pass(db, collection_name: str, padded: bool, batch_size: int, last_function_id=None, on_batch=None, before_write=None) -> Dict[str, int]:
    """Read the collection in function_id order from after <last_function_id>, rewriting each batch.

    function_id order follows its index, so the pass reads the collection front to back instead of
    fetching documents in hash order, as a regex on the multikey hash index would. It never stops
    early: a batch with nothing to rewrite is followed by the next one.
    """
    seen = rewritten = 0
    while True:
        query = {} if last_function_id is None else {"function_id": {"$gt": last_function_id}}
        documents = list(db[collection_name].find(query, PROJECTION).sort("function_id", ASCENDING).limit(batch_size))
        if not documents:
            break
        updates = [update for update in (rewrite(document, padded) for document in documents) if update is not None]
        num_rewritten = 0
        if updates:
            if before_write is not None:
                before_write()
            num_rewritten = db[collection_name].bulk_write(updates, ordered=False).modified_count
        last_function_id = documents[-1]["function_id"]
        seen += len(documents)
        rewritten += num_rewritten
        if on_batch is not None:
            on_batch(last_function_id, len(documents), num_rewritten)
    return {"seen": seen, "rewritten": rewritten}


def walk(db, collection_name: str, padded: bool, batch_size: int, sweep: bool = True, before_write=None) -> Dict[str, Any]:
    mode = "pad" if padded else "unpad"
    state = get_state(db, "%s:%s" % (mode, collection_name))
    if state["started_at"] is None:
        state["started_at"] = datetime.now(UTC).isoformat()
    started = time.perf_counter()
    log("%s %s from function_id > %s" % (mode, collection_name, state["last_function_id"]))

    def record(last_function_id, num_seen, num_rewritten):
        state.update({"last_function_id": last_function_id, "seen": state["seen"] + num_seen, "rewritten": state["rewritten"] + num_rewritten})
        put_state(db, state)
        if state["seen"] % (batch_size * 10) == 0:
            elapsed = time.perf_counter() - started
            log("  %d seen, %d rewritten, %.0f docs/s" % (state["seen"], state["rewritten"], state["seen"] / max(elapsed, 1e-9)))

    keyset_pass(db, collection_name, padded, batch_size, state["last_function_id"], on_batch=record, before_write=before_write)
    # documents the first pass did not see: written below its cursor by a server that was still
    # running, or left by an interrupted earlier run. A second pass from the start finds them in
    # the same order, rather than a regex on the stored values, which MongoDB applies to every
    # fetched document of the hash index.
    swept = 0
    if sweep:
        log("sweeping %s from the start" % collection_name)
        swept_so_far = {"seen": 0, "rewritten": 0}

        def report_sweep(last_function_id, num_seen, num_rewritten):
            swept_so_far["seen"] += num_seen
            swept_so_far["rewritten"] += num_rewritten
            if swept_so_far["seen"] % (batch_size * 10) == 0:
                elapsed = time.perf_counter() - started
                log("  swept %d, %d rewritten, %.0f s" % (swept_so_far["seen"], swept_so_far["rewritten"], elapsed))

        swept = keyset_pass(db, collection_name, padded, batch_size, before_write=before_write, on_batch=report_sweep)["rewritten"]
    state["finished_at"] = datetime.now(UTC).isoformat()
    put_state(db, state)
    elapsed = time.perf_counter() - started
    log("done %s: %d seen, %d rewritten, %d swept, %.1f s" % (collection_name, state["seen"], state["rewritten"], swept, elapsed))
    return {"seen": state["seen"], "rewritten": state["rewritten"], "swept": swept, "seconds": elapsed}


def invalidate_derived_indexes(db) -> None:
    """Mark the indexes keyed on the stored spelling incomplete, then drop them.

    The walk has just changed that spelling. Left as they are, pichash_counts would miss every
    count, so the cutoff would drop every PicHash match, and the picblockhash index would miss
    every block, so getUniqueBlocks would report shared blocks as unique. Marked incomplete, both
    readers fall back to the functions collection and the write paths stop maintaining them. The
    flag goes first, so that no reader trusts an index that is half gone.
    """
    for collection_name, _, setting in DERIVED_INDEXES:
        db.settings.update_one({}, {"$set": {setting: False}}, upsert=True)
        db[collection_name].drop()
    log("pichash_counts and picblockhashes dropped; run rebuildPicHashCountIndex() and rebuildPicBlockHashIndex() to restore the fast paths")


def set_flag(db, padded: bool, invalidate: bool = True) -> None:
    if invalidate:
        invalidate_derived_indexes(db)
    db.settings.update_one({}, {"$set": {"pichash_padded": padded}}, upsert=True)
    # clear the walk state so a later run of the other mode starts from the top
    db[STATE_COLLECTION].delete_many({})
    log("settings.pichash_padded = %s" % padded)


def _matches(value: Any, pattern: str) -> Dict[str, Any]:
    """An aggregation expression: <value> is a string matching <pattern>. $regexMatch refuses other types."""
    return {"$cond": [{"$eq": [{"$type": value}, "string"]}, {"$regexMatch": {"input": value, "regex": pattern}}, False]}


def _any_block(pattern: str, negate: bool = False) -> Dict[str, Any]:
    """An aggregation expression: some block hash of the document matches <pattern>, or with <negate>, does not."""
    matches = _matches("$$block.hash", pattern)
    return {
        "$anyElementTrue": [
            {
                "$map": {
                    "input": {"$cond": [{"$isArray": "$_picblockhashes"}, "$_picblockhashes", []]},
                    "as": "block",
                    "in": {"$not": [matches]} if negate else matches,
                }
            }
        ]
    }


def count_spellings(db, collection_name: str) -> Dict[str, int]:
    """What verify counts, in one pass over the collection instead of one scan per count."""
    unpadded = "^0x[0-9a-f]{1,%d}$" % (PICHASH_HEX_DIGITS - 1)
    padded = "^0x[0-9a-f]{%d}$" % PICHASH_HEX_DIGITS
    leading_zero = "^0x0[0-9a-f]{%d}$" % (PICHASH_HEX_DIGITS - 1)
    flags = {
        "unpadded_pichashes": _matches("$_pichash", unpadded),
        "padded_pichashes": _matches("$_pichash", padded),
        "documents_with_unpadded_blockhashes": _any_block(unpadded),
        "documents_with_padded_blockhashes": _any_block(padded),
        # padded with a leading zero: `hex()` never writes these, so under a cleared flag they are
        # the padded values a reader of the old width misses
        "leading_zero_pichashes": _matches("$_pichash", leading_zero),
        "documents_with_leading_zero_blockhashes": _any_block(leading_zero),
        # a stored value that is not null and that no width spells: "-0x5", 2**64 or more, not a string
        "unspellable_pichashes": {"$and": [{"$not": [{"$in": [{"$type": "$_pichash"}, ["missing", "null"]]}]}, {"$not": [_matches("$_pichash", SPELLABLE_PATTERN)]}]},
        "documents_with_unspellable_blockhashes": _any_block(SPELLABLE_PATTERN, negate=True),
    }
    pipeline = [
        {"$project": {"_id": 0, **{name: {"$cond": [expression, 1, 0]} for name, expression in flags.items()}}},
        {"$group": {"_id": None, "documents": {"$sum": 1}, **{name: {"$sum": "$" + name} for name in flags}}},
    ]
    result = next(db[collection_name].aggregate(pipeline, allowDiskUse=True), None) or {}
    return {name: int(result.get(name, 0)) for name in ["documents", *flags]}


def verify(db) -> Dict[str, Any]:
    settings = db.settings.find_one({}, {"pichash_padded": 1, "_id": 0}) or {}
    flag = bool(settings.get("pichash_padded", False))
    report: Dict[str, Any] = {"pichash_padded": flag, "collections": {}, "problems": []}
    for collection_name in COLLECTIONS:
        counts = count_spellings(db, collection_name)
        report["collections"][collection_name] = counts
        # a 16-digit value without a leading zero is legitimate under either encoding (most 64
        # bit pichashes have none); an unpadded one is wrong while the flag is set, and one with
        # a leading zero, which `hex()` never writes, while it is unset
        if flag and (counts["unpadded_pichashes"] or counts["documents_with_unpadded_blockhashes"]):
            report["problems"].append("%s: flag says padded but unpadded values remain; re-run --mode pad" % collection_name)
        if not flag and (counts["leading_zero_pichashes"] or counts["documents_with_leading_zero_blockhashes"]):
            report["problems"].append("%s: flag says unpadded but padded values with a leading zero remain; re-run --mode unpad" % collection_name)
        # neither mode rewrites these: under either flag they sort out of place, and some of them
        # no reader decodes
        if counts["unspellable_pichashes"] or counts["documents_with_unspellable_blockhashes"]:
            report["problems"].append("%s: values outside 0..0x%x that no width spells were left as stored; delete the samples holding them" % (collection_name, PICHASH_MAX_VALUE))
    # A derived index is only read while it is marked complete, and then its keys have to be
    # spelled like the functions it was built from. Here a leading-zero value tells the widths
    # apart in both directions, since `hex()` never writes one.
    report["derived_indexes"] = {}
    for collection_name, field, setting in DERIVED_INDEXES:
        complete = bool((db.settings.find_one({}, {setting: 1, "_id": 0}) or {}).get(setting, False))
        wrong_width = unpadded_query(field=field) if flag else leading_zero_query(field)
        num_wrong_width = db[collection_name].count_documents(wrong_width)
        report["derived_indexes"][collection_name] = {"complete": complete, "keys_of_the_other_width": num_wrong_width}
        if complete and num_wrong_width:
            report["problems"].append("%s: marked complete but keyed on the other width; rebuild it" % collection_name)
    return report


def run(db, mode: str, batch_size: int = 2000, sweep: bool = True, verify_after: bool = True) -> Dict[str, Any]:
    result: Dict[str, Any] = {"mode": mode, "utc": datetime.now(UTC).isoformat()}
    if mode == "verify":
        result.update(verify(db))
        return result
    padded = mode == "pad"
    flag_before = bool((db.settings.find_one({}) or {}).get("pichash_padded", False))
    invalidated = []

    def invalidate_once():
        # before the first write rather than after the walk: a run that is interrupted would leave
        # the indexes keyed on a spelling the functions no longer all hold, and a sample deleted
        # meanwhile would not be taken out of them
        if not invalidated:
            invalidate_derived_indexes(db)
            invalidated.append(True)

    for collection_name in COLLECTIONS:
        result[collection_name] = walk(db, collection_name, padded, batch_size, sweep=sweep, before_write=invalidate_once)
    # a re-run that found nothing to rewrite (the counts carry over from an interrupted run, so
    # that one still counts) leaves the spelling, and the indexes built on it, as they were
    changed = flag_before != padded or any(result[name]["rewritten"] + result[name]["swept"] for name in COLLECTIONS)
    set_flag(db, padded, invalidate=changed and not invalidated)
    if verify_after:
        result.update(verify(db))
    return result


def count_active_jobs(db, queue_collection_name: str) -> int:
    """How many jobs the queue holds as queued or in progress, by the queue's own state queries."""
    states = MongoQueue._STATE_QUERIES
    return db[queue_collection_name].count_documents({"$or": [states["queued"], states["in_progress"]]})


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["pad", "verify", "unpad"], required=True)
    config = McritConfig()
    storage_config = config.STORAGE_CONFIG
    parser.add_argument("--host", default=storage_config.STORAGE_SERVER)
    # a string, as in the config: an empty port is how a host list is configured
    parser.add_argument("--port", default=storage_config.STORAGE_PORT)
    parser.add_argument("--db", default=None, help="database to migrate; defaults to the one --uri names, else the configured one")
    parser.add_argument("--uri", default=None, help="complete MongoDB URI; replaces host, port and the configured credentials and flags")
    parser.add_argument("--batch", type=int, default=2000)
    parser.add_argument("--out", default=None)
    parser.add_argument("--force", action="store_true", help="pad or unpad even while the job queue holds queued or in-progress jobs")
    parser.add_argument("--no-sweep", action="store_true", help="skip the second walk; only when no server or worker could have written meanwhile")
    parser.add_argument("--no-verify", action="store_true", help="skip the verify that pad and unpad end with")
    args = parser.parse_args(argv)

    # the URI MongoDbStorage itself connects with (STORAGE_MONGODB_* credentials and flags), so a
    # secured deployment needs nothing beyond its mcrit configuration
    configured_db = storage_config.STORAGE_MONGODB_DBNAME
    if args.uri:
        client = MongoClient(args.uri, connect=True)
        db = client[args.db] if args.db else client.get_default_database(default=configured_db)
    else:
        db_name = args.db or configured_db
        uri = MongoDbStorage.buildMongoUri(
            args.host, args.port, db_name, storage_config.STORAGE_MONGODB_USERNAME, storage_config.STORAGE_MONGODB_PASSWORD, storage_config.STORAGE_MONGODB_FLAGS
        )
        db = MongoClient(uri, connect=True)[db_name]
    # the database name only: the URI can carry a password
    log("database %s" % db.name)
    if args.mode != "verify":
        # a running MCRIT keeps writing the old width behind the walk; its jobs are the visible sign of one
        queue_collection_name = config.QUEUE_CONFIG.QUEUE_MONGODB_COLLECTION_NAME
        num_active_jobs = count_active_jobs(db, queue_collection_name)
        if num_active_jobs and not args.force:
            log("%s.%s holds %d queued or in-progress jobs; stop the server and workers first, or pass --force" % (db.name, queue_collection_name, num_active_jobs))
            return 1
        log("%s.%s: %d queued or in-progress jobs" % (db.name, queue_collection_name, num_active_jobs))
    result = run(db, args.mode, args.batch, sweep=not args.no_sweep, verify_after=not args.no_verify)
    print(json.dumps(result, indent=2, default=str))
    if args.out:
        with open(args.out, "w") as handle:
            json.dump(result, handle, indent=2, default=str)
    return 1 if result.get("problems") else 0


if __name__ == "__main__":
    sys.exit(main())
