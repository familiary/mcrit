# MCRIT Migration Guide for v1.18.0

v1.18.0 changes how two values are stored in MongoDB, and nothing else:

- **Pichashes and picblockhashes are stored zero-padded to 16 hex digits** (#181), so that their
  string order is their numeric order. That is what lets the MongoDB backend answer range conditions
  on `pichash` and sort and page function searches by it.
- **Minhashes are stored as BSON binary instead of hex text** (#256), half the bytes per signature.

Matching results are unchanged. On a copy of a production corpus (8,699 samples, 11.76M functions)
the migrated database gave the same report digests as v1.17.0 for 24 of 24 samples, and the same
answers for every probe whose result was not meant to change.

**v1.18.0 serves an unmigrated database correctly.** It reads both pichash widths and both minhash
forms, so deploying the code and running the migrations are separate steps. Until `pad` has run, the
backend keeps refusing range conditions and sorting on `pichash`, as v1.17.0 does.

**Going back is the expensive direction.** An MCRIT older than v1.18.0 cannot read a binary minhash
and misses padded pichashes that start with a zero, so a code-only rollback after migrating does not
work. Read [Rolling back](#rolling-back) before you start, and take a snapshot.

## Before you start

- **Snapshot the database.** Stop MongoDB and copy its data directory, or take a `mongodump`.
  Restoring a snapshot is faster than the rehearsed rollback (about 50 minutes of migrations on the
  corpus above).
- **Disk:** the migrations rewrite documents in place. On the corpus above the data directory grew
  by about 3 GB over the whole cycle, mostly indexes. The new `(_pichash, function_id)` index is
  about 300 MB once padded. MongoDB keeps the space freed inside a collection, so the data directory
  does not shrink afterwards.
- **The job queue must be idle.** `pad`, `unpad` and `revert` refuse to start while the queue
  collection in the migrated database holds queued or in-progress jobs, unless `--force` is given.
  A job that an older release charged below zero attempts counted as queued forever, which blocked
  this check. v1.18.0 counts it as failed (#334), so it no longer blocks. The check reads the queue
  in the database being migrated; a queue kept elsewhere through `QUEUE_MONGODB_DBNAME` is not
  checked, so make sure it is idle yourself.
- **Every server and worker process reads the pichash flag once, at startup.** Stop them all for
  `pad` and `unpad`, and start them again afterwards.

All commands below connect the way MCRIT does: host, port, database, `STORAGE_MONGODB_USERNAME`,
`_PASSWORD` and `_FLAGS` come from MCRIT's storage config. `--uri` takes a complete MongoDB URI
instead, and `--db` names the database.

## Migrating

The timings are from the corpus above, with mongod capped at 1.5 CPUs and a 2 GB cache.

1. **Deploy v1.18.0 and start the server first, then the workers.** The first start builds the
   `(_pichash, function_id)` index (85 s), and every process waits for it.
2. **Convert the minhashes, online.** The server stays up and its answers stay correct throughout.

   ```bash
   python -m mcrit.migrations.migrate_minhash_binary --mode count    # how many are still hex
   python -m mcrit.migrations.migrate_minhash_binary --mode binary   # 18 min
   ```

3. **Pad the pichashes, with the server and all workers stopped.** This is the downtime.

   ```bash
   python -m mcrit.migrations.migrate_pichash_padding --mode pad --no-verify   # 27 min
   ```

   `pad` rewrites the values in `function_id` order, then reads the collection once more for values
   written behind it (the sweep, `--no-sweep` skips it), sets the `pichash_padded` settings flag and,
   without `--no-verify`, ends with `verify` (another 4 to 5 minutes). It drops the two indexes keyed
   on the stored spelling, `picblockhashes` and `pichash_counts`, and marks them incomplete. Wait for
   the flag to be set and an exit code of 0. An interrupted `pad` continues where it stopped when you
   run it again.
4. **Start the server and the workers.** The downtime ends here: about 30 minutes on the corpus above.
5. **Rebuild the picblockhash index, online.**

   ```bash
   curl http://<mcrit-server>:8000/rebuild_picblockhash_index   # or McritClient.rebuildPicBlockHashIndex()
   ```

   This queues a job that took 5.3 minutes. Until it finishes, unique-blocks and YARA requests read
   the functions collection instead: the results are the same, but one request took 205 s instead of
   0.6 s. If you use `MINHASH_PICHASH_MAX_MATCHES`, also run `MongoDbStorage.rebuildPicHashCountIndex()`
   from Python (4.5 minutes); there is no route for it yet.

## Verifying

```bash
python -m mcrit.migrations.migrate_pichash_padding --mode verify   # read-only, 5 min, safe with the server up
python -m mcrit.migrations.migrate_minhash_binary --mode count     # expect 0 hex
```

`verify` checks the stored widths against the flag in both directions and exits 1 on a problem.
Expect `"problems": []`, and zero `unpadded_*` and `unspellable_*` counts. `unspellable_*` counts
values outside 0..2^64-1 that an older release stored unchecked: neither mode rewrites them, and
they stay reported until their sample is deleted.

Then check `/status`: `pichash_padded` is true. As a smoke test, page a function search sorted by
pichash forward and back, and request unique blocks for one sample: it should answer in under a
second once the index rebuild has finished.

## What changes for users

- Unique-block results and the YARA rules built from them name blocks by the stored hex, so on a
  padded instance those names are 16 digits wide.
- A substring search on `pichash` matches the padded spelling: `pichash:?0x4d2` no longer finds
  `0x00000000000004d2`. Exact searches are unaffected.
- Exports and the REST API still carry minhashes as hex.
- Scripts that read `functions.minhash` directly from MongoDB get `bytes` after the migration (and
  for functions hashed after the upgrade).

## Rolling back

Rehearsed on the same corpus, with a result identical to the snapshot taken before migrating:

1. Stop the server and all workers.
2. `python -m mcrit.migrations.migrate_minhash_binary --mode revert` (18 min).
3. `python -m mcrit.migrations.migrate_pichash_padding --mode unpad` (31 min). Run `verify`
   afterwards: it names any padded value with a leading zero that a v1.18.0 process wrote after the
   sweep, which v1.17.0 would miss. Re-run `unpad` until it reports no problems.
4. Deploy v1.17.0 and start it.
5. Rebuild the picblockhash index as in step 5 above (5.5 min).

That is about 55 minutes of downtime; restoring the snapshot is usually faster. The leftovers do not
affect v1.17.0: the `(_pichash, function_id)` index, a `pichash_padded: false` settings key, and
indexes that keep their padded-era size.

Do not run v1.17.0 or older on a partly migrated database. With binary minhashes it fails on the
first function it loads. With padded pichashes it runs, but answers `isPicHash`, the PicHash and
PicBlockHash match lookups and `pichash:` searches wrongly for the values that start with a zero
(about 6% on the corpus above), and the functions it writes are unpadded under a padded flag.
