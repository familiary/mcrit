# Tuning an MCRIT deployment

> **Canonical copy:** `docs/TUNING.md` in the [mcrit](https://github.com/danielplohmann/mcrit)
> repository, which is where the config classes whose defaults this document describes live. The
> copy in [docker-mcrit](https://github.com/danielplohmann/docker-mcrit) is a verbatim mirror:
> edit mcrit's, then copy the file over, and never the other way round. A change to a default in
> `MinHashConfig` or `StorageConfig` should update this document in the same commit.

These recommendations come from a benchmarking campaign against a real Malpedia corpus
(11,697,468 functions / 8,483 samples / 2,175 families, 20 bands `{4:20}`, threshold 50) on an
8-core / 32 GiB host with mongod 5.0. Roughly 200 full matching jobs were measured across 81
distinct samples, spanning 50 to 5,482 functions and both `BAND_MATCHES_REQUIRED` regimes.
Every configuration change was verified result-preserving by comparing a SHA-256 digest of the
complete match report, so the settings below trade speed and memory only — never matches.

Two findings drive the sizing. First, **matching memory scales with how much a sample pulls
out of the corpus, not with how large the sample is**: peak RSS correlates 0.98 with bytes
fetched from MongoDB and only 0.62 with the sample's function count, so a 2,100-function
sample can cost more RAM than a 5,500-function one. Second, **matching is bound by MongoDB
read latency, not by CPU**: the hot query returns a 186-byte projection out of 4,188-byte
documents, so it spends its time waiting rather than computing. Spare cores are therefore worth
much more on I/O concurrency than on additional matching processes, and RAM is best spent on
mongod's cache and on retaining fetched signatures between batches.

## Recommended settings

Values are **per concurrent matching job** — multiply the worker budget if you run several.

| host | mongod WiredTiger cache | `MINHASH_MATCHING_FUNCTION_BATCH_SIZE` | `STORAGE_MATCHING_CACHE_MAX_BYTES` | `STORAGE_CACHE_FETCH_THREADS` | expected worker peak |
|---|---|---|---|---|---|
| 8 GiB / 2 cores | 3 GiB | 200 | 300 MiB (~1.0 M functions) | 2 | ~1.5–2 GiB |
| 16 GiB / 4 cores | 6 GiB | 500 | 640 MiB (~2.1 M functions) | 4 | ~2–3 GiB |
| 32 GiB / 8 cores | 12–15 GiB | 1000 | 1.5 GiB (~5.0 M functions) | 8 | ~3–5 GiB |
| 64 GiB / 16 cores | 24 GiB | 1000–5000 | 1.5 GiB | 8 | ~5–8 GiB, room for 2–3 jobs |

`STORAGE_MATCHING_CACHE_MAX_BYTES` is set as a plain byte count (`536870912` for the 512 MiB
default). It and `STORAGE_CACHE_FETCH_THREADS` are only worth setting where the table differs
from the shipped default: as of MCRIT 1.6.1 the budget defaults to 512 MiB, and fetch threads
defaults to `min(4, cpu_count / 2)` — deliberately below the values above, which assume mongod
is not shared with another workload. Both resolved values are logged at startup.

Always keep `WiredTiger cache + Σ worker peaks + 2 GiB` inside physical RAM, and set a
`mem_limit` on the worker service in `docker-compose.yml` — an unlimited container leaves any
overcommit to the host OOM killer, which may choose mongod.

A container limit is shared by every job the worker runs. To bound each job instead, set
`QUEUE_SPAWNINGWORKER_CHILD_MAX_MEMORY` (bytes, `0` = off, the default) on a spawning worker. Once
a second it adds up the resident memory of each job process and everything that process started,
such as its hashing pool; a job over the limit is killed and is retried or marked failed like any
other failing job, while the worker and the jobs beside it carry on. It needs `/proc`, so Linux
only; elsewhere it is ignored with a warning. Resident memory counts shared pages once per
process, so a pool of forked workers reads higher than it costs - size it against a measured peak,
and keep it below the container limit so the job is the one stopped rather than the worker.
Measuring reads the parent of every process on the host from `/proc` once a second per running job,
which costs little on a worker host but adds up where thousands of processes run beside it.

A `spawningworker` kills a job process after `QUEUE_SPAWNINGWORKER_CHILDREN_TIMEOUT` seconds. A plain
`mcrit worker` stops a job after `QUEUE_WORKER_JOB_TIMEOUT` seconds (default 3600; `0` turns the limit
off), but only a job that reads the index and does not write it: matching (sample, vs, vs-group, cross, query)
and unique blocks. Jobs that write - binary submission and the minhash updates, which store minhashes
and then their band postings in separate steps that an interruption could split - and corpus
maintenance (`rebuild*`, `recalculate*`, `repair*`, `doDbCleanup`, deletions and modifications) are
not timed. A stopped job is retried like any failing job, up to `QUEUE_MAX_ATTEMPTS` (3) times, so one
oversized request can hold a worker for about three times the limit before it is marked failed.

A worker that runs jobs in its own process (`mcrit worker`, as opposed to `spawningworker`) keeps
what a job allocated in glibc's arenas after the job ends, so its resident size stays at its
largest job's peak. It hands the freed memory back to the operating system after every job
(`malloc_trim`, glibc only). Measured on a 7,244-sample corpus, a worker idle after sample matching
jobs held 1.0-2.3 GiB without that and 0.45-0.58 GiB with it, at 30-120 ms per job and identical
reports. `MALLOC_ARENA_MAX=2` in the worker's environment limits the arenas that fragmentation
builds up in during a job as well; a spawning worker's job process ends with its job, so only the
job's peak matters there.

These settings are strictly better and involve no trade-off. **As of MCRIT 1.6.1 they are the
defaults**, so on 1.6.1 or later there is nothing to set — they are listed here for what they
buy, and because the value is what you would restore to on 1.6.0:

| setting | value | effect |
|---|---|---|
| `STORAGE_CANDIDATE_ACCUMULATION` | `"numpy"` | 1.5–5.9x faster candidate retrieval, several hundred MB less peak memory |
| `MINHASH_MATCHING_VECTORIZED` | `True` | 27–29x faster scoring (59,500 → 1.59 M pairs/s) |
| `STORAGE_MATCHING_CACHE_PERSIST` | `True` | drops a 1.5–12.2x redundant per-batch cache rebuild |

`MINHASH_POOL_MATCHING` no longer needs setting either: with vectorised scoring the matching
phase runs single-process and ignores the flag, which also removes the run-to-run
non-determinism pooled matching caused. Indexing still honours `MINHASH_POOL_INDEXING`.

Notes on the individual knobs:

* **Batch size** trades memory for speed: `1000` is ~1.5x faster than `200` for ~1.5x the peak
  memory, while `10000` is no faster than `5000` and costs 2.4–3.7x the memory of `200`.
* **Pair budget** (`MINHASH_MATCHING_MAX_PAIRS`, default 50,000,000, new in 1.6.2) caps how many
  candidate pairs a batch accumulates before it is scored, at roughly ~250 B resident per pair.
  Candidate volume per query function spans five orders of magnitude, so a function count alone
  cannot bound the tail; the budget does, and at the default it only binds on runaway jobs. The
  batch size above stays an upper bound on query functions per batch, so both limits apply and
  lowering either one lowers peak memory. Lowering the budget buys memory with wall time - measured
  on a 53 M-pair sample: 10 M cost +68 % wall for -40 % peak, 2 M cost +203 % for -49 %, and most of
  that penalty is batches evicting each other from the MatchingCache when the budget sits far below
  the candidate union. Set it to `0` to restore fixed-size batches.
* **Cache ceiling** costs ~314 bytes per retained function. Size it above your largest sample's
  candidate set; when it binds it roughly halves the benefit. Since 1.6.1 evictions are logged,
  so a ceiling that binds is visible in the worker log rather than silent — entries needed by
  the batch being served are never evicted.
* **Fetch threads** overlap MongoDB read latency: 2.2x at 2 threads, 3.4x at 4, 6.8x at 8 on an
  isolated fetch. Where mongod is shared with other workloads, treat this as a politeness knob.
* **Band threads** (`STORAGE_BAND_THREADS`) do the same for the band collections: candidate
  generation looks up all bands of a query batch at once, and indexing writes their postings at
  once, instead of one band after another. Measured warm on 20 synthetic bands of 200,000
  documents, on a shared 4-core host: candidates for 1,000 query functions took 0.320 s serial and
  0.218 s at 4 threads, writing the postings of 4,000 functions 4.5 s and 2.1 s, with the same
  candidates, skip counts and band documents. It defaults to the same `min(4, cpu_count / 2)` as
  fetch threads, logged at startup; `1` restores the serial loop, and more threads than bands (20
  by default) buy nothing. Indexing holds the posting lists of that many bands in memory at once
  instead of one. Size the connection pool for both knobs: a job fetches and looks up bands in
  turn, never at once, so keep `concurrent jobs x max(STORAGE_CACHE_FETCH_THREADS,
  STORAGE_BAND_THREADS)` within pymongo's `maxPoolSize` (100 unless `STORAGE_MONGODB_FLAGS` sets it).
* **`BAND_MATCHES_REQUIRED` is not a tuning knob** — it changes results. Raising it from 2 to 3
  removed 62 % of the scoring work at a cost of 9.5 % of matches on the sample tested. Choose
  it for analysis quality, then tune around it.

## Two-stage matching: making 1-vs-N stop scaling with the corpus

Everything above lowers the *slope* of 1-vs-N cost. Two knobs change its *shape*, because every
stage of a 1-vs-N query - and the result set itself - otherwise grows with the corpus.

| knob | default | what it does |
|---|---|---|
| `MINHASH_MATCHING_SHORTLIST_SIZE` | `0` (off) | how many corpus samples the exact matching stage may look at. A cheap stage ranks candidate samples first; only the best N are matched exactly |
| `STORAGE_BAND_DF_CUTOFF` | `0` (off) | skip band hashes whose posting list is longer than this. A band hash held by much of the corpus is a stopword: expensive to read, uninformative about *which* samples match |
| `MINHASH_PICHASH_MAX_MATCHES` | `0` (off) | skip PicHashes held by more than this many corpus functions, in sample and query matching alike. Same argument for the exact-match path, which the shortlist does not bound: a hash covering a common library function returns one tuple per holder |

**Both default to off, so an upgrade changes nothing until you opt in.** Two indexes need one
build each before they take effect, and neither is read until a completeness flag vouches for
it — so the old behaviour holds until they exist:

```python
storage.rebuildFunctionRangeIndex()  # required for shortlisting
storage.rebuildBandDfIndex()  # makes the df cutoff skip from the index, not after it
```

Measured at 12,500 samples / ~10.2M functions: 145 s and 147 s respectively.

`MINHASH_MATCHING_SHORTLIST_SIZE` and `STORAGE_BAND_DF_CUTOFF` can also be chosen per request, as
the parameters `shortlist_size` and `band_df_cutoff` of the matching and query endpoints (and the
same keyword arguments of `McritClient`'s matching methods); the configured value is the default for
a request that names neither. Both change which matches a report holds - hunting for tail samples
wants the shortlist off, identifying a sample wants it on - so each job records the values it was
run with, and a result is only reused for a request with the same values. The same holds for the
older per-request options (`minhash_score`, `pichash_size`, `band_matches_required`): the server
fills in the configured value of every option a request leaves out, so changing any of these
defaults takes effect for the next request instead of being masked by results cached under the old
one. It is the server's configuration that supplies those defaults (it used to be each worker's), so
keep server and workers on the same configuration and upgrade them together. Upgrading to a version
with this (#217) computes each matching request once more, since earlier results were stored
without these values. Matching one sample against another, within a group (`sample_group_only`) or
across several (a cross compare) takes no shortlist: it is restricted to the samples it names
already, and a shortlist ranked over the corpus could only drop some of them; a `shortlist_size` sent
to one of them is refused with a 400. So is a request's `band_df_cutoff` above
`STORAGE_BAND_BUCKET_SIZE` (with band bucketing on), for the reason such a configured cutoff is
refused at startup.

Two presets name the combinations that matter, per request as `preset=` (and `preset` on
`McritClient`'s matching methods and on a `MinHashIndex` matching job):

| preset | sets | when |
|---|---|---|
| `hunt` | `band_matches_required=1`, `shortlist_size=0` | looking for every related sample, the tail included; the slowest |
| `identification` | `band_matches_required=1`, shortlist on | finding out what a sample is |

`identification` uses the configured `MINHASH_MATCHING_SHORTLIST_SIZE` if one is set, and 100 (the
size measured on #195) if not. A preset only fills in what the request leaves out:
`preset=identification&shortlist_size=25` runs with a shortlist of 25. Everything a preset does not
name keeps its configured value, `STORAGE_BAND_DF_CUTOFF` included; add `band_df_cutoff=0` to a hunt
that must not skip any posting list. The values come from the 48 runs measured on #217 (two queries,
`band_matches_required` crossed with the shortlist): turning the shortlist on never moved top-10 or
top-25 recall at any `band_matches_required`, while every value of 2 or more did - so both presets
use 1, below the default of 2 - and `identification` was the only non-baseline configuration that
held 1.000 on both queries, at about 3x the speed of `band_matches_required=1` without a shortlist.
Hunting wants exactly the tail a shortlist cuts off. A third, "fast", has no measured definition
yet, so there is none. The preset is expanded into knob values before the job is submitted, so a
preset request and the equivalent explicit one share one job; the report's `info.matching` shows the
values, not the preset's name. On a match restricted to the samples it names, a preset applies all
but the shortlist. An unknown preset is refused with a 400.

A shortlist needs the function range index to be complete. A database created empty on a version
that maintains it is; **one that already held samples is not until `rebuildFunctionRangeIndex` has
run once** (MCRIT only vouches for an index it built from the first sample), and it is incomplete
again while that rebuild runs. Until then a requested shortlist is not applied: the job matches
against the whole corpus and its report names the fallback under `info.matching.fallbacks`. Such a
result is kept apart from the shortlisted one, so a request made once the index is complete gets
the shortlisted result; only a request that attached to the job while it was still queued or
running receives the whole-corpus one, with the fallback named in its report.

`MINHASH_PICHASH_MAX_MATCHES` and `PICHASH_IMPLIES_MINHASH_MATCH` change reported matches as well but
remain deployment settings, and they are not part of a job's cache key: after changing either, a
repeated request is still served the result cached under the old value until it is asked for with
`force_recalculation`.

### Suggested starting point

```
MINHASH_MATCHING_SHORTLIST_SIZE = 100
STORAGE_BAND_DF_CUTOFF = 200
MINHASH_PICHASH_MAX_MATCHES = 0      # raise from 0 only once PicHash lookup shows up in timings
```

Measured on a fixed query set at 257 and 12,500 samples — a **48.6x** growth in corpus size,
warm cache, repeated runs:

| | 257 samples | 12,500 samples | growth |
|---|---|---|---|
| one-stage median | 0.429 s | 4.427 s | 10.32x (latency ~ corpus^0.60) |
| two-stage median | 0.645 s | 0.374 s | 0.58x |
| two-stage mean | 0.868 s | 0.835 s | 0.96x |
| two-stage max | 1.695 s | 1.810 s | 1.07x |

One-stage latency grows with the corpus; two-stage does not. Note the first row of the
two-stage column: **on a small corpus two-stage is slower**, because the ranking stage costs
something and there is nothing yet to save. It is worth enabling when queries have started to
hurt, not before.

### What it costs

Unlike everything else in this document, these two knobs are **not** result-preserving, so they
are quoted against the unrestricted result rather than a digest:

| corpus | top-10 sample recall | top-25 sample recall | surviving function matches with identical score |
|---|---|---|---|
| 257 | 1.000 | 1.000 | 1.000 |
| 10,000 | 1.000 | 1.000 | 0.9945 |
| 12,500 | 1.000 | 1.000 | 0.9936 |

Matching *within* a shortlisted sample is unchanged — same candidates, same scores. What a
shortlist can cost is a sample not being ranked into it: overall sample recall at 12,500 samples
is 0.67, because a query whose unrestricted answer names 5,930 matched samples gets 99. Raise
`MINHASH_MATCHING_SHORTLIST_SIZE` if you need more of the tail; cost grows with it roughly
linearly. PicHash matching is unaffected and stays exact, so exact matches are still reported
whether or not their sample made the shortlist.

Tuning the cutoff at 12,500 samples, shortlist held at 100: cutoff 1000 gives a 1.172 s median,
200 gives 0.374 s, 100 gives 0.332 s — all three at top-10 and top-25 recall of 1.000. 200 is
where the traversal stops scaling; below that there is little left to win.

### Watching what the cutoff skips as the corpus grows

`STORAGE_BAND_DF_CUTOFF` is a fixed number, and the posting lists it is compared against are not.
Vocabulary grows sublinearly with the corpus (Heaps' law, V(n) = 1412.8 · n^0.7247 as fitted by
`benchmarks/measure_growth.py`) while postings grow with the number of functions, so posting lists
lengthen and the same cutoff skips a growing share of the index. Every matching report counts what
the cutoff skipped of its own query (below); what it skips of the whole index is a job:

    curl http://localhost:8000/band_df_cutoff_coverage                      # the configured cutoff
    curl 'http://localhost:8000/band_df_cutoff_coverage?band_df_cutoff=500' # any other one

Both answer a job id (`McritClient.requestBandDfCutoffCoverage()` does the same); the report is the
job's result under `/jobs/<job_id>/result`, and the worker logs its headline at INFO. Per band and
in total it gives `band_hashes`, `postings` (the sum of their df), `band_hashes_over_cutoff`,
`postings_over_cutoff` and both fractions, plus `max_df`. `at_reference_cutoffs` repeats the totals
at 50, 100, 200, 500 and 1000 whatever cutoff was asked about, so two reports taken months apart
compare directly, and a cutoff of `0` (off, skipping nothing) still shows what one would skip. A
`band_df_cutoff` that is not an integer from 0 to 2^63 - 1 (the largest a BSON integer holds) is
refused with a 400.

Measured on the 7,244-sample corpus at a cutoff of 200: **46.4 % of all band postings (51.8 M of
111.8 M) sit in the 0.97 % of band hashes (83,235 of 8,538,312) whose df exceeds it.** A large
share is what the cutoff is for - stopword hashes are few and hold many postings - so the number
to watch is how `postings_over_cutoff_fraction` moves between runs at the same cutoff. A rising
share is the cutoff starting to bite; it is not a recall measurement, so when it moves, re-measure
recall against the uncapped result with `benchmarks/compare_quality.py` before changing the cutoff.

Each band is counted by one `$group` over the `(band_hash, df)` index alone, a covered scan that
never fetches a band document and keeps one running total per band, so its memory does not grow
with the number of band hashes and it needs no `allowDiskUse`. On that 7,244-sample corpus
(MongoDB 7.0) a single index-only `$group` of exactly this shape took 39.3 s for all 20 bands, about
1.1 to 2 s per band. Under `STORAGE_BAND_BUCKET_SIZE` only bucket 0 carries df, as the total across
the hash's buckets, so a spilled hash counts once with its whole posting-list length. On a database
whose df is not yet trusted - one that predates df, until `rebuild_band_df_index` has run - the
report comes back with `available: false` and says so, rather than counting df-less posting lists
as empty. The postings of a bucketed hash whose bucket 0 is missing carry no df: the report does
not count them, and with the cutoff on they are never served. `rebuild_band_df_index` repairs such
a hash by recreating its bucket 0 from the buckets that remain.

Per query, a matching report's `info.matching.candidate_generation` says what the cutoff and the
shortlist left out of that job:

| key | meaning |
|---|---|
| `band_lookups` | (query function, band) pairs looked up |
| `band_lookups_skipped` | of those, the ones whose band hash was over the cutoff |
| `postings_skipped` | band hits not fetched: the df of those hashes, summed per skipped lookup |
| `query_functions_with_skipped_bands` | query functions that lost at least one band |
| `query_functions_cut_off` | query functions the cutoff left with fewer unskipped bands than `band_matches_required`, where that is within the band count |
| `shortlist_voted_samples`, `shortlist_dropped_samples` | samples stage 1 ranked, and those it did not keep |
| `shortlist_dropped_candidates` | candidate functions outside the shortlist |
| `degraded` | `query_functions_cut_off` is above 0: recall is at risk |

A corpus function becomes a candidate by colliding with the query function on at least
`band_matches_required` bands (2 by default), so a query function with fewer bands left than that
cannot be found by the fuzzy path at all - only PicHash can still match it.
`query_functions_cut_off` counts those: the functions the cutoff made unfindable. It is a necessary
condition, not a sufficient one; a function left with enough bands may still not collide on them.
The shortlist keys are `null` when no shortlist ran, and the whole entry is `null` when
`band_matches_required` is 0. A shortlist dropping samples is what it is for, so it never sets
`degraded`. A degraded job logs one INFO line, `Candidate generation degraded: ...`.

Read the shares, and compare them for the same query over time: some code is common enough that
skipping its bands is right, but a rising `band_lookups_skipped / band_lookups`, or more query
functions cut off, is the cutoff starting to bite - re-measure recall then, as above. A repeated
request is answered from the cached job, counts included, so comparing over time needs
`force_recalculation`. That includes a result whose counts went unmeasured because the df index was
incomplete: its matches are the same as with the index, so it is cached like any other, and after
`rebuild_band_df_index` a request with `force_recalculation` counts it.

On MongoDB the cutoff is applied server-side and a skipped hash is never returned, so the lookup
cannot tell it from one the corpus lacks. The band lookup's aggregation therefore asks for the
skipped hashes as well, in a `$unionWith` answered from the `(band_hash, df)` index entries alone:
no skipped posting list is read and there is no extra round trip, but the lookup's index seeks are
repeated. With a cutoff of 0, the default, there is nothing to skip, no `$unionWith` is added and
the count costs practically nothing. With a cutoff, on a synthetic 20-band corpus (MongoDB 7.0,
1,000 query functions, 20,000 lookups, 990 of them skipped), the band lookup took 0.137 s at best
without the count and 0.172 s with it: a minimum difference of about +35 ms per 1,000 query
functions. That is within the run-to-run noise of the measurement: with the count switched off,
which runs the same lookup as before, the median came out 22 ms below the unchanged code's. What
share of a whole query it is was not measured. MemoryStorage counts for free.

`STORAGE_BAND_DF_COUNT_SKIPS` (default `True`) turns the count off: no `$unionWith`, the same
lookup as before (0.141 s on that corpus), and reports say `band_df_skips_measured: false` with
`band_df_skips_unmeasured_reason: "disabled"` and `null` skip counts. Without a trusted df (until
`rebuild_band_df_index` has run) the reason is `band_df_index_incomplete`. A storage class whose
candidate lookup does not take the count's argument (decided from its signature) is called without
it; the reason is then `storage_unsupported`, and `band_lookups` is `null` as well. An unmeasured
report is never `degraded`.

There is no dynamic pruning (WAND/MaxScore) behind the cutoff: it would need posting lists sorted
by function id, which the fill-order buckets of `STORAGE_BAND_BUCKET_SIZE` are not. Until that
changes, this report is how to tell whether the fixed cutoff still fits the corpus.

## Growing past ~270,000 samples: `STORAGE_BAND_BUCKET_SIZE`

Separate from latency, and a hard stop rather than a slowdown. A band posting list is a
`function_ids` array inside one document, and MongoDB caps a document at 16 MB. Measured by
pushing ids into one document until the write is refused, a document holds about **1.35 million
ids** while they fit in 32 bits and about **1.05 million** once they need BSON int64. On a
7,244-sample real corpus the longest posting list across all 20 bands held 36,183 ids, so
extrapolating it linearly puts the ceiling near **270,000 samples**. One function submitted over
and over reaches it far sooner: every copy adds a posting to the same hash in each band.

What happens there is not gradual: mongod refuses the `$push`, and the hash takes no further
postings. They are left out - with an entry in the `error` collection and a warning naming the
band and the hash - while the rest of the sample is indexed as before, so a function holding that
hash is no longer found through that band. **Adding machines does not help** - a document cannot
span shards, so this is not something sharding fixes.

    STORAGE_BAND_BUCKET_SIZE = 100000

splits a hash across `(band_hash, bucket)` documents once it would exceed that. `0` (the default)
keeps the single-document shape. Set it comfortably above `STORAGE_BAND_DF_CUTOFF`: the cutoff
selects hashes by the total `df` stored on bucket 0, and that stays exact only while an
under-cutoff posting list still fits in a single bucket. At the suggested values (100,000 against
a cutoff of 200) there is a 500x margin.

**Enabling it on an existing database requires a rebuild first:**

    curl http://localhost:8000/rebuild_band_df_index

Documents written before the knob was on have no `bucket` field, so the upsert filter
`{band_hash, bucket: 0}` will not match them - it would insert a second document for the hash and
split the posting list invisibly, which no error would report. The rebuild stamps `bucket: 0` and
is what makes them addressable. Run it after setting the knob and before the next ingest.
**Switching it back to `0` on a database that has spilled is not supported:** the single-document
code paths neither read nor maintain the buckets above 0, so deletions and lookups made that way
leave them out of step with bucket 0.

Matching results are unchanged with it on or off; the tests assert identical matches against a
corpus where the split is forced.

The corpus that hits this ceiling depends on more than sample count. Malpedia is curated and
deduplicated; a collection carrying many near-duplicate packed variants concentrates `df` faster
and would reach the cap sooner. `df` on bucket 0 is worth watching:

    db.band_0.find({}, {band_hash: 1, df: 1}).sort({df: -1}).limit(5)

## Rebuilding the PicHash counts on a large corpus: `STORAGE_REBUILD_PARTITION_SIZE`

This one is about an offline operation, not about query latency. All the indexes are maintained
incrementally on write; a full rebuild is what you run after a bulk import, a schema change, or
a repair. On a large corpus it is the operation that takes longest, and it is the one you are
running when something is already wrong.

    STORAGE_REBUILD_PARTITION_SIZE = 500000

`0` (the default) keeps the original rebuild: one server-side `$group` over every pichash, then
one upsert per distinct hash. A positive value switches to a partitioned scan that reads the
`_pichash` index in slices of that many keys, counts runs of equal keys as it goes, and writes
the counts as plain inserts in ascending key order.

**The result is identical, and checked rather than assumed.** The rebuild verifies the holders
it counted against an independent count of the functions carrying a pichash, and falls back to
the original implementation if they disagree. The test suite compares the full
`_pichash -> df` map produced by both implementations, entry for entry, at partition sizes small
enough that boundary cases actually occur.

Measured on corpora projected from a 7,244-sample real corpus, three repeats, medians:

| samples | distinct hashes | default (`0`) | at `500000` | speedup |
|---|---|---|---|---|
| 1,000 | 393,858 | 51.9 s | 10.8 s | 4.81x |
| 2,000 | 722,815 | 91.2 s | 20.8 s | 4.38x |
| 4,000 | 1,486,935 | 188.8 s | 43.6 s | 4.33x |
| 7,244 | 2,337,173 | 301.6 s | 73.1 s | 4.12x |

Where the time goes: at the largest size the original spends 32.6 s producing the counts and
269.0 s writing them, because upserts in the group's output order land at random positions in a
growing index (8,690/s against 38,765/s for ascending inserts). The partitioned scan also holds
its intermediate state in two local variables instead of a table with one entry per distinct
hash, which is what makes the rebuild's memory independent of the corpus - the original's
accumulator crosses MongoDB's 100 MB `$group` limit between 1,000 and 2,000 samples on this
corpus and spills to disk from there on (4 spills, 36.7 MB at 7,244 samples).

**What the measurement does not show.** It was taken on corpora reduced to the single field the
rebuild reads, so they fit in the WiredTiger cache where a full corpus of that size does not.
Both implementations measured *linear* there, against an earlier full-fidelity measurement of the
original rebuild that had it growing superlinearly (437.1 s at 7,244 samples against 211.9 s at
5,243). Treat the 4.1x as solid and the scaling behaviour as unsettled: on a corpus large enough
to leave cache, the gap is expected to be wider, not narrower, but that has not been measured.
The full accounting - the harness, the raw numbers and the write-up - is on the
`research/scaling-notes` branch under `docs/scaling/`.

Sizing the knob: 500,000 keys is roughly 40 MB of BSON in flight per partition, and few enough
partitions that the per-partition round trip is noise. Lower it if the rebuild shares a small
machine; raising it buys nothing once the round trip has stopped mattering.

## Caveats

* Constants are measured on one corpus and one host. The relationships generalise; the specific
  numbers are worth re-checking if your corpus differs substantially in size or in family
  composition.
* `STORAGE_CANDIDATE_ACCUMULATION`, `MINHASH_MATCHING_VECTORIZED`, `STORAGE_CACHE_FETCH_THREADS`
  and `STORAGE_MATCHING_CACHE_PERSIST` shipped opt-in (default off) in MCRIT 1.6.0 and are on by
  default from 1.6.1. `MINHASH_MATCHING_MAX_PAIRS` is 1.6.2 and later. `STORAGE_MATCHING_CACHE_MAX_BYTES` is 1.6.1 and later; on 1.6.0 size the
  cache with `STORAGE_MATCHING_CACHE_MAX_ENTRIES` instead, at ~314 B per entry. On 1.5.3 and
  earlier only the batch size, `BAND_MATCHES_REQUIRED` and the mongod cache size apply.
* All measurements used single-process matching; comparisons against a pooled configuration
  will differ.
* The two-stage numbers come from a different, smaller campaign than the rest of this document:
  257 real Malpedia samples grown to 12,500 with synthetic samples drawn from a process fitted
  to that corpus (functions-per-sample from its empirical distribution, signatures from a
  preferential-attachment urn calibrated to its measured Heaps exponent). They were measured on
  a 4-core / 16 GiB host with mongod 7.0. The shape of the result - one-stage grows with the
  corpus, two-stage does not - is the finding; the absolute seconds are host-specific.

## Expiring finished ingestion and maintenance jobs

| setting | default | effect |
|---|---|---|
| `QUEUE_TRANSIENT_JOB_RETENTION_SECONDS` | `0` | delete finished ingestion and maintenance jobs, with their GridFS result and file parameters, this many seconds after they finished; `0` keeps them |
| `QUEUE_CLEAN_INTERVAL` | `1200` | seconds each worker waits between queue cleanups, and so between expiry passes |

`QUEUE_TRANSIENT_JOB_RETENTION_SECONDS` controls automatic removal of finished ingestion and
maintenance jobs. It defaults to `0`, which disables job expiry; set it to `604800` to retain them
for seven days. Only the known transient methods (sample submission (`addBinarySample`), updates,
deletions, rebuilds, repairs and queue cleanup) expire. Matching, query, cross compare,
unique-block, `getBandDfCutoffCoverage` and unknown future methods are not expired by queue cleanup.
Query jobs may still be removed by `doDbCleanup` under `STORAGE_MONGODB_CLEANUP_TTL`. Failed and
terminated jobs remain for diagnosis. Queue cleanup runs at `QUEUE_CLEAN_INTERVAL` and removes each
expired job before its GridFS result and file parameters; `deleteOrphanedQueueFiles` can reclaim
files if cleanup is interrupted. A pass deletes at most 1,000 jobs, oldest first, so enabling this
on a large backlog drains it over several intervals instead of holding a worker. At the default
interval that is up to 3,000 jobs an hour per worker; every submitted report adds one
`updateMinHashesForSample` job, so an instance ingesting faster than that needs a shorter
`QUEUE_CLEAN_INTERVAL` (or more workers) for the backlog to shrink. A long-running worker also
cleans once when it starts; the single-job processes `spawningworker` launches do not. Jobs record
`finished_at` in the local time of the host that ran them, without a zone, so keep the retention
well above any clock or time zone offset between hosts. This setting does not limit the lifetime of
cached analysis results.

## Reclaiming space after the query cleanup

| setting | default | effect |
|---|---|---|
| `STORAGE_MONGODB_COMPACT_AFTER_CLEANUP` | `False` | run MongoDB's `compact` on `query_samples`, `query_functions`, `query_xcfg` and `query_smda_extras` after every `DbCleanup` job |

The cleanup job deletes expired query samples, their functions, disassembly and SMDA report
extras, and the orphans a broken deletion or an interrupted insert left behind; WiredTiger
keeps the freed pages inside the collection files and reuses them for later inserts, so disk
usage does not shrink on its own. `compact` returns that space to the file system. It needs
the `compact` privilege on the database (the default `readWrite` role does not carry it -
grant `dbAdmin` or a custom role). Since MongoDB 4.4 it no longer blocks reads and writes,
but it holds off index builds and drops on the collection it is working on, and it is
I/O-heavy for as long as it runs (seconds to minutes, depending on collection size). On a
replica set it runs on the member it is sent to only. Leave it off unless the query
collections are large and the instance's disk is tight; the cleanup report says how many
bytes each compaction returned.

The cleanup deletes query jobs too, and so their results in the job queue's GridFS
(`fs.files`, `fs.chunks`). Those are compacted as well when the queue keeps its data in the
storage database - the same server, port and `QUEUE_MONGODB_DBNAME` as `STORAGE_MONGODB_DBNAME`,
as by default - and left alone when it has a database of its own, which this cannot reach.

## Limiting the time a search may take

| setting | default | effect |
|---|---|---|
| `STORAGE_MONGODB_SEARCH_MAX_TIME_MS` | `30000` | time limit in milliseconds for the MongoDB scans behind `GET /search/{families,samples,functions}`; `0` = no limit |

A search that runs out of time is stopped on the MongoDB side and answered 400 with a message
to narrow the search term, instead of holding the database busy for as long as it takes. The
limit applies to each scan of one search separately: the lookup of the matching entries and,
for function names, the scan of the distinct names (if that one runs out, the search falls back
to matching the names in the database, as it does for a corpus with too many distinct names, and
the scan is not repeated for an hour). The lookups of a single id or sha256 are not limited. The
in-memory storage has no such limit.
Raise it (or set 0) if broad searches on a large corpus are cut off and you accept their cost.

## Keeping submitted binaries

| setting | default | effect |
|---|---|---|
| `STORAGE_KEEP_SUBMITTED_BINARIES` | `False` | store the raw bytes a sample was submitted with (`POST /samples/binary`) in the GridFS bucket `sample_binaries` |
| `STORAGE_SERVE_SUBMITTED_BINARIES` | `False` | hand the stored bytes out at `GET /samples/{sample_id}/binary`; while off, that route answers 403 |

Off, MCRIT keeps only the disassembly. On, every distinct binary costs its own size once in
MongoDB (GridFS chunks of 255 KiB; a 50 GB corpus of binaries is 50 GB more disk on the
database host). Binaries are stored once per content: the file is keyed by its sha256 and
lists in `metadata.sample_ids` the samples it belongs to. The bytes live as long as a sample
refers to them: `deleteSample` takes the sample off the file and deletes the file with the
last one, a resubmission of a known sample stores them if they were not kept before, and
reports submitted as SMDA JSON (`POST /samples`) never have any. Turn it on when analysts need
the original file back from MCRIT (re-disassembly with a newer smda, hand-off to other
tooling); leave it off when the binaries are kept elsewhere.

A process dying part way through - between deleting a sample and releasing its binary, or while
storing one - leaves a file no sample refers to, or a deleted sample's id on a file another
sample still uses, which then outlives that one too. `POST /delete_orphaned_sample_binaries`
(`McritClient.deleteOrphanedSampleBinaries`) schedules a job that deletes such files, takes the
stale ids off, and deletes chunks without a file document once they are an hour old;
`dry_run=true` or `dry_run=false` is required in the query string, and with `true` it only
counts them. It looks at `sample_binaries` alone; the job queue's GridFS has its own sweep,
`POST /delete_orphaned_queue_files`. Chunks younger than an hour without a file document are left
alone as a store still writing, their age read from the id the writing host stamped, so a writer
paused for over an hour, or one whose clock runs more than an hour behind the worker running the
job, could have chunks removed in mid-write - an assumption the queue's sweep makes as well.

Keeping and serving are separate switches because they are separate decisions. The stored
binaries are the submitted samples - on most instances, live malware - and serving them makes
the REST API a download point for it, for anyone who can reach it. Turn serving on only when
the API is not reachable by anyone who should not be able to download the samples; keeping
alone costs disk, not exposure, and leaves the bytes in the database for tooling that reads
them there.

Exports do not carry kept binaries: an instance filled by an import has none until its samples
are submitted again.
