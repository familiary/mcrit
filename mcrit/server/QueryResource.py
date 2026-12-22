import re

import falcon

from mcrit.index.MinHashIndex import MinHashIndex
from mcrit.server.utils import db_log_msg, get_username, jsonify, readMatchingParams, timing


class QueryResource:
    # per request of /query/pichashes/summary, which bounds its one aggregation
    MAX_PICHASHES = 1000

    def __init__(self, index: MinHashIndex):
        self.index = index
        self._query_option_best_only = False

    @timing
    def on_post_query_smda(self, req, resp):
        """Schedule a matching job for an SMDA report (JSON body) that is not stored; matching parameters as for ``/matches/sample/{sample_id}``. Answers the job id."""
        parameters = readMatchingParams(self.index, req, resp, "QueryResource.on_post_query_smda")
        if parameters is None:
            return
        if not req.content_length:
            resp.data = jsonify(
                {
                    "status": "failed",
                    "data": {"message": "POST request without body can't be processed."},
                }
            )
            resp.status = falcon.HTTP_400
            db_log_msg(self.index, req, "QueryResource.on_post_query_smda - failed - no POST body.")
            return
        smda_report = req.media
        summary = self.index.getMatchesForSmdaReport(smda_report, username=get_username(req), **parameters)
        resp.data = jsonify({"status": "successful", "data": summary})
        db_log_msg(self.index, req, "QueryResource.on_post_query_smda - success.")

    @timing
    def on_post_query_binary(self, req, resp):
        """Schedule disassembly and matching of an unmapped binary (request body); matching parameters as for ``/matches/sample/{sample_id}``. Answers the job id."""
        parameters = readMatchingParams(self.index, req, resp, "QueryResource.on_post_query_binary")
        if parameters is None:
            return
        if not req.content_length:
            resp.data = jsonify(
                {
                    "status": "failed",
                    "data": {"message": "POST request without body can't be processed."},
                }
            )
            resp.status = falcon.HTTP_400
            db_log_msg(self.index, req, "QueryResource.on_post_query_binary - failed - no POST body.")
            return
        binary = req.stream.read()
        summary = self.index.getMatchesForUnmappedBinary(binary, username=get_username(req), **parameters)
        resp.data = jsonify({"status": "successful", "data": summary})
        db_log_msg(self.index, req, "QueryResource.on_post_query_binary - success.")

    @timing
    def on_post_query_binary_mapped(self, req, resp, base_address=None):
        """Schedule disassembly and matching of a memory dump (request body) mapped at ``base_address``; matching parameters as for ``/matches/sample/{sample_id}``. Answers the job id."""
        parameters = readMatchingParams(self.index, req, resp, "QueryResource.on_post_query_binary_mapped")
        if parameters is None:
            return
        if not req.content_length:
            resp.data = jsonify(
                {
                    "status": "failed",
                    "data": {"message": "POST request without body can't be processed."},
                }
            )
            resp.status = falcon.HTTP_400
            db_log_msg(self.index, req, "QueryResource.on_post_query_binary_mapped - failed - no POST body.")
            return
        # convert string to int. 0 means figure out base automatically.
        base_address = int(base_address, 0) if base_address is not None else 0
        binary = req.stream.read()
        summary = self.index.getMatchesForMappedBinary(binary, base_address, username=get_username(req), **parameters)
        resp.data = jsonify({"status": "successful", "data": summary})
        db_log_msg(self.index, req, "QueryResource.on_post_query_binary_mapped - success.")

    @timing
    def on_post_query_smda_function(self, req, resp):
        """Match a single function (an SMDA report with one function, JSON body) synchronously; ``exclude_self_matches=true`` drops matches with the same sample; the other matching parameters as for ``/matches/sample/{sample_id}``. Answers the matching result."""
        parameters = readMatchingParams(self.index, req, resp, "QueryResource.on_post_query_smda_function")
        if parameters is None:
            return
        if not req.content_length:
            resp.data = jsonify(
                {
                    "status": "failed",
                    "data": {"message": "POST request without body can't be processed."},
                }
            )
            resp.status = falcon.HTTP_400
            db_log_msg(self.index, req, "QueryResource.on_post_query_smda_function - failed - no POST body.")
            return
        smda_function = req.media
        # McritClient.getMatchesForSmdaFunction sends it; only this route has a use for it
        exclude_self_matches = str(req.params.get("exclude_self_matches", "")).lower() == "true"
        summary = self.index.getMatchesForSmdaFunction(smda_function, exclude_self_matches=exclude_self_matches, **parameters)
        resp.data = jsonify({"status": "successful", "data": summary})
        db_log_msg(self.index, req, "QueryResource.on_post_query_smda_function - success.")

    @timing
    def on_get_query_pichash(self, req, resp, pichash):
        """The functions with the given pichash (16 hex digits) as (family_id, sample_id, function_id) tuples. Malformed hashes answer 400."""
        pichash_pattern = "[a-fA-F0-9]{16}"
        match = re.match(pichash_pattern, pichash)
        if not match:
            resp.data = jsonify(
                {
                    "status": "failed",
                    "data": {"message": "No valid PicHash provided."},
                }
            )
            resp.status = falcon.HTTP_400
            db_log_msg(self.index, req, "QueryResource.on_get_query_pichash - failed - no valid PicHash.")
            return
        pichash_int = int(pichash, 16)
        pichash_matches = self.index.getMatchesForPicHash(pichash_int)
        resp.data = jsonify({"status": "successful", "data": pichash_matches})
        db_log_msg(self.index, req, "QueryResource.on_get_query_pichash - success.")

    @timing
    def on_get_query_pichash_summary(self, req, resp, pichash):
        """Counts of families, samples and functions with the given pichash (16 hex digits)."""
        pichash_pattern = "[a-fA-F0-9]{16}"
        match = re.match(pichash_pattern, pichash)
        if not match:
            resp.data = jsonify(
                {
                    "status": "failed",
                    "data": {"message": "No valid PicHash provided."},
                }
            )
            resp.status = falcon.HTTP_400
            db_log_msg(self.index, req, "QueryResource.on_get_query_pichash_summary - failed - no valid PicHash.")
            return
        pichash_int = int(pichash, 16)
        pichash_matches = self.index.getMatchesForPicHash(pichash_int)
        summary = {
            "families": len(set([e[0] for e in pichash_matches])),
            "samples": len(set([e[1] for e in pichash_matches])),
            "functions": len(set([e[2] for e in pichash_matches])),
        }
        resp.data = jsonify({"status": "successful", "data": summary})
        db_log_msg(self.index, req, "QueryResource.on_get_query_pichash_summary - success.")

    @timing
    def on_post_query_pichashes_summary(self, req, resp):
        """Counts of families and samples for each of the comma separated pichashes (16 hex digits each) in the request body, keyed by the pichash as 16 lowercase hex digits and counted as by ``/query/pichash/{pichash}/summary``; an unknown pichash counts 0. Malformed bodies and more than MAX_PICHASHES (1000) pichashes answer 400."""
        post_body = req.bounded_stream.read().strip()
        message = None
        # counted as sent, before the body is split, so that a long one is not parsed first
        if post_body.count(b",") >= self.MAX_PICHASHES:
            message = f"At most {self.MAX_PICHASHES} pichashes per request."
        elif not re.fullmatch(rb"[a-fA-F0-9]{16}(?:\s*,\s*[a-fA-F0-9]{16})*", post_body):
            message = "The body has to be a comma separated list of PicHashes of 16 hex digits each."
        if message is not None:
            resp.data = jsonify({"status": "failed", "data": {"message": message}})
            resp.status = falcon.HTTP_400
            db_log_msg(self.index, req, f"QueryResource.on_post_query_pichashes_summary - failed - {message}")
            return
        counts = self.index.getPicHashCounts([int(pichash, 16) for pichash in post_body.split(b",")])
        # hex keys: a 64 bit number as a JSON key or value loses precision in JavaScript
        resp.data = jsonify({"status": "successful", "data": {f"{pichash:016x}": count for pichash, count in counts.items()}})
        db_log_msg(self.index, req, "QueryResource.on_post_query_pichashes_summary - success.")

    @timing
    def on_get_query_picblockhash(self, req, resp, picblockhash):
        """The functions containing a basic block with the given picblockhash (16 hex digits) as (family_id, sample_id, function_id, offset) tuples."""
        pichash_pattern = "[a-fA-F0-9]{16}"
        match = re.match(pichash_pattern, picblockhash)
        if not match:
            resp.data = jsonify(
                {
                    "status": "failed",
                    "data": {"message": "No valid PicHash provided."},
                }
            )
            resp.status = falcon.HTTP_400
            db_log_msg(self.index, req, "QueryResource.on_get_query_picblockhash - failed - no valid PicHash.")
            return
        pichash_int = int(picblockhash, 16)
        pichash_matches = self.index.getMatchesForPicBlockHash(pichash_int)
        resp.data = jsonify({"status": "successful", "data": pichash_matches})
        db_log_msg(self.index, req, "QueryResource.on_get_query_picblockhash - success.")

    @timing
    def on_get_query_picblockhash_summary(self, req, resp, picblockhash):
        """Counts of families, samples and functions containing a basic block with the given picblockhash (16 hex digits)."""
        pichash_pattern = "[a-fA-F0-9]{16}"
        match = re.match(pichash_pattern, picblockhash)
        if not match:
            resp.data = jsonify(
                {
                    "status": "failed",
                    "data": {"message": "No valid PicHash provided."},
                }
            )
            resp.status = falcon.HTTP_400
            db_log_msg(self.index, req, "QueryResource.on_get_query_picblockhash_summary - failed - no valid PicHash.")
            return
        pichash_int = int(picblockhash, 16)
        pichash_matches = self.index.getMatchesForPicBlockHash(pichash_int)
        summary = {
            "families": len(set([e[0] for e in pichash_matches])),
            "samples": len(set([e[1] for e in pichash_matches])),
            "functions": len(set([e[2] for e in pichash_matches])),
            "offsets": len(pichash_matches),
        }
        resp.data = jsonify({"status": "successful", "data": summary})
        db_log_msg(self.index, req, "QueryResource.on_get_query_picblockhash_summary - success.")
