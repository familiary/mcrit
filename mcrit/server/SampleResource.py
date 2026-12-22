import hashlib
import re
import threading
import unicodedata

import falcon

from mcrit.index.MinHashIndex import MinHashIndex
from mcrit.queue.QueueRemoteCalls import JobNotFoundError
from mcrit.server.JobResource import _normalizeObjectId
from mcrit.server.utils import db_log_msg, get_username, jsonify, timing


class SampleResource:
    # Rebuilding a sample's SMDA report reads, parses and serialises all of its disassembly in the request
    # thread, seconds and hundreds of MiB for a large sample. At most this many rebuilds run at once per
    # server process, so that concurrent requests cannot take every request thread and multiply the memory;
    # one beyond them answers 503 at once and can be retried.
    MAX_CONCURRENT_SMDA_REBUILDS = 1
    SMDA_REBUILD_RETRY_AFTER = 5

    def __init__(self, index: MinHashIndex):
        self.index = index
        self._smda_rebuilds = threading.BoundedSemaphore(self.MAX_CONCURRENT_SMDA_REBUILDS)

    @timing
    def on_get(self, req, resp, sample_id=None):
        """One sample by id. Unknown ids answer 404."""
        if not self.index.isSampleId(sample_id):
            resp.data = jsonify(
                {
                    "status": "failed",
                    "data": {"message": "We don't have a sample with that id."},
                }
            )
            resp.status = falcon.HTTP_404
            db_log_msg(self.index, req, f"SampleResource.on_get - failed - unknown sample_id: {sample_id}.")
            return
        resp.data = jsonify({"status": "successful", "data": self.index.getSampleById(sample_id).toDict()})
        db_log_msg(self.index, req, "SampleResource.on_get - success.")

    @timing
    def on_get_by_sha256(self, req, resp, sample_sha256):
        """One sample by its sha256. Malformed hashes answer 400, unknown ones 404."""
        sha256_pattern = "[a-fA-F0-9]{64}"
        match = re.match(sha256_pattern, sample_sha256)
        if not match:
            resp.data = jsonify(
                {
                    "status": "failed",
                    "data": {"message": "No valid SHA256 provided."},
                }
            )
            resp.status = falcon.HTTP_400
            db_log_msg(self.index, req, "SampleResource.on_get_by_sha256 - failed - invalid SHA256.")
            return
        sample_entry = self.index.getSampleBySha256(sample_sha256)
        if sample_entry is None:
            resp.data = jsonify(
                {
                    "status": "failed",
                    "data": {"message": "We don't have a sample with that SHA256."},
                }
            )
            resp.status = falcon.HTTP_404
            db_log_msg(self.index, req, f"SampleResource.on_get_by_sha256 - failed - unknown SHA256: {sample_sha256}.")
            return

        resp.data = jsonify({"status": "successful", "data": sample_entry.toDict()})
        db_log_msg(self.index, req, "SampleResource.on_get_by_sha256 - success.")

    @timing
    def on_post_by_ids(self, req, resp):
        """The samples with the comma-separated ids in the body, keyed by sample id; negative ids resolve against query samples, and ids that are not found are left out."""
        if not req.content_length:
            resp.data = jsonify(
                {
                    "status": "failed",
                    "data": {"message": "POST request without body can't be processed."},
                }
            )
            resp.status = falcon.HTTP_400
            db_log_msg(self.index, req, "SampleResource.on_post_by_ids - failed - no POST body.")
            return
        # assume the POST body consists of comma separated sample_ids (negative ids are query samples)
        post_body = req.stream.read()
        if re.match(rb"^-?\d+(?:[\s]*,[\s]*-?\d+)*$", post_body):
            target_sample_ids = [int(sample_id) for sample_id in post_body.split(b",")]
            sample_entries = self.index.getSamplesByIds(target_sample_ids)
            data = {sample_id: sample_entry.toDict() for sample_id, sample_entry in sample_entries.items()}
            resp.data = jsonify({"status": "successful", "data": data})
            resp.status = falcon.HTTP_200
            db_log_msg(self.index, req, "SampleResource.on_post_by_ids - success.")
            return
        resp.status = falcon.HTTP_400
        db_log_msg(self.index, req, "SampleResource.on_post_by_ids - failed - invalid body format.")

    @timing
    def on_delete(self, req, resp, sample_id=None):
        """Delete a sample and its functions, minhashes and band entries; a family left without samples is removed as well. An unknown sample id answers 404."""
        if not self.index.isSampleId(sample_id):
            resp.data = jsonify({"status": "failed", "data": {"message": "We don't have a sample with that id."}})
            resp.status = falcon.HTTP_404
            db_log_msg(self.index, req, f"SampleResource.on_delete - failed - unknown sample_id: {sample_id}.")
            return
        successful = self.index.deleteSample(sample_id, force_recalculation=True, username=get_username(req))
        if successful:
            resp.data = jsonify({"status": "successful", "data": successful})
            resp.status = falcon.HTTP_202
            db_log_msg(self.index, req, "SampleResource.on_delete - success.")
        else:
            # not reached through the queue, which raises when it cannot queue a job
            resp.data = jsonify({"status": "failed", "data": {"message": "Failed to queue the sample deletion."}})
            resp.status = falcon.HTTP_503
            db_log_msg(self.index, req, f"SampleResource.on_delete - failed - sample_id: {sample_id} not deleted.")

    @timing
    def on_put(self, req, resp, sample_id=None):
        """Modify a sample; JSON body with ``family_name``, ``version``, ``component`` (1-64 printable chars) and/or ``is_library``. Answers 202 on success, 400 for a malformed body."""
        resp.status = falcon.HTTP_400
        if not req.content_length or not isinstance(req.media, dict):
            resp.data = jsonify({"status": "failed", "data": {"message": "PUT request without body can't be processed."}})
            db_log_msg(self.index, req, "SampleResource.on_put - failed - no PUT body.")
            return
        # sanitize sample information
        information_update = req.media
        if "family_name" in information_update and not re.match(r"^(?![\-_.])(?!.*[\-_.]{2})(?!.*[\-_.]\Z)[a-zA-Z0-9._\-]{0,64}\Z", information_update["family_name"]):
            resp.data = jsonify({"status": "failed", "data": {"message": "family_name may be 0-64 alphanumeric chars with single dots, dashes, underscores inbetween."}})
            db_log_msg(self.index, req, "SampleResource.on_put - failed - invalid family name.")
            return
        if "version" in information_update and not re.match(r"^[ -~]{0,64}\Z", information_update["version"]):
            resp.data = jsonify({"status": "failed", "data": {"message": "version may be 0-64 printable characters."}})
            db_log_msg(self.index, req, "SampleResource.on_put - failed - invalid version name.")
            return
        if "component" in information_update and not re.match(r"^[ -~]{0,64}\Z", information_update["component"]):
            resp.data = jsonify({"status": "failed", "data": {"message": "component may be 0-64 printable characters."}})
            db_log_msg(self.index, req, "SampleResource.on_put - failed - invalid component name.")
            return
        if "is_library" in information_update:
            if not (isinstance(information_update["is_library"], bool) or information_update["is_library"] in ["True", "False", "true", "false", "0", "1", 0, 1]):
                resp.data = jsonify({"status": "failed", "data": {"message": "is_library must be boolean."}})
                db_log_msg(self.index, req, "SampleResource.on_put - failed - is_library must be boolean.")
                return
            if information_update["is_library"] in ["True", "true", "1", 1]:
                information_update["is_library"] = True
            elif information_update["is_library"] in ["False", "false", "0", 0]:
                information_update["is_library"] = False
        successful = self.index.modifySample(sample_id, information_update, force_recalculation=True, username=get_username(req))
        if successful:
            resp.data = jsonify({"status": "successful", "data": {"message": "Sample modified."}})
            resp.status = falcon.HTTP_202
            db_log_msg(self.index, req, f"SampleResource.on_put - success - modified sample_id {sample_id}.")
        else:
            resp.data = jsonify({"status": "failed", "data": {"message": "Failed to modify sample."}})
            db_log_msg(self.index, req, f"SampleResource.on_put - failed - sample_id {sample_id} not modified.")

    @timing
    def on_post_collection(self, req, resp):
        """Submit a disassembled SMDA report (JSON body) as a new sample. Answers the sample entry and, when hashing was scheduled, the ``job_id`` of the minhash job; an already known sha256 answers the existing entry with ``existed``."""
        # the report's shape is checked where it is read (addReportJson); that its sha256 belongs to
        # its disassembly cannot be checked without the binary (#270)
        if not req.content_length:
            resp.data = jsonify(
                {
                    "status": "failed",
                    "data": {"message": "POST request without body can't be processed."},
                }
            )
            resp.status = falcon.HTTP_400
            db_log_msg(self.index, req, "SampleResource.on_post_collection - failed - JSON not processible.")
            return
        username = req.get_header("username", default="anonymous")
        try:
            summary = self.index.addReportJson(req.media, username=username)
        except ValueError as error:
            # a report smda refuses as malformed, or one stating a sha256 that is not 64 hex digits or a
            # pic_hash that cannot be stored
            resp.data = jsonify({"status": "failed", "data": {"message": f"SMDA report rejected: {error}"}})
            resp.status = falcon.HTTP_400
            db_log_msg(self.index, req, "SampleResource.on_post_collection - failed - report rejected.")
            return
        if summary is not None:
            resp.data = jsonify({"status": "successful", "data": summary})
            db_log_msg(self.index, req, "SampleResource.on_post_collection - success.")
        else:
            resp.data = jsonify({"status": "failed", "data": {"message": "Could not process JSON."}})
            db_log_msg(self.index, req, "SampleResource.on_post_collection - failed - JSON not processible.")

    @timing
    def on_post_submit_binary(self, req, resp):
        """Submit a raw binary (request body) for disassembly and insertion. Query parameters: ``filename``, ``family``, ``version``, ``is_dump``, ``base_addr`` (hex) and ``bitness`` (32/64) for memory dumps. Answers the job id of the disassembly job."""
        if not req.content_length:
            resp.data = jsonify(
                {
                    "status": "failed",
                    "data": {"message": "POST request without body can't be processed."},
                }
            )
            resp.status = falcon.HTTP_400
            db_log_msg(self.index, req, "SampleResource.on_post_submit_binary - failed - no POST body.")
            return
        filename = req.params["filename"] if "filename" in req.params else None
        family = req.params["family"] if "family" in req.params else None
        version = req.params["version"] if "version" in req.params else None
        # names are stored and shown as given, so only what no name holds is refused: control
        # characters and line breaks, a filename longer than file systems allow, and a family or
        # version longer than updating a sample allows. Format characters stay (a joiner is part of
        # a word, and a sample's filename may well carry a right-to-left override)
        for field, value, max_length in (("filename", filename, 255), ("family", family, 64), ("version", version, 64)):
            if value is not None and (not isinstance(value, str) or len(value) > max_length or any(unicodedata.category(char) in ("Cc", "Cs", "Zl", "Zp") for char in value)):
                resp.data = jsonify({"status": "failed", "data": {"message": f"{field} may be at most {max_length} characters, without control characters or line breaks."}})
                resp.status = falcon.HTTP_400
                db_log_msg(self.index, req, f"SampleResource.on_post_submit_binary - failed - invalid {field}.")
                return
        # a blank value (falcon keeps "?is_dump=" as an empty string) is as good as absent
        is_dump = False
        if req.params.get("is_dump"):
            if req.params["is_dump"] not in ["True", "true", "1", "False", "false", "0"]:
                resp.data = jsonify({"status": "failed", "data": {"message": "is_dump must be one of true, false, 1 or 0."}})
                resp.status = falcon.HTTP_400
                db_log_msg(self.index, req, "SampleResource.on_post_submit_binary - failed - invalid is_dump.")
                return
            is_dump = req.params["is_dump"] in ["True", "true", "1"]
        base_address = 0
        if req.params.get("base_addr"):
            try:
                base_address = int(req.params["base_addr"], 16)
                if not 0 <= base_address < 2**64:
                    raise ValueError
            except ValueError:
                resp.data = jsonify({"status": "failed", "data": {"message": "base_addr must be a hexadecimal address below 2**64."}})
                resp.status = falcon.HTTP_400
                db_log_msg(self.index, req, "SampleResource.on_post_submit_binary - failed - invalid base_addr.")
                return
        bitness = 32
        if req.params.get("bitness"):
            if req.params["bitness"] not in ["32", "64"]:
                resp.data = jsonify({"status": "failed", "data": {"message": "bitness must be 32 or 64."}})
                resp.status = falcon.HTTP_400
                db_log_msg(self.index, req, "SampleResource.on_post_submit_binary - failed - invalid bitness.")
                return
            bitness = int(req.params["bitness"])
        # binary itself
        binary = req.stream.read()
        binary_sha256 = hashlib.sha256(binary).hexdigest()
        sample_entry = self.index.getSampleBySha256(binary_sha256)
        if sample_entry is None:
            job_id = self.index.addBinarySample(binary, filename, family, version, is_dump, base_address, bitness, force_recalculation=True, username=get_username(req))
            resp.data = jsonify({"status": "successful", "data": job_id})
            resp.status = falcon.HTTP_202
            db_log_msg(self.index, req, f"SampleResource.on_post_submit_binary - success - with job_id: {job_id}.")
        else:
            message = f"Conflict: Binary already exists as sample with ID: {sample_entry.sample_id}"
            if sample_entry.sha256_verified is False:
                # its sha256 is only what a submitted or imported report stated; still refused,
                # but visibly so (#270)
                message += ", indexed from a submitted report or an import rather than this binary (unverified)"
            # the sample and its state as fields too, so a client need not parse the message
            resp.data = jsonify({"status": "failed", "data": {"message": message + ".", "sample_id": sample_entry.sample_id, "sha256_verified": sample_entry.sha256_verified}})
            resp.status = falcon.HTTP_409
            db_log_msg(self.index, req, "SampleResource.on_post_submit_binary - failed - sample exists already.")

    @timing
    def on_get_collection(self, req, resp):
        """All samples keyed by id; optional ``start`` (first sample id) and ``limit``."""
        # parse optional request parameters
        start_index = 0
        if "start" in req.params:
            try:
                start_index = int(req.params["start"])
            except ValueError:
                pass
        limit_sample_count = 0
        if "limit" in req.params:
            try:
                limit_sample_count = int(req.params["limit"])
            except ValueError:
                pass
        sample_overview = {}
        sample_entries = self.index.getSamples(start_index, limit_sample_count)
        for sample_entry in sample_entries:
            sample_overview[sample_entry.sample_id] = sample_entry.toDict()
        resp.data = jsonify({"status": "successful", "data": sample_overview})
        db_log_msg(self.index, req, "SampleResource.on_get_collection - success.")

    @timing
    def on_get_function(self, req, resp, sample_id=None, function_id=None):
        """One function of a sample by ids. Unknown ids answer 404."""
        if not self.index.isSampleId(sample_id):
            resp.data = jsonify({"status": "failed", "data": {"message": "We don't have a sample with that id."}})
            resp.status = falcon.HTTP_404
            db_log_msg(self.index, req, f"SampleResource.on_get_function - failed - unknown sample_id {sample_id}.")
            return
        if not self.index.isFunctionId(function_id):
            resp.data = jsonify({"status": "failed", "data": {"message": "We don't have a function with that id."}})
            resp.status = falcon.HTTP_404
            db_log_msg(self.index, req, f"SampleResource.on_get_function - failed - unknown function_id {function_id}.")
            return
        data = self.index.getFunctionById(function_id).toDict()
        # check if function_id belongs to sample_id
        if data["sample_id"] != sample_id:
            resp.data = jsonify({"status": "failed", "data": {"message": "This sample doesn't have a function with that id."}})
            resp.status = falcon.HTTP_404
            db_log_msg(self.index, req, f"SampleResource.on_get_function - failed - unknown function_id {function_id} for sample_id {sample_id}.")
            return
        resp.data = jsonify({"status": "successful", "data": data})
        db_log_msg(self.index, req, "SampleResource.on_get_function - success.")

    @timing
    def on_get_smda_report(self, req, resp, sample_id=None):
        """The SMDA report the sample was submitted as, rebuilt from storage (#94). Answers ``smda_report`` with ``complete``, ``incomplete_reasons`` and ``num_functions_without_disassembly`` (see RebuiltSmdaReport for the reasons). Unknown ids answer 404; while the server process is rebuilding another report it answers 503 with a Retry-After."""
        if not self.index.isSampleId(sample_id):
            resp.data = jsonify({"status": "failed", "data": {"message": "We don't have a sample with that id."}})
            resp.status = falcon.HTTP_404
            db_log_msg(self.index, req, f"SampleResource.on_get_smda_report - failed - unknown sample_id {sample_id}.")
            return
        if not self._smda_rebuilds.acquire(blocking=False):
            resp.data = jsonify({"status": "failed", "data": {"message": "Another SMDA report is being rebuilt, retry shortly."}})
            resp.status = falcon.HTTP_503
            resp.retry_after = self.SMDA_REBUILD_RETRY_AFTER
            db_log_msg(self.index, req, f"SampleResource.on_get_smda_report - failed - busy rebuilding another report, sample_id {sample_id}.")
            return
        try:
            report = self.index.getSmdaReportForSample(sample_id)
            resp.data = jsonify({"status": "successful", "data": report.toDict() if report is not None else None})
        finally:
            self._smda_rebuilds.release()
        db_log_msg(self.index, req, "SampleResource.on_get_smda_report - success.")

    def on_get_binary(self, req, resp, sample_id=None):
        """The raw binary the sample was submitted as, when STORAGE_KEEP_SUBMITTED_BINARIES kept it
        and STORAGE_SERVE_SUBMITTED_BINARIES allows handing it out (#95)."""
        # checked first, and answered the same for every sample: with serving off, the route does
        # not even tell which samples exist or have a binary kept
        if not self.index.isServingSampleBinaries():
            resp.data = jsonify({"status": "failed", "data": {"message": "Serving stored binaries is disabled on this instance (STORAGE_SERVE_SUBMITTED_BINARIES)."}})
            resp.status = falcon.HTTP_403
            db_log_msg(self.index, req, "SampleResource.on_get_binary - failed - serving binaries is disabled.")
            return
        if not self.index.isSampleId(sample_id):
            resp.data = jsonify({"status": "failed", "data": {"message": "We don't have a sample with that id."}})
            resp.status = falcon.HTTP_404
            db_log_msg(self.index, req, f"SampleResource.on_get_binary - failed - unknown sample_id {sample_id}.")
            return
        binary = self.index.openSampleBinary(sample_id)
        if binary is None:
            resp.data = jsonify({"status": "failed", "data": {"message": "No binary is stored for that sample."}})
            resp.status = falcon.HTTP_404
            db_log_msg(self.index, req, f"SampleResource.on_get_binary - failed - no binary for sample_id {sample_id}.")
            return
        resp.content_type = "application/octet-stream"
        # streamed rather than read into resp.data: peak allocation while serving is then
        # bounded by the driver's cursor batch instead of the sample size - measured flat at
        # ~34 MiB for 32, 128 and 256 MiB samples, where getSampleBinary() costs twice the
        # file (64, 256 and 512 MiB, since GridOut.read() joins the chunks it has collected).
        # falcon closes the stream once the response is done.
        resp.stream = binary
        length = getattr(binary, "length", None)
        if isinstance(length, int):
            resp.content_length = length
        db_log_msg(self.index, req, "SampleResource.on_get_binary - success.")

    @timing
    def on_get_functions(self, req, resp, sample_id=None):
        """All functions of a sample keyed by function id. Unknown sample ids answer 404."""
        if not self.index.isSampleId(sample_id):
            resp.data = jsonify(
                {
                    "status": "failed",
                    "data": {"message": "We don't have a sample with that id."},
                }
            )
            resp.status = falcon.HTTP_404
            db_log_msg(self.index, req, f"SampleResource.on_get_functions - failed - unknown sample_id {sample_id}.")
            return
        function_entries = self.index.getFunctionsBySampleId(sample_id)

        data = {function_entry.function_id: function_entry.toDict() for function_entry in sorted(function_entries, key=lambda func: func.offset)}
        resp.data = jsonify({"status": "successful", "data": data})
        db_log_msg(self.index, req, "SampleResource.on_get_functions - success.")

    @timing
    def on_get_label_suggestions(self, req, resp, sample_id=None):
        """Names for the unnamed functions of a sample, each from its best named match in a finished matching job; nothing is matched here. ``min_score`` (0-100) leaves out weaker matches, ``job_id`` names the job to use instead of the sample's newest finished match against the corpus. ``match_status`` is ``finished`` with ``suggestions``, or ``pending`` or ``missing`` with none. Unknown sample or job ids answer 404, an unusable ``min_score`` or job 400."""

        def fail(status, message, reason):
            resp.status = status
            resp.data = jsonify({"status": "failed", "data": {"message": message}})
            db_log_msg(self.index, req, f"SampleResource.on_get_label_suggestions - failed - {reason}.")

        min_score = 0.0
        if "min_score" in req.params:
            try:
                min_score = float(req.params["min_score"])
            except (TypeError, ValueError):
                min_score = -1.0
            # not (0 <= x <= 100) also refuses nan
            if not 0 <= min_score <= 100:
                return fail(falcon.HTTP_400, "min_score must be a number from 0 to 100.", "invalid min_score")
        job_id = None
        if "job_id" in req.params:
            job_id = _normalizeObjectId(req.params["job_id"] if isinstance(req.params["job_id"], str) else None)
            if job_id is None:
                return fail(falcon.HTTP_400, "Valid JobIDs are hexstrings with 24 characters.", "invalid job_id")
        if sample_id is None or not self.index.isSampleId(sample_id):
            return fail(falcon.HTTP_404, "We don't have a sample with that id.", f"unknown sample_id {sample_id}")
        try:
            suggestions = self.index.getLabelSuggestions(sample_id, min_score=min_score, job_id=job_id)
        except JobNotFoundError:
            return fail(falcon.HTTP_404, "We don't have a job with that id.", f"unknown job_id {job_id}")
        except ValueError as error:
            return fail(falcon.HTTP_400, str(error), f"unusable job_id {job_id}")
        resp.data = jsonify({"status": "successful", "data": suggestions})
        db_log_msg(self.index, req, f"SampleResource.on_get_label_suggestions - success - sample_id {sample_id}.")
