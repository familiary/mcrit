import ipaddress
import json
import logging
import os
import secrets
from urllib.parse import urlsplit

import falcon

from mcrit.config.McritConfig import McritConfig
from mcrit.index.MinHashIndex import MinHashIndex
from mcrit.queue.callbacks import CallbackUrlError
from mcrit.queue.QueueRemoteCalls import check_callback_url
from mcrit.server.FamilyResource import FamilyResource

from .BlocksResource import BlocksResource
from .FunctionResource import FunctionResource
from .JobResource import JobResource
from .MatchResource import MatchResource
from .QueryResource import QueryResource
from .SampleResource import SampleResource
from .StatusResource import StatusResource
from .utils import jsonify

# Only do basicConfig if no handlers have been configured
if not logging.root.handlers:
    logging.basicConfig(level=logging.INFO, format="%(asctime)-15s %(message)s")
LOGGER = logging.getLogger(__name__)


# the GET routes that schedule a job, which a web page can make a browser request with an <img> or a link
JOB_SCHEDULING_GET_ROUTES = {
    "/complete_minhashes",
    "/rebuild_index",
    "/rebuild_picblockhash_index",
    "/rebuild_function_range_index",
    "/rebuild_band_df_index",
    "/band_df_cutoff_coverage",
    "/recalculate_pichashes",
    "/recalculate_minhashes",
    "/matches/sample/{sample_id:int}",
    "/matches/sample/cross/{sample_ids}",
    "/matches/sample/{sample_id:int}/{sample_id_b:int}",
    "/uniqueblocks/samples/{comma_separated_sample_ids}",
    "/uniqueblocks/family/{family_id:int}",
}


def getAllowedHosts():
    """Names a browser may reach the API under besides IP addresses and localhost, from MCRIT_ALLOWED_HOSTS ("*" allows any).

    Read here rather than from McritConfig, which a deployment may replace by a copy that predates it.
    """
    return [name.strip().lower() for name in os.getenv("MCRIT_ALLOWED_HOSTS", "").split(",") if name.strip()]


class CrossSiteRequestMiddleware:
    """Refuse what a foreign web page can make a browser send to an API that has no token.

    Without MCRIT_AUTH_TOKEN nothing else tells the analyst's tooling apart from a page the analyst
    merely opened: a form POST to /respawn, a text/plain POST to /import or an <img> on a
    job-scheduling GET need no CORS preflight, and DNS rebinding makes a page under the attacker's
    name same-origin with the API. Only requests that identify themselves as a browser's are held
    to the checks - any Sec-Fetch-* or Origin header, which a page cannot set, or a Mozilla/
    User-Agent other than PowerShell's. Clients that are not browsers (McritClient, MCRITweb and the IDA plugin behind it,
    curl) send none of these and pass whatever Host they name, so a container's service name needs
    no entry in MCRIT_ALLOWED_HOSTS. A browser request is refused for a Host that is not an IP
    address, localhost or one of MCRIT_ALLOWED_HOSTS, for being marked as sent by another
    site, for an Origin other than the API's own, and, on the job-scheduling GETs, always: a
    navigation to one cannot be told apart from a redirect a foreign page has set up.
    """

    def process_request(self, req, resp):
        if McritConfig.AUTH_TOKEN not in [None, ""] or not self._isBrowser(req):
            return
        host = req.get_header("Host")
        origin = req.get_header("Origin")
        if host is not None and not self._isAllowedHost(host):
            raise falcon.HTTPForbidden(title="Host not allowed", description=f"Host {host} is not one this instance answers to (MCRIT_ALLOWED_HOSTS).")
        if req.get_header("Sec-Fetch-Site") in ("cross-site", "same-site") or (origin is not None and urlsplit(origin).netloc.lower() != (host or "").lower()):
            raise falcon.HTTPForbidden(title="Cross-site request", description="Requests from other sites are refused.")

    def process_resource(self, req, resp, resource, params):
        if McritConfig.AUTH_TOKEN not in [None, ""] or not self._isBrowser(req):
            return
        if req.method == "GET" and req.uri_template in JOB_SCHEDULING_GET_ROUTES:
            raise falcon.HTTPForbidden(title="Browser request", description="Jobs are not scheduled for a browser request; use McritClient or another API client.")

    @staticmethod
    def _isBrowser(req):
        return (
            req.get_header("Origin") is not None
            or req.get_header("Sec-Fetch-Site") is not None
            or req.get_header("Sec-Fetch-Mode") is not None
            or CrossSiteRequestMiddleware._isMozillaAgent(req.user_agent or "")
        )

    @staticmethod
    def _isMozillaAgent(user_agent):
        # PowerShell's Invoke-WebRequest and Invoke-RestMethod (and curl, its alias in Windows PowerShell) start theirs with Mozilla/ too
        return "Mozilla/" in user_agent and "PowerShell/" not in user_agent

    @staticmethod
    def _isAllowedHost(host):
        allowed_hosts = getAllowedHosts()
        if "*" in allowed_hosts:
            return True
        try:
            hostname = urlsplit("//" + host).hostname
        except ValueError:
            return False
        if not hostname or hostname == "localhost" or hostname in allowed_hosts:
            return True
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            return False
        return True


# https://falcon.readthedocs.io/en/stable/user/quickstart.html#a-more-complex-example
class AuthMiddleware:
    def __init__(self):
        # warn here rather than in McritConfig, which is also constructed by every worker
        # process - an unprotected API is only a fact where the API is actually served
        if McritConfig.AUTH_TOKEN in [None, ""]:
            LOGGER.warning("No AUTH_TOKEN configured (MCRIT_AUTH_TOKEN is unset) - the API is not protected against unauthenticated access.")

    def process_request(self, req, resp):
        if McritConfig.AUTH_TOKEN in [None, ""]:
            return
        token = req.get_header("apitoken")

        if token is None:
            description = "Please provide an auth token as part of the request."

            raise falcon.HTTPUnauthorized(
                title="API token required",
                description=description,
            )

        if not self._token_is_valid(token):
            description = "The provided API token is not valid. Please request a new token and try again."

            raise falcon.HTTPUnauthorized(
                title="Authentication required",
                description=description,
            )

    def _token_is_valid(self, token):
        if McritConfig.AUTH_TOKEN in [None, ""]:
            return True
        # compare_digest refuses str inputs that are not pure ASCII, and WSGI hands header values
        # over latin-1 decoded - so a single high byte in the header would raise here and turn an
        # unauthorized request into a 500. Comparing bytes keeps it a plain mismatch.
        return secrets.compare_digest(token.encode("utf-8", "surrogateescape"), McritConfig.AUTH_TOKEN.encode("utf-8", "surrogateescape"))


# comma-list selectors (GET /jobs, #210): a repeat reads as the comma-joined list
REPEATABLE_PARAMETERS = frozenset({"sample_ids", "job_ids"})


class RepeatedParameterMiddleware:
    """Refuse a query parameter given more than once, before any responder runs.

    falcon hands a repeated parameter over as a list, and the responders read single values: they
    called str and int methods on it (a 500) or passed it on to storage and queue as a list. Which of
    two values was meant is unknowable, so the request gets a 400 naming the parameters. The
    comma-list selectors in REPEATABLE_PARAMETERS are the exception: a repeat of one of them reads
    as its comma-joined form.
    """

    def process_resource(self, req, resp, resource, params):
        # after routing, so an unknown route still answers 404 (a route without the method answers 400 here, not 405)
        repeated = sorted(name for name, value in req.params.items() if isinstance(value, list) and name not in REPEATABLE_PARAMETERS)
        if not repeated:
            return
        LOGGER.info("Refused %s %s: parameters given more than once: %s", req.method, req.path, ", ".join(repeated))
        resp.status = falcon.HTTP_400
        resp.data = jsonify({"status": "failed", "data": {"message": f"Given more than once: {', '.join(repeated)}."}})
        resp.complete = True


# the requests that schedule a job, each of which takes a callback_url for when that job has ended (#338)
JOB_CALLBACK_ROUTES = frozenset(
    {
        ("GET", "/complete_minhashes"),
        ("GET", "/rebuild_index"),
        ("GET", "/rebuild_picblockhash_index"),
        ("GET", "/rebuild_function_range_index"),
        ("GET", "/rebuild_band_df_index"),
        ("GET", "/band_df_cutoff_coverage"),
        ("GET", "/recalculate_pichashes"),
        ("GET", "/recalculate_minhashes"),
        ("POST", "/recompute_family_stats"),
        ("POST", "/delete_orphaned_queue_files"),
        ("POST", "/delete_orphaned_sample_binaries"),
        ("POST", "/repair_minhashes"),
        ("PUT", "/families/{family_id:int}"),
        ("DELETE", "/families/{family_id:int}"),
        ("POST", "/samples"),
        ("POST", "/samples/binary"),
        ("PUT", "/samples/{sample_id:int}"),
        ("DELETE", "/samples/{sample_id:int}"),
        ("GET", "/matches/sample/{sample_id:int}"),
        ("GET", "/matches/sample/cross/{sample_ids}"),
        ("GET", "/matches/sample/{sample_id:int}/{sample_id_b:int}"),
        ("GET", "/uniqueblocks/samples/{comma_separated_sample_ids}"),
        ("POST", "/uniqueblocks/samples/{comma_separated_sample_ids}"),
        ("GET", "/uniqueblocks/family/{family_id:int}"),
        ("POST", "/uniqueblocks/family/{family_id:int}"),
        ("POST", "/query"),
        ("POST", "/query/binary"),
        ("POST", "/query/binary/mapped/{base_address}"),
        ("POST", "/jobs/{job_id}/rerun"),
    }
)


class JobCallbackMiddleware:
    """Check the ``callback_url`` of a request before its responder runs, so that nothing is scheduled for a refused one (#338).

    A URL this instance does not call answers 400 saying why: callbacks are off unless hosts are
    listed in QUEUE_CALLBACK_ALLOWED_HOSTS, and then only http(s) URLs to exactly those hosts and
    ports are taken. So does one on a request that schedules no job, which would otherwise wait for
    a callback that never comes. The checked URL is handed to the responder as callback_options(req).
    """

    def __init__(self, index):
        self.index = index

    def process_resource(self, req, resp, resource, params):
        if "callback_url" not in req.params:
            return
        if (req.method, req.uri_template) not in JOB_CALLBACK_ROUTES:
            message = "callback_url is only taken by the requests that schedule a job."
        else:
            try:
                req.context.callback_url = check_callback_url(self.index.queue, req.params["callback_url"])
                return
            except CallbackUrlError as error:
                message = str(error)
        # the URL itself is not logged: its path or query may be a token of the receiver
        LOGGER.info("Refused %s %s: %s", req.method, req.path, message)
        resp.status = falcon.HTTP_400
        resp.data = jsonify({"status": "failed", "data": {"message": message}})
        resp.complete = True


def create_index():
    # TODO we will want to load config values and everyting from the database instead of initializing everytime here
    index = MinHashIndex()
    this_path = str(os.path.abspath(__file__))
    root_path = os.sep.join(this_path.split(os.sep)[:-2])
    index_path = os.sep.join([root_path, "db", "index.json"])
    index_json = None
    if os.path.isfile(index_path):
        LOGGER.info("Found index.json, loading and using data...")
        with open(index_path) as fjson:
            index_json = json.load(fjson)
        index.setStorageData(index_json)
    return index


def get_app():
    index = create_index()
    status_resource = StatusResource(index)
    family_resource = FamilyResource(index)
    sample_resource = SampleResource(index)
    function_resource = FunctionResource(index)
    match_resource = MatchResource(index)
    block_resource = BlocksResource(index)
    query_resource = QueryResource(index)
    job_resource = JobResource(index)

    _app = falcon.App(middleware=[CrossSiteRequestMiddleware(), AuthMiddleware(), RepeatedParameterMiddleware(), JobCallbackMiddleware(index)])
    _app.req_options.strip_url_path_trailing_slash = True
    _app.add_route("/", status_resource)
    _app.add_route("/status", status_resource, suffix="status")
    _app.add_route("/version", status_resource, suffix="version")
    _app.add_route("/config", status_resource, suffix="config")
    _app.add_route("/export", status_resource, suffix="export")
    _app.add_route("/export/{comma_separated_sample_ids}", status_resource, suffix="export_selection")
    # NOTE: adds to storage, does not replace storage
    _app.add_route("/import", status_resource, suffix="import")  # post
    # drops storage and sets up new empty instance
    _app.add_route("/respawn", status_resource, suffix="respawn")  # post
    # schedule a job that calculates all missing minhashes for all samples/functions, in case the respective jobs failed before
    _app.add_route("/complete_minhashes", status_resource, suffix="complete_minhashes")  # get
    # schedule a job that drops all minhash bands and rebuilds the index using all existing minhashes
    _app.add_route("/rebuild_index", status_resource, suffix="rebuild_index")  # get
    # schedule a job that sets every family's sample/function counters from the collections (#151)
    _app.add_route("/recompute_family_stats", status_resource, suffix="recompute_family_stats")  # post
    # schedule a job that deletes the GridFS files and chunks left behind by deleted jobs (#80)
    _app.add_route("/delete_orphaned_queue_files", status_resource, suffix="delete_orphaned_queue_files")  # post
    # schedule a job that deletes the kept binaries no existing sample refers to any more (#80)
    _app.add_route("/delete_orphaned_sample_binaries", status_resource, suffix="delete_orphaned_sample_binaries")  # post
    # schedule a job that updates all function_entries where the pichash was possibly calculated with an outdated SMDA version
    # schedule a job that rebuilds the inverted picblockhash index getUniqueBlocks reads.
    # An instance upgrading into this feature has no index and keeps using the old full scan until
    # this runs, so it is the one operator action the feature needs.
    _app.add_route("/rebuild_picblockhash_index", status_resource, suffix="rebuild_picblockhash_index")  # get
    _app.add_route("/rebuild_function_range_index", status_resource, suffix="rebuild_function_range_index")  # get
    _app.add_route("/rebuild_band_df_index", status_resource, suffix="rebuild_band_df_index")  # get
    # schedule a job that measures what STORAGE_BAND_DF_CUTOFF skips, from the (band_hash, df) index (#201)
    _app.add_route("/band_df_cutoff_coverage", status_resource, suffix="band_df_cutoff_coverage")  # get
    _app.add_route("/recalculate_pichashes", status_resource, suffix="recalculate_pichashes")  # get
    # schedule a job that rehashes only the samples whose minhashes an older smda escaper produced (#142)
    _app.add_route("/repair_minhashes", status_resource, suffix="repair_minhashes")  # post
    # schedule a job that updates all function_entries where the minhash was possibly calculated with an outdated SMDA version
    _app.add_route("/recalculate_minhashes", status_resource, suffix="recalculate_minhashes")  # get

    # search suitable fields based on query
    _app.add_route("/search/families", status_resource, suffix="search_families")
    _app.add_route("/search/samples", status_resource, suffix="search_samples")
    _app.add_route("/search/functions", status_resource, suffix="search_functions")

    _app.add_route("/families", family_resource, suffix="collection")
    # post only: batch lookup, body is a comma separated list of family_ids
    _app.add_route("/families/ids", family_resource, suffix="by_ids")
    # supports GET, PUT (for modification of family_name, is_library), DELETE (for all samples)
    _app.add_route("/families/{family_id:int}", family_resource)

    # supports GET and POST (to insert one sample)
    _app.add_route("/samples", sample_resource, suffix="collection")
    # post only
    _app.add_route("/samples/binary", sample_resource, suffix="submit_binary")
    # post only: batch lookup, body is a comma separated list of sample_ids
    _app.add_route("/samples/ids", sample_resource, suffix="by_ids")
    # supports GET, PUT (for modification of family_name, version, component, is_library), DELETE (for one sample)
    _app.add_route("/samples/{sample_id:int}", sample_resource)
    #
    _app.add_route("/samples/sha256/{sample_sha256}", sample_resource, suffix="by_sha256")
    _app.add_route("/samples/{sample_id:int}/functions", sample_resource, suffix="functions")
    # the SMDA report the sample was submitted as, rebuilt from storage (#94)
    _app.add_route("/samples/{sample_id:int}/smda", sample_resource, suffix="smda_report")
    # the raw submitted binary, when the instance keeps and serves them (STORAGE_KEEP_/STORAGE_SERVE_SUBMITTED_BINARIES, #95)
    _app.add_route("/samples/{sample_id:int}/binary", sample_resource, suffix="binary")
    _app.add_route(
        "/samples/{sample_id:int}/functions/{function_id:int}",
        sample_resource,
        suffix="function",
    )

    _app.add_route("/functions", function_resource, suffix="collection")
    _app.add_route("/functions/{function_id:int}", function_resource)

    _app.add_route("/matches/sample/{sample_id:int}", match_resource, suffix="sample")
    _app.add_route("/matches/sample/cross/{sample_ids}", match_resource, suffix="sample_cross")
    _app.add_route("/matches/sample/{sample_id:int}/{sample_id_b:int}", match_resource, suffix="sample_vs")
    _app.add_route("/matches/function/{function_id:int}/{function_id_b:int}", match_resource, suffix="function_vs")
    _app.add_route("/matches/function/{function_id:int}", match_resource, suffix="function")

    _app.add_route("/uniqueblocks/samples/{comma_separated_sample_ids}", block_resource, suffix="unique_blocks_for_samples")
    _app.add_route("/uniqueblocks/family/{family_id:int}", block_resource, suffix="unique_blocks_for_family")

    _app.add_route("/query", query_resource, suffix="query_smda")
    _app.add_route("/query/binary", query_resource, suffix="query_binary")
    _app.add_route(
        "/query/binary/mapped/{base_address}",
        query_resource,
        suffix="query_binary_mapped",
    )
    _app.add_route("/query/function", query_resource, suffix="query_smda_function")
    _app.add_route("/query/pichash/{pichash}", query_resource, suffix="query_pichash")
    _app.add_route("/query/pichash/{pichash}/summary", query_resource, suffix="query_pichash_summary")
    _app.add_route("/query/picblockhash/{picblockhash}", query_resource, suffix="query_picblockhash")
    _app.add_route("/query/picblockhash/{picblockhash}/summary", query_resource, suffix="query_picblockhash_summary")

    _app.add_route("/jobs", job_resource, suffix="collection")
    _app.add_route("/jobs/stats", job_resource, suffix="stats")
    _app.add_route("/jobs/count", job_resource, suffix="count")
    _app.add_route("/jobs/{job_id}", job_resource)
    _app.add_route("/jobs/{job_id}/result", job_resource, suffix="job_result")
    # post only: queue a finished, failed or terminated analysis job again with the arguments and files it stored
    _app.add_route("/jobs/{job_id}/rerun", job_resource, suffix="rerun")
    _app.add_route("/results/{result_id}", job_resource, suffix="results")
    _app.add_route("/results/{result_id}/job", job_resource, suffix="result_job")

    return _app
