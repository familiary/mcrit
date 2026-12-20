import argparse
import datetime
import hashlib
import io
import json
import os
import re
import subprocess
import sys

from dotenv import load_dotenv
from smda.common.SmdaReport import SmdaReport
from smda.Disassembler import Disassembler

from mcrit.client.McritClient import McritClient
from mcrit.queue.LocalQueue import LocalQueue
from mcrit.storage.FamilyEntry import FamilyEntry
from mcrit.storage.FunctionEntry import FunctionEntry
from mcrit.storage.MatchingResult import MatchingResult
from mcrit.storage.SampleEntry import SampleEntry

# C0 and C1 control characters and DEL, which a terminal acts on instead of showing them
# and the bidirectional overrides and isolates, which reorder the text around them
CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def printable(value):
    """str() of a value the server answered, with its control characters escaped as repr() writes them.

    Family names, versions, filenames, the sha256 of a submitted report and job parameters are free
    text any API user can store; printed raw, an escape sequence among them moves the cursor, erases
    or hides lines or sets the window title in the terminal of whoever lists them.
    """
    return CONTROL_CHARACTERS.sub(lambda match: repr(match.group(0))[1:-1], str(value))


### Helper functionality for submissions


def is_pe_or_elf(input_path):
    """
    Don't perform a full validation, just check heuristically if the file starts with PE or ELF markings
    """
    data = b""
    with open(input_path, "rb") as fin:
        data = fin.read(4)
    if len(data) >= 4:
        is_elf = data[:4] == b"\x7fELF"
        is_pe = data[:2] == b"MZ"
        return is_elf or is_pe
    return False


def get_base_addr(input_path):
    """
    If provided path ends with 0x[0-9a-fA-F]{8,16}, we assume that this is an IMAGEBASE address.
    A Malpedia dump, <sha256>_dump7_0x00400000, may carry more after its address, such as a label
    in <sha256>_dump7_0x00400000_loader (#280).
    """
    base_addr = None
    baddr_match = re.search(re.compile("0x(?P<base_addr>[0-9a-fA-F]{8,16})$"), input_path)
    if not baddr_match:
        baddr_match = re.search(re.compile(r"(?:^|[/\\])[0-9a-f]{64}_dump\d*_0x(?P<base_addr>[0-9a-fA-F]{8,16})(?![0-9a-fA-F])"), input_path)
    if baddr_match:
        base_addr = int(baddr_match.group("base_addr"), 16)
    return base_addr


def sha256(content):
    return hashlib.sha256(content).hexdigest()


def readFileContent(file_path):
    file_content = b""
    with open(file_path, "rb") as fin:
        file_content = fin.read()
    return file_content


def getFamilyName(input_path):
    family_name = ""
    abs_path = os.path.abspath(input_path)
    for folder in abs_path.split("/")[::-1]:
        if folder:
            family_name = folder
    return family_name


def getSampleVersion(input_path, family):
    sample_version = ""
    collected = []
    for folder in input_path.split("/"):
        if folder != family and folder != "":
            collected.append(folder)
    if collected:
        sample_version = os.sep.join(collected)
    return sample_version


def getFolderFilePath(input_root, input_path):
    abs_path = os.path.abspath(input_path)
    relative_filepath = abs_path[len(input_root) :]
    return relative_filepath


def is_smda_report(filepath):
    filename = os.path.basename(filepath)
    return filename.endswith(".smda")


def get_primary_smda_meta_data(filepath):
    if not is_smda_report(filepath):
        return None
    try:
        primary_smda_meta_data = {
            "sha256": None,
            "filename": None,
            "family": None,
            "version": None,
        }
        # do not parse as JSON because it's expensive, instead do a line-by-line search
        # in the beginning until xcfg is found and extract via regex
        success = False
        with open(filepath) as f_smda:
            while line := f_smda.readline():
                if "sha256" in line:
                    sha256_match = re.search(re.compile('"sha256": "(?P<sha256>[0-9a-fA-F]{64})"'), line)
                    if sha256_match:
                        primary_smda_meta_data["sha256"] = sha256_match.group("sha256")
                elif "filename" in line:
                    filename_match = re.search(re.compile('"filename": "(?P<filename>.*)"'), line)
                    if filename_match:
                        primary_smda_meta_data["filename"] = filename_match.group("filename")
                elif "family" in line:
                    family_match = re.search(re.compile('"family": "(?P<family>.*)"'), line)
                    if family_match:
                        primary_smda_meta_data["family"] = family_match.group("family")
                elif "version" in line:
                    version_match = re.search(re.compile('"version": "(?P<version>.*)"'), line)
                    if version_match:
                        primary_smda_meta_data["version"] = version_match.group("version")
                # stop searching after we found all 4 fields
                if (
                    primary_smda_meta_data["sha256"] is not None
                    and primary_smda_meta_data["filename"] is not None
                    and primary_smda_meta_data["family"] is not None
                    and primary_smda_meta_data["version"] is not None
                ):
                    success = True
                    break
                elif "xcfg" in line:
                    break
        return primary_smda_meta_data if success else None
    except OSError:
        return None


def getSmdaReportFromFilepath(args, filepath):
    filename = os.path.basename(filepath)
    smda_report = None
    if args.smda:
        if not is_smda_report(filepath):
            print(f"Skipping a file not recognized as SMDA report: {filepath}")
        else:
            try:
                smda_report = SmdaReport.fromFile(filepath)
            except Exception:
                print(f"Failed to parse SMDA report: {filepath}")
    else:
        if args.executables_only and not is_pe_or_elf(filepath):
            print(f"Skipping a file not recognized as executable: {filepath}")
        else:
            disassembler = Disassembler()
            if get_base_addr(filename) is not None:
                base_addr = get_base_addr(filename)
                try:
                    smda_report = disassembler.disassembleBuffer(readFileContent(filepath), base_addr)
                    smda_report.filename = filename
                except Exception:
                    import traceback

                    print(f"ERROR: SMDA caused an exception while processing this file: {filepath}")
                    print(traceback.format_exc())
                    return None
            else:
                try:
                    smda_report = disassembler.disassembleFile(filepath)
                except Exception:
                    import traceback

                    print(f"ERROR: SMDA caused an exception while processing this file: {filepath}")
                    print(traceback.format_exc())
                    return None
    # apply any of the forced flags: family, version, library
    if smda_report:
        if args.mode in ["file", "dir"]:
            if args.family is not None:
                smda_report.family = args.family
            if args.version is not None:
                smda_report.version = args.version
        if args.mode in ["file", "dir", "recursive"] and args.library:
            smda_report.is_library = True
        if args.output and not args.smda:
            if not os.path.exists(args.output):
                os.makedirs(args.output)
            output_filepath = os.sep.join([args.output, f"{smda_report.sha256}.smda"])
            if not os.path.exists(output_filepath):
                with open(output_filepath, "w") as f_smda:
                    json.dump(smda_report.toDict(), f_smda, sort_keys=True, indent=1)
    return smda_report


def submitViaSubprocess(args, filepath):
    # sys.executable rather than "python", which may be another interpreter and not know -P; -P keeps the
    # working directory, often the folder of files being submitted, off the child's sys.path, where -m would
    # put it first and run any json.py or mcrit/ found there
    command = [sys.executable, "-P", "-m", "mcrit", "client", "submit"]
    if args.server:
        command.extend(["--server", args.server])
    if args.apitoken:
        command.extend(["--apitoken", args.apitoken])
    # an empty family or version is passed on too, as the modes apply it without a worker
    if args.family is not None:
        command.extend(["--family", args.family])
    if args.version is not None:
        command.extend(["--version", args.version])
    if args.library:
        command.extend(["--library"])
    if args.executables_only:
        command.extend(["--executables_only"])
    if args.output:
        command.extend(["--output", args.output])
    if args.smda:
        command.extend(["--smda"])
    # dir mode leaves a file already in MCRIT to its worker, where recursive mode handles it itself
    # and malpedia mode takes no --force_update
    if args.force_update and args.mode == "dir":
        command.extend(["--force_update"])
    command.append(filepath)
    console_handle = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        stdout_result, stderr_result = console_handle.communicate(timeout=args.worker_timeout)
        # the child echoes file paths, which need not be UTF-8: a strict decode ended the whole bulk run here
        stdout_result = stdout_result.strip().decode("utf-8", errors="backslashreplace")
        if stdout_result:
            print("STDOUT logs from subprocess: ", stdout_result)
        if stderr_result:
            stderr_result = stderr_result.strip().decode("utf-8", errors="backslashreplace")
            print("STDERR logs from subprocess: ", stderr_result)
    except subprocess.TimeoutExpired:
        print(f"Processing {str(filepath)} with a spawned worker timed out during processing.")


### Helper functionality for queue maintenance

QUEUE_DURATION = re.compile(r"(?P<amount>[0-9]+)(?P<unit>[dhm])")
QUEUE_DURATION_UNITS = {"d": "days", "h": "hours", "m": "minutes"}


def parse_queue_cutoff(value):
    """argparse type of --finished-before and --created-before: a duration back from now (30d, 12h, 90m)
    or a date (YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS), as a naive local datetime to the second.

    The queue stamps its jobs with the server's naive local time and DELETE /jobs compares to the
    second, so a duration is only exact while client and server share a time zone.
    """
    try:
        match = QUEUE_DURATION.fullmatch(value)
        if match:
            delta = datetime.timedelta(**{QUEUE_DURATION_UNITS[match["unit"]]: int(match["amount"])})
            return (datetime.datetime.now() - delta).replace(microsecond=0)
        for date_format in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S"):
            try:
                return datetime.datetime.strptime(value, date_format)
            except ValueError:
                continue
    except OverflowError:
        pass
    raise argparse.ArgumentTypeError(f"{value!r} is neither a duration such as 30d, 12h or 90m nor a date YYYY-MM-DD or YYYY-MM-DDTHH:MM:SS")


def queue_timestamp(value):
    """A job timestamp as the client gets it back, a string such as 2026-12-20T10:01:02.345Z, as a naive datetime.

    The Z is json_util's: it writes the queue's naive local times as if they were UTC, so the digits
    are the server's local time and are compared as such. None for a missing or unreadable one.
    """
    if isinstance(value, datetime.datetime):
        return value.replace(tzinfo=None)
    if not isinstance(value, str):
        return None
    try:
        return datetime.datetime.fromisoformat(value).replace(tzinfo=None)
    except ValueError:
        return None


def is_purgeable(job, created_before=None, finished_before=None):
    """Whether DELETE /jobs with these cutoffs selects the job: every cutoff given narrows, a missing timestamp never matches."""
    for value, cutoff in ((job.created_at, created_before), (job.finished_at, finished_before)):
        if cutoff is None:
            continue
        timestamp = queue_timestamp(value)
        if timestamp is None or not timestamp < cutoff:
            return False
    return True


def queue_job_state(job):
    """The state the queue gives a job as the client got it back, by the queues' own rule."""
    try:
        return LocalQueue._identifyJobState(job._data)
    except (KeyError, TypeError):
        return "unknown"


def queue_cross_children(job):
    """The (sample id, job id) pairs a cross compare combined, sorted by sample id; None for any other job."""
    payload = job._data.get("payload") or {}
    if payload.get("method") != "combineMatchesToCross":
        return None
    try:
        children = sorted((str(sample_id), child_job_id) for sample_id, child_job_id in json.loads(payload["params"])["0"].items())
    except (KeyError, TypeError, ValueError, AttributeError):
        return None
    return children if all(isinstance(child_job_id, str) for _, child_job_id in children) else None


def queue_task_key(job, jobs_by_id):
    """What a job has in common with its reruns: the method, parameters and input files that
    MinHashIndex._rerun copies verbatim, unlike the descriptor, which takes the results version current
    at the rerun. A cross compare's parameters name the jobs it combined, which its rerun replaces with
    their reruns, so it is keyed by its samples and those jobs' keys instead; a combined job missing from
    <jobs_by_id> (as under --method combineMatchesToCross) is keyed by its sample alone.
    """
    payload = job._data.get("payload") or {}
    children = queue_cross_children(job)
    if children is not None:
        # an empty lookup for the combined jobs: a cross compare naming one is keyed by its samples
        keyed = tuple((sample_id, None if child_job_id not in jobs_by_id else queue_task_key(jobs_by_id[child_job_id], {})) for sample_id, child_job_id in children)
        return (payload.get("method"), keyed)
    return (payload.get("method"), payload.get("params"), payload.get("file_params"))


def queue_job_order(job):
    """Sorts jobs by creation, by id where that ties or is missing (ids grow with creation as well)."""
    return (queue_timestamp(job.created_at) or datetime.datetime.min, str(job.job_id))


def confirm(question):
    """Whether the person at the terminal answered y or yes; an end of input declines."""
    try:
        answer = input(f"{question} [y/N] ")
    except EOFError:
        return False
    return answer.strip().lower() in ("y", "yes")


### Main Processing


class McritConsole:
    def __init__(self) -> None:
        self.parser = argparse.ArgumentParser(description="Console interaction with MCRIT.")
        subparsers = self.parser.add_subparsers(dest="command")
        self.parser_client = subparsers.add_parser("client")
        subparser_client = self.parser_client.add_subparsers(dest="client_command")
        self.parser_client.add_argument("--server", type=str, default=None, help="The MCRIT server to connect to (overrides dotnev/env).")
        self.parser_client.add_argument("--apitoken", type=str, default=None, help="API token to use for the connection (overrides dotnev/env).")
        subparser_client.add_parser("status")
        # client submit
        client_submit = subparser_client.add_parser("submit", help="Various ways of file submission incl. disassembly using SMDA if needed.")
        client_submit.add_argument("filepath", type=str, help="Submit the folllowing <filepath>, indicating a (file/dir).")
        client_submit.add_argument(
            "--mode",
            type=str,
            default="file",
            choices=["file", "dir", "recursive", "malpedia"],
            help="Submit a single <file> or all files in a <dir>. Use <recursive> submission for a folder structured as ./family_name/version/version/files. Synchronize <malpedia> into MCRIT. Default: <file>.",
        )
        client_submit.add_argument("-f", "--family", type=str, help="Set/Override SmdaReport with this family (only in modes: file/dir)")
        client_submit.add_argument("-v", "--version", type=str, help="Set/Override SmdaReport with this version (only in modes: file/dir)")
        client_submit.add_argument(
            "-l", "--library", action="store_true", help="Set/Override SmdaReport with the library flag (only in modes: file/dir/recursive, default: False)."
        )
        client_submit.add_argument(
            "-u",
            "--force_update",
            action="store_true",
            help="Force update of family/version/library, even if file is already in MCRIT (only in modes: file/dir/recursive, default: False).",
        )
        client_submit.add_argument("-x", "--executables_only", action="store_true", help="Only process files that are parsable PE or ELF files (default: False).")
        client_submit.add_argument("-o", "--output", type=str, help="Optionally store SMDA reports in folder OUTPUT, which is created if not existing.")
        client_submit.add_argument(
            "-s", "--smda", action="store_true", help="Do not disassemble, instead only submit files that are recognized as SMDA reports (only works with modes: file/dir)."
        )
        client_submit.add_argument("-w", "--worker", action="store_true", help="Spawn workers to process the submission (only in modes: dir/recursive/malpedia, default: False).")
        client_submit.add_argument("-t", "--worker-timeout", type=int, default=300, help="Timeout for workers to conclude the submission (default: 300 seconds).")
        # client query
        client_query = subparser_client.add_parser("query", help="Query MCRIT with a sample incl. disassembly using SMDA if needed.")
        client_query.add_argument("filepath", type=str, help="Submit the folllowing <filepath>.")
        client_query.add_argument("-a", "--base_addr", type=str, help="Set a base_addr and treat this file as mapped buffer (0x<addr> as hexadecimal int or <addr> as decimal int.")
        client_query.add_argument("-b", "--bitness", type=str, help="When processing as buffer, use this bitness ([32, 64] - default: 32 bit)")
        client_query.add_argument("-o", "--output", type=str, help="Optionally store matching report in folder OUTPUT.")
        client_query.add_argument("-s", "--smda", action="store_true", help="Assume provided input file is a SMDA report.")
        client_query.add_argument("-f", "--force-recalculation", action="store_true", help="Do not rely on cached results, instead always recalculate the matching.")
        # client import / export / search
        client_import = subparser_client.add_parser("import", help="Import of previously exported data in the MCRIT format.")
        client_import.add_argument("filepath", type=str, help="Import a given <filepath> containing MCRIT data into the storage.")
        client_export = subparser_client.add_parser("export", help="Export of data from MCRIT.")
        client_export.add_argument("filepath", type=str, help="Export the full storage into <filepath>.")
        client_export.add_argument("--sample_ids", type=str, help="Limit export to a list of comma-separated <sample_ids>.")
        client_search = subparser_client.add_parser("search", help="Search for arbitrary data based on a search string.")
        client_search.add_argument("search_term", type=str, help="Conduct a search with a given <search_term>.")
        client_queue = subparser_client.add_parser("queue", help="Inspection of the current processing queue.")
        client_queue.add_argument("--filter", type=str, help="Filter queue entries with this term.")
        self._add_queue_action_arguments(client_queue)

    def run(self):
        ARGS = self.parser.parse_args()
        # try to load .env file first
        THIS_FILE_PATH = str(os.path.abspath(__file__))
        PROJECT_ROOT = str(os.path.abspath(os.sep.join([THIS_FILE_PATH, "..", "..", ".."])))
        env_path = os.path.join(PROJECT_ROOT, ".env")
        if os.path.exists(env_path):
            load_dotenv(env_path)
        # regardless of outcome for dotenv, try to load from env
        server = os.environ.get("MCRIT_CLI_SERVER")
        apitoken = os.environ.get("MCRIT_CLI_APITOKEN")
        # always override with command line arguments
        if ARGS.server:
            server = ARGS.server
        if ARGS.apitoken:
            apitoken = ARGS.apitoken
        self.client = McritClient(server, apitoken)
        if ARGS.client_command == "status":
            self._handle_status(ARGS)
        elif ARGS.client_command == "import":
            self._handle_import(ARGS)
        elif ARGS.client_command == "export":
            self._handle_export(ARGS)
        elif ARGS.client_command == "search":
            self._handle_search(ARGS)
        elif ARGS.client_command == "queue":
            self._handle_queue(ARGS)
        elif ARGS.client_command == "query":
            self._handle_query(ARGS)
        elif ARGS.client_command == "submit":
            self._handle_submit(ARGS)
        else:
            print(self.parser_client.print_help())

    def _handle_status(self, args):
        result = self.client.getStatus(with_pichash=False)
        if result:
            print(f"DB:        {result['status']['storage_type']} - {result['status']['db_state']} | {result['status']['db_timestamp']}")
            print(f"Families:  {result['status']['num_families']}")
            print(f"Samples:   {result['status']['num_samples']}")
            print(f"Functions: {result['status']['num_functions']}")
        else:
            print("Failed to retrieve status from the server.")

    def _handle_import(self, args):
        if os.path.isfile(args.filepath):
            with open(args.filepath) as fin:
                result = self.client.addImportData(json.load(fin))
                print(result)
        else:
            print("Your <filepath> does not exist.")

    def _handle_export(self, args):
        sample_ids = None
        if args.sample_ids is not None:
            sample_ids = [int(i) for i in args.sample_ids.split(",")]
        result = self.client.getExportData(sample_ids=sample_ids)
        with open(args.filepath, "w") as fout:
            json.dump(result, fout, indent=1)
        print(f"wrote export to {args.filepath}.")

    def _handle_search(self, args):
        result = self.client.search_families(args.search_term)
        if result["search_results"]:
            print("Family Search Results")
            for family_id, entry in result["search_results"].items():
                family_entry = FamilyEntry.fromDict(entry)
                print(printable(family_entry))
            print("*" * 20)
        result = self.client.search_samples(args.search_term)
        if result["search_results"]:
            print("Sample Search Results")
            for sample_id, entry in result["search_results"].items():
                sample_entry = SampleEntry.fromDict(entry)
                print(printable(sample_entry))
            print("*" * 20)
        result = self.client.search_functions(args.search_term)
        if result["search_results"]:
            print("Function Search Results")
            for function_id, entry in result["search_results"].items():
                function_entry = FunctionEntry.fromDict(entry)
                print(printable(function_entry))

    def _handle_queue(self, args):
        if self._handle_queue_action(args):
            return
        result = self.client.getQueueData(filter=args.filter) or []
        for entry in result:
            job_id = entry.job_id
            result_id = entry.result
            created = entry.created_at if entry.created_at is not None else "-"
            started = entry.started_at if entry.started_at is not None else "-"
            finished = entry.finished_at if entry.finished_at is not None else "-"
            method = entry.parameters
            progress = entry.progress
            print(printable(f"{job_id} {result_id} | {created} {started} {finished} | {method} - {progress}"))

    def _add_queue_action_arguments(self, client_queue):
        self.parser_client_queue = client_queue
        actions = client_queue.add_mutually_exclusive_group()
        actions.add_argument(
            "--retry-failed",
            action="store_true",
            help="Rerun the failed jobs (with --filter: those matching it) that are the newest job of their task, through POST /jobs/{job_id}/rerun.",
        )
        actions.add_argument("--purge", action="store_true", help="Delete the jobs, and their results, selected by --finished-before and/or --created-before.")
        client_queue.add_argument("--method", type=str, help="Only the jobs of this method, e.g. getMatchesForSample (only with --retry-failed or --purge).")
        client_queue.add_argument(
            "--finished-before",
            type=parse_queue_cutoff,
            metavar="AGE_OR_DATE",
            help="With --purge: jobs finished before this, a duration back from now (30d, 12h, 90m) or a date (YYYY-MM-DD[THH:MM:SS], server time).",
        )
        client_queue.add_argument(
            "--created-before",
            type=parse_queue_cutoff,
            metavar="AGE_OR_DATE",
            help="With --purge: jobs created before this, in any state, queued and running ones included; same format as --finished-before.",
        )
        client_queue.add_argument("--dry-run", action="store_true", help="With --purge: print how many jobs would be deleted and delete none.")
        client_queue.add_argument("--yes", action="store_true", help="With --retry-failed or --purge: do not ask for confirmation, as needed without a terminal.")

    def _handle_queue_action(self, args):
        """Run --retry-failed or --purge and answer True, or answer False for a plain listing; a flag that needs one of them is an argparse error."""
        if not (args.retry_failed or args.purge):
            given = [
                flag for flag, value in (("--method", args.method), ("--finished-before", args.finished_before), ("--created-before", args.created_before)) if value is not None
            ]
            given += [flag for flag, value in (("--dry-run", args.dry_run), ("--yes", args.yes)) if value]
            if given:
                self.parser_client_queue.error(f"{', '.join(given)} only with --retry-failed or --purge")
            return False
        if args.retry_failed and (args.finished_before is not None or args.created_before is not None or args.dry_run):
            self.parser_client_queue.error("--finished-before, --created-before and --dry-run only with --purge")
        if args.purge and args.finished_before is None and args.created_before is None:
            self.parser_client_queue.error("--purge needs --finished-before or --created-before, it would delete every job otherwise")
        if args.purge and args.filter is not None:
            self.parser_client_queue.error("--filter does not apply to --purge, DELETE /jobs selects by method and dates only")
        # a cron job without --yes would otherwise wait for an answer nobody types
        if not (args.yes or args.dry_run) and not sys.stdin.isatty():
            sys.exit("Not confirmed: stdin is not a terminal, pass --yes to go ahead.")
        if args.retry_failed:
            self._handle_queue_retry_failed(args)
        else:
            self._handle_queue_purge(args)
        return True

    def _handle_queue_retry_failed(self, args):
        failed_jobs = self.client.getQueueData(method=args.method, state="failed", filter=args.filter)
        if failed_jobs is None:
            print("Failed to retrieve the failed jobs from the server.")
            return
        if not failed_jobs:
            print("No failed jobs to rerun.")
            return
        # a failed job stays next to its rerun, so only the newest job of a task is rerun: run twice, or
        # from cron, every failed job would be rerun again otherwise, with every rerun that failed as well
        jobs = self.client.getQueueData(method=args.method)
        if jobs is None:
            print("Failed to retrieve the queue from the server.")
            return
        jobs_by_id = {job.job_id: job for job in jobs}
        newest = {}
        for job in jobs + failed_jobs:
            key = queue_task_key(job, jobs_by_id)
            if key not in newest or queue_job_order(job) > queue_job_order(newest[key]):
                newest[key] = job
        to_rerun = []
        num_skipped = 0
        for job in failed_jobs:
            latest = newest[queue_task_key(job, jobs_by_id)]
            if latest.job_id == job.job_id:
                to_rerun.append(job)
                continue
            num_skipped += 1
            print(printable(f"already rerun: {job.job_id} {job.method} (newer job {latest.job_id}, {queue_job_state(latest)})"))
        if to_rerun and not args.yes and not confirm(f"Rerun {len(to_rerun)} failed job(s)?"):
            print("Aborted, no job was rerun.")
            return
        num_requeued = 0
        # a cross compare reruns the jobs it combined as well, so those go after it and are not rerun twice
        rerun_with_cross = {}
        for job in sorted(to_rerun, key=lambda job: queue_cross_children(job) is None):
            if job.job_id in rerun_with_cross:
                num_skipped += 1
                print(printable(f"already rerun: {job.job_id} {job.method} (with cross compare {rerun_with_cross[job.job_id]})"))
                continue
            new_job_id = self.client.requestJobRerun(job.job_id)
            if new_job_id is None:
                # a 404 or 409: gone meanwhile, no analysis (only those are rerun), or its input files are gone
                print(printable(f"not rerun: {job.job_id} {job.method}"))
                continue
            num_requeued += 1
            print(printable(f"requeued: {job.job_id} {job.method} as {new_job_id}"))
            rerun_with_cross.update((child_job_id, job.job_id) for _, child_job_id in queue_cross_children(job) or [])
        print(f"Requeued {num_requeued} of {len(failed_jobs)} failed job(s), skipped {num_skipped} already rerun.")

    def _handle_queue_purge(self, args):
        selection = " and ".join(
            f"{label} {cutoff.strftime('%Y-%m-%dT%H:%M:%S')}"
            for label, cutoff in (("created before", args.created_before), ("finished before", args.finished_before))
            if cutoff is not None
        )
        if args.method is not None:
            selection = printable(f"of method {args.method}, ") + selection
        if args.dry_run or not args.yes:
            # DELETE /jobs cannot count without deleting, so the count is taken from the listing
            jobs = self.client.getQueueData(method=args.method)
            if jobs is None:
                print("Failed to retrieve the queue from the server.")
                return
            num_selected = sum(1 for job in jobs if is_purgeable(job, created_before=args.created_before, finished_before=args.finished_before))
            if args.dry_run:
                print(f"Dry run: {num_selected} job(s) {selection} would be deleted.")
                return
            if not num_selected:
                print(f"No jobs {selection} to delete.")
                return
            if not confirm(f"Delete {num_selected} job(s) {selection}, with their results?"):
                print("Aborted, no job was deleted.")
                return
        result = self.client.deleteQueueData(method=args.method, created_before=args.created_before, finished_before=args.finished_before)
        if not isinstance(result, dict) or "num_deleted" not in result:
            print("Failed to delete the jobs on the server.")
            return
        print(f"Deleted {result['num_deleted']} job(s) {selection}.")

    def _handle_query(self, args):
        # run a number of sanity checks first
        if not os.path.exists(args.filepath):
            print("Your <filepath> does not exist.")
            return
        base_addr = None
        if args.base_addr is not None:
            try:
                if args.base_addr.startswith("0x"):
                    base_addr = int(args.base_addr, 16)
                else:
                    base_addr = int(args.base_addr)
            except ValueError:
                print("base_addr has invalid format.")
                return
        if args.bitness is not None and args.bitness not in ["32", "64"]:
            print("Invalid value for bitness provided.")
            return
        if args.output is not None and (not os.path.exists(args.output) or not os.path.isdir(args.output)):
            print("Your <output> is not a directory or does not exist.")
            return
        if args.smda:
            smda_report = SmdaReport.fromFile(args.filepath)
            job_id = self.client.requestMatchesForSmdaReport(smda_report, force_recalculation=args.force_recalculation)
        else:
            if base_addr:
                job_id = self.client.requestMatchesForMappedBinary(
                    readFileContent(args.filepath), disassemble_locally=False, base_address=base_addr, force_recalculation=args.force_recalculation
                )
            else:
                job_id = self.client.requestMatchesForUnmappedBinary(readFileContent(args.filepath), disassemble_locally=False, force_recalculation=args.force_recalculation)
        # the job id is whatever the server answered and names the report file written below,
        # so a server, or anyone answering for it, could otherwise place that file anywhere
        if not isinstance(job_id, str) or re.fullmatch("[0-9a-fA-F]{24}", job_id) is None:
            print(f"The server did not answer with a job id: {printable(repr(job_id))}")
            return
        print(f"Started job: {job_id}, waiting for result...")
        compact_result_dict = self.client.awaitResult(job_id, sleep_time=2, compact=True)
        if args.output is not None:
            with open(args.output + os.sep + f"{job_id}.json", "w") as fout:
                json.dump(compact_result_dict, fout, indent=1)
        result = MatchingResult.fromDict(compact_result_dict)
        print(f"| {'Family':>30} | {'Version':>20} | {'Sample':>6} | {'SHA256':>8} | {'Func':>5} | {'Min':>5} | {'Pic':>5} | {'Lib':>5} | {'Direct':>13} | {'Freq':>13} |")
        print(
            "|" + "-" * 32 + "|" + "-" * 22 + "|" + "-" * 8 + "|" + "-" * 10 + "|" + "-" * 7 + "|" + "-" * 7 + "|" + "-" * 7 + "|" + "-" * 7 + "|" + "-" * 15 + "|" + "-" * 15 + "|"
        )
        for family_result in result.getBestSampleMatchesPerFamily(limit=20, malware_only=True):
            # escaped before padding to keep the columns aligned, the whole line again below
            result_line = f"| {printable(family_result.family):>30} | "
            result_line += f"{printable(family_result.version):>20} | "
            result_line += f"{family_result.sample_id:>6} | "
            result_line += f"{family_result.sha256[:8]} | "
            result_line += f"{family_result.num_functions:>5} | "
            result_line += f"{family_result.matched_functions_minhash:>5} | "
            result_line += f"{family_result.matched_functions_pichash:>5} | "
            result_line += f"{family_result.matched_functions_library:>5} | "
            result_line += f"{family_result.matched_percent_score_weighted:>6.2f} {family_result.matched_percent_nonlib_score_weighted:>6.2f} | "
            result_line += f"{family_result.matched_percent_frequency_weighted:>6.2f} {family_result.matched_percent_nonlib_frequency_weighted:>6.2f} | "
            # the sha256 and statistics of a submitted report or an import are as free as its family
            print(printable(result_line))

    def _handle_submit(self, args):
        # file paths need not be valid UTF-8 (a CP1251 archive member, say): under a locale whose stdout is strict
        # (en_US.UTF-8, unlike C.UTF-8) printing one raised UnicodeEncodeError and ended the whole bulk run
        for stream in (sys.stdout, sys.stderr):
            if isinstance(stream, io.TextIOWrapper) and stream.errors == "strict":
                stream.reconfigure(errors="backslashreplace")
        # run a number of sanity checks first
        if not os.path.exists(args.filepath):
            print("Your <filepath> does not exist.")
            return
        args.filepath = os.path.abspath(args.filepath)
        if args.mode == "file" and not os.path.isfile(args.filepath):
            print("Mode <file> only works when <filepath> is a file.")
            return
        if args.mode in ["dir", "recursive", "malpedia"] and not os.path.isdir(args.filepath):
            print("Modes <dir|recursive|malpedia> only work when <filepath> is a directory.")
            return
        if args.output is not None and (not os.path.exists(args.output) or not os.path.isdir(args.output)):
            print("Your <output> is not a directory or does not exist.")
            return
        if args.smda and args.mode in ["recursive", "malpedia"]:
            print("Modes <recursive|malpedia> are not compatible with SMDA report loading.")
            return
        if args.worker and args.mode not in ["dir", "recursive", "malpedia"]:
            print("Mode <worker> only works with modes: dir/recursive/malpedia.")
            return
        # behavior according to the modes offered
        if args.mode == "file":
            self._handle_submit_file(args)
        if args.mode == "dir":
            self._handle_submit_dir(args)
        if args.mode == "recursive":
            self._handle_submit_recursive(args)
        if args.mode == "malpedia":
            self._handle_submit_malpedia(args)

    def _update_sample_metadata(self, sample_entry, family, version, library):
        # a family or version of None keeps MCRIT's
        sample_id = sample_entry.sample_id
        update_required = False
        modified_family = family if family is not None else sample_entry.family
        modified_version = version if version is not None else sample_entry.version
        modified_is_library = True if library else sample_entry.is_library
        if family is not None and family != sample_entry.family:
            update_required = True
        if version is not None and version != sample_entry.version:
            update_required = True
        if library and not sample_entry.is_library:
            update_required = True
        if update_required:
            print(f"UPDATING: Sample ID {sample_entry.sample_id} with SHA256: {sample_entry.sha256} - updating family/version/library.")
            self.client.modifySample(sample_id, family_name=modified_family, version=modified_version, is_library=modified_is_library)

    def _addReport(self, smda_report, filepath):
        # a report without functions would only add an empty sample, which dir mode already skipped
        if not smda_report.xcfg:
            print(f"SKIPPING: {filepath} - SMDA found no functions.")
            return
        print(smda_report)
        self.client.addReport(smda_report)

    def _handle_submit_file(self, args):
        smda_report = None
        if args.smda:
            # MCRIT knows the sample by the sha256 its report names, as in dir mode, not by the report's own
            smda_report = getSmdaReportFromFilepath(args, args.filepath)
            if not smda_report:
                return
            sample_sha256 = smda_report.sha256
        else:
            sample_sha256 = sha256(readFileContent(args.filepath))
        sample_entry = self.client.getSampleBySha256(sample_sha256)
        if sample_entry:
            if args.force_update and smda_report:
                # as in dir mode, a report updates its sample to what it would have been submitted as, and
                # getSmdaReportFromFilepath has already put --family and --version in it; empty keeps MCRIT's
                self._update_sample_metadata(sample_entry, smda_report.family or None, smda_report.version or None, args.library)
            elif args.force_update:
                self._update_sample_metadata(sample_entry, args.family, args.version, args.library)
            else:
                print(f"SKIPPING: {args.filepath} - already in MCRIT.")
            return
        if smda_report is None:
            smda_report = getSmdaReportFromFilepath(args, args.filepath)
        if smda_report:
            self._addReport(smda_report, args.filepath)

    def _handle_submit_dir(self, args):
        mcrit_sample_entries = self.client.getSamples() or {}
        mcrit_samples_by_sha256 = {}
        for sample_id, sample_entry in mcrit_sample_entries.items():
            mcrit_samples_by_sha256[sample_entry.sha256] = sample_entry
        for filename in os.listdir(args.filepath):
            filepath = os.sep.join([args.filepath, filename])
            if os.path.isfile(filepath):
                if args.worker:
                    submitViaSubprocess(args, filepath)
                else:
                    sample_sha256 = sha256(readFileContent(filepath))
                    if args.smda:
                        if not is_smda_report(filepath):
                            print(f"Skipping a file not recognized as SMDA report: {filepath}")
                            continue
                        primary_meta = get_primary_smda_meta_data(filepath)
                        if not primary_meta:
                            print(f"Skipping a file that where SMDA meta data extraction failed: {filepath}")
                            continue
                        if primary_meta["sha256"] in mcrit_samples_by_sha256:
                            if args.force_update:
                                # a report updates its sample to what it would have been submitted as: its own family
                                # and version unless --family or --version is given, where empty keeps MCRIT's
                                family = args.family if args.family is not None else primary_meta["family"]
                                version = args.version if args.version is not None else primary_meta["version"]
                                self._update_sample_metadata(mcrit_samples_by_sha256[primary_meta["sha256"]], family or None, version or None, args.library)
                                continue
                            if (
                                primary_meta["family"] is not None
                                and primary_meta["family"] == mcrit_samples_by_sha256[primary_meta["sha256"]].family
                                and primary_meta["version"] is not None
                                and primary_meta["version"] == mcrit_samples_by_sha256[primary_meta["sha256"]].version
                            ):
                                print(
                                    printable(
                                        f"SKIPPING: {os.path.basename(filepath)} - with SHA256: {primary_meta['sha256']} - already in MCRIT as ({primary_meta['family']}|{primary_meta['version']})."
                                    )
                                )
                                continue
                            else:
                                print(
                                    printable(
                                        f"WARNING/SKIPPING: SHA256: {primary_meta['sha256']} - already in MCRIT but different family/version (FILE: ({primary_meta['family']}|{primary_meta['version']}) - MCRIT: ({mcrit_samples_by_sha256[primary_meta['sha256']].family}|{mcrit_samples_by_sha256[primary_meta['sha256']].version})."
                                    )
                                )
                                continue
                    elif sample_sha256 in mcrit_samples_by_sha256:
                        sample_entry = mcrit_samples_by_sha256[sample_sha256]
                        if args.force_update:
                            self._update_sample_metadata(sample_entry, args.family, args.version, args.library)
                        else:
                            print(f"SKIPPING: {filepath} - already in MCRIT.")
                        continue
                    smda_report = getSmdaReportFromFilepath(args, filepath)
                    if smda_report:
                        self._addReport(smda_report, filepath)

    def _handle_submit_recursive(self, args):
        mcrit_samples = self.client.getSamples() or {}
        mcrit_samples_by_sha256 = {}
        for sample_id, sample in mcrit_samples.items():
            mcrit_samples_by_sha256[sample.sha256] = sample
        for root, subdir, files in sorted(os.walk(args.filepath)):
            folder_relative_path = getFolderFilePath(args.filepath, root)
            for filename in files:
                filepath = os.sep.join([root, filename])
                if os.path.isfile(filepath):
                    # a file in the root itself has no family folder, and getFamilyName("") would
                    # answer the first folder of the working directory
                    family_name = getFamilyName(folder_relative_path) if folder_relative_path else ""
                    version = getSampleVersion(folder_relative_path, family_name)
                    sample_entry = mcrit_samples_by_sha256.get(sha256(readFileContent(filepath)))
                    if sample_entry:
                        if args.force_update:
                            # the folders name family and version, and what none names, MCRIT keeps:
                            # both for a file in the root, the version for one in a family folder
                            self._update_sample_metadata(sample_entry, family_name or None, version or None, args.library)
                        else:
                            print(f"SKIPPING: {filepath} - already in MCRIT.")
                        continue
                    print("Processing file: ", filepath, " as ", family_name, "|", version)
                    if args.worker:
                        args.family = family_name
                        args.version = version
                        submitViaSubprocess(args, filepath)
                    else:
                        smda_report = getSmdaReportFromFilepath(args, filepath)
                        if smda_report:
                            smda_report.family = family_name
                            smda_report.version = version
                            print(filepath)
                            self._addReport(smda_report, filepath)

    def _handle_submit_malpedia(self, args):
        # verify that we have a malpedia root
        malpedia_root = os.path.abspath(args.filepath)
        malpedia_root = malpedia_root.rstrip("/")
        if not malpedia_root.endswith("malpedia"):
            print("Error: You pointing to a folder named differently than 'malpedia'.")
            return
        if "malpedia.bib" not in os.listdir(malpedia_root):
            print("Error: 'malpedia.bib' is missing in that folder, are you sure you are poniting to a Malpedia repository?")
            return
        # get current status of all samples in MCRIT
        mcrit_samples = self.client.getSamples() or {}
        mcrit_samples_by_filename = {}
        for sample_id, sample in mcrit_samples.items():
            # verify that filename has malpedia format (starts with sha256 and _unpacked/_dump)
            if sample.filename in mcrit_samples_by_filename:
                print(printable(f"WARNING: filename {sample.filename} appears to exist more than once in your MCRIT instance, now using SHA256 {sample.sha256[:8]}."))
            mcrit_samples_by_filename[sample.filename] = sample
        # get all unpacked/dumped files and their family/version by crawling given Malpedia location
        malpedia_samples_by_filename = self._getMalpediaSamplesByFilename(malpedia_root)
        # use submission filenames within MCRIT to check for presence of files and verify their family/version identity
        for filename, malpedia_info in malpedia_samples_by_filename.items():
            malpedia_family = malpedia_info["family"]
            malpedia_version = malpedia_info["version"]
            malpedia_filepath = malpedia_info["filepath"]
            if filename in mcrit_samples_by_filename:
                mcrit_family = mcrit_samples_by_filename[filename].family
                mcrit_version = mcrit_samples_by_filename[filename].version
                # warn about files were family/version mismatches.
                if malpedia_family != mcrit_family or malpedia_version != mcrit_version:
                    print(printable(f"WARNING: Sample {mcrit_samples_by_filename[filename].sample_id} with filename {filename} has different family/version information: "))
                    print(f"* Malpedia: {malpedia_family}|{malpedia_version}")
                    print(printable(f"* MCRIT: {mcrit_family}|{mcrit_version}"))
            # directly add all files in Malpedia but missing in MCRIT
            else:
                if args.worker:
                    args.family = malpedia_family
                    args.version = malpedia_version
                    submitViaSubprocess(args, malpedia_filepath)
                else:
                    smda_report = getSmdaReportFromFilepath(args, malpedia_filepath)
                    if smda_report:
                        smda_report.family = malpedia_family
                        smda_report.version = malpedia_version
                        print(malpedia_filepath)
                        self._addReport(smda_report, malpedia_filepath)
        # warn about files that appear deleted because not present in Malpedia but in MCRIT (based on name schema)
        for filename, mcrit_sample in mcrit_samples_by_filename.items():
            if self._isMalpediaFilename(filename) and filename not in malpedia_samples_by_filename:
                print(
                    printable(
                        f"WARNING: Sample {mcrit_sample.sample_id} with filename {filename} ({mcrit_sample.family}|{mcrit_sample.version}) present in MCRIT but not in Malpedia?"
                    )
                )

    def _getMalpediaSamplesByFilename(self, malpedia_root):
        malpedia_samples_by_filename = {}
        for root, subdir, files in sorted(os.walk(malpedia_root)):
            if "win." not in root or "elf." in root:
                continue
            folder_relative_path = getFolderFilePath(malpedia_root, root)
            for filename in sorted(files):
                if self._isMalpediaFilename(filename):
                    filepath = root + os.sep + filename
                    sample_family = getFamilyName(folder_relative_path)
                    malpedia_samples_by_filename[filename] = {
                        "filename": filename,
                        "filepath": filepath,
                        "family": sample_family,
                        "version": getSampleVersion(folder_relative_path, sample_family),
                    }
        return malpedia_samples_by_filename

    def _isMalpediaFilename(self, filename):
        # <sha256>_unpacked, or a dump: _dump_0x..., _dump7_0x..., _dump10_0x..., maybe labelled (#280)
        malpedia_file_pattern = re.compile(r"^[0-9a-f]{64}_(unpacked|dump\d*_0x[0-9a-fA-F]{8,16}(?![0-9a-fA-F]))")
        return re.search(malpedia_file_pattern, filename)
