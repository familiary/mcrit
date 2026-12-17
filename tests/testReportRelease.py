import json
import os
import unittest
from unittest.mock import MagicMock, patch

from smda.common.SmdaReport import SmdaReport, SmdaReportReleasedError

from mcrit.client.McritConsole import McritConsole
from mcrit.index.MinHashIndex import MinHashIndex
from mcrit.storage.StorageFactory import StorageFactory
from mcrit.Worker import Worker

from .context import config

REPORT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "example_report.smda")


def _report(sha256):
    with open(REPORT_PATH) as fjson:
        report = SmdaReport.fromDict(json.load(fjson))
    assert report is not None
    report.sha256 = sha256
    return report


class ReportReleaseTest(unittest.TestCase):
    """#324: a report is released once it is stored, and what was stored outlives it"""

    def _addBinarySample(self, storage, report):
        worker = Worker(queue=MagicMock(), config=config, storage=storage)
        with patch("mcrit.Worker.Disassembler") as disassembler:
            disassembler.return_value.disassembleUnmappedBuffer.return_value = report
            return worker.addBinarySample(b"MZ", "a.exe", "fam", "1", False, None, None)

    def test_the_worker_releases_the_report_it_stored(self):
        storage = StorageFactory.getStorage(config)
        report = _report(64 * "a")
        expected = {function.offset: function.toDict() for function in report.getFunctions()}
        result = self._addBinarySample(storage, report)
        self.assertTrue(report.is_released)
        with self.assertRaises(SmdaReportReleasedError):
            report.toDict()
        # MemoryStorage keeps each function's toDict(), which shares the reference dicts with
        # the function: release() drops the function's references to them, it does not empty them
        stored = storage.getFunctionsBySampleId(result["sample_info"]["sample_id"])
        self.assertEqual(expected, {function_entry.offset: function_entry.xcfg for function_entry in stored})

    def test_the_worker_releases_the_report_when_storing_fails(self):
        storage = MagicMock()
        storage.getSampleBySha256.return_value = None
        storage.addSmdaReport.side_effect = RuntimeError("storage down")
        report = _report(64 * "b")
        with self.assertRaises(RuntimeError):
            self._addBinarySample(storage, report)
        self.assertTrue(report.is_released)

    def test_a_submitted_report_is_released_once_stored(self):
        index = MinHashIndex(config)
        report = _report(64 * "c")
        expected = {function.offset: function.toDict() for function in report.getFunctions()}
        handed = []
        add_report = index.addReport
        with patch.object(index, "addReport", side_effect=lambda smda_report, **kwargs: handed.append(smda_report) or add_report(smda_report, **kwargs)):
            result = index.addReportJson(report.toDict(), calculate_hashes=False)
        self.assertTrue(handed[0].is_released)
        stored = index.getStorage().getFunctionsBySampleId(result["sample_info"]["sample_id"])
        self.assertEqual(expected, {function_entry.offset: function_entry.xcfg for function_entry in stored})

    def test_the_console_releases_each_report_it_sent(self):
        console = McritConsole()
        console.client = MagicMock()
        report = _report(64 * "d")
        with patch("builtins.print"):
            console._addReport(report, "a.exe")
        console.client.addReport.assert_called_once_with(report)
        self.assertTrue(report.is_released)
        report = _report(64 * "e")
        console.client.addReport.side_effect = ConnectionError("server gone")
        with patch("builtins.print"), self.assertRaises(ConnectionError):
            console._addReport(report, "a.exe")
        self.assertTrue(report.is_released)


if __name__ == "__main__":
    unittest.main()
