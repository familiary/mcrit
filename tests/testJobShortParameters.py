import json
import unittest

from mcrit.queue.LocalQueue import Job


class JobShortParametersTest(unittest.TestCase):
    def test_short_parameters_are_never_longer_than_the_parameters(self):
        for num_ids in range(1, 60):
            job = Job({"_id": "job", "payload": {"method": "getMatchesCross", "params": json.dumps({"0": list(range(num_ids))})}}, None)
            with self.subTest(length=len(job.parameters)):
                if len(job.parameters) <= 111:
                    self.assertEqual(job.parameters, job.short_parameters)
                else:
                    self.assertEqual(job.parameters[:107] + "...)", job.short_parameters)


if __name__ == "__main__":
    unittest.main()
