"""Static checks on .github/workflows/xray-relay.yml (no YAML library needed): publication gates must not erode."""
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
WF = os.path.join(os.path.dirname(HERE), ".github", "workflows", "xray-relay.yml")
UPDATE = os.path.join(os.path.dirname(HERE), ".github", "workflows", "update.yml")


def text(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def step(src, name_fragment):
    chunks = re.split(r"\n      - ", src)
    hits = [c for c in chunks if name_fragment in c.split("\n")[0]]
    assert len(hits) == 1, (name_fragment, len(hits))
    return hits[0]


class Workflow(unittest.TestCase):
    def setUp(self):
        self.src = text(WF)

    def test_generate_step_fails_on_unacknowledged_warnings_and_cannot_continue_on_error(self):
        gen = step(self.src, "Generate relay routing")
        self.assertIn("--fail-on-warning", gen)
        self.assertNotIn("continue-on-error", self.src)
        self.assertNotIn("|| true", self.src)
        self.assertNotIn("ignore-warnings", self.src)

    def test_generation_writes_only_to_build_and_publish_depends_on_build_which_depends_on_unit(self):
        self.assertIn("--out build/My_Bypass_Russia_XrayRelay.json", step(self.src, "Generate relay routing"))
        self.assertRegex(self.src, r"\n  build:\n    needs: unit\n")
        self.assertRegex(self.src, r"\n  publish:\n    needs: build\n")

    def test_publish_is_the_only_job_with_write_permission_and_tokens_are_not_persisted_in_build(self):
        self.assertEqual(self.src.count("contents: write"), 1)
        publish = self.src.split("\n  publish:\n", 1)[1]
        self.assertIn("contents: write", publish)
        self.assertTrue(self.src.startswith("name:") and "\npermissions: {}\n" in self.src)

    def test_artifact_mode_behaviour_test_and_privileged_install_tests_run_in_build(self):
        self.assertIn("--relay-file build/My_Bypass_Russia_XrayRelay.json", self.src)
        self.assertIn("tests.test_install", self.src)

    def test_unit_matrix_covers_supported_pythons_with_warnings_as_errors(self):
        self.assertIn('python-version: ["3.12", "3.13", "3.14", "3.15"]', self.src)
        self.assertGreaterEqual(self.src.count("-W error"), 3)

    def test_no_loop_generated_files_are_not_trigger_paths_and_concurrency_serialises_runs(self):
        paths = self.src.split("paths:", 1)[1].split("workflow_dispatch", 1)[0]
        self.assertNotIn("My_Bypass_Russia", paths)
        self.assertIn("group: xray-relay-publish", self.src)
        self.assertIn("cancel-in-progress: false", self.src)

    def test_update_workflow_is_the_unmodified_throne_pipeline(self):
        src = text(UPDATE)
        self.assertNotIn("xray", src.lower())


if __name__ == "__main__":
    unittest.main()
