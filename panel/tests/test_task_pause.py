import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import engine


class TaskPauseTests(unittest.TestCase):
    def test_pause_cancels_tasks_and_blocks_new_enqueue(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = Path(directory) / "settings.json"
            queued = {"id": 1, "kind": "scan", "status": "queued", "log": []}
            running = {"id": 2, "kind": "health", "status": "running", "log": []}
            update = {"id": 3, "kind": "update", "status": "running", "log": []}
            with patch.object(engine, "SETTINGS_FILE", str(settings)), \
                 patch.object(engine, "_tasks", [queued, running, update]), \
                 patch.object(engine, "_tlog"):
                summary = engine.pause_all_tasks()
                self.assertTrue(engine.tasks_paused())
                self.assertEqual(summary["cancelled"], 1)
                self.assertEqual(summary["stopping"], 1)
                self.assertEqual(summary["uninterruptible"], 1)
                self.assertEqual(queued["status"], "cancelled")
                self.assertTrue(running["cancel"])
                self.assertFalse(update.get("cancel"))
                with self.assertRaises(engine.TaskQueuePaused):
                    engine.enqueue("scan", "paused", ["example.com"])
                engine.set_tasks_paused(False)
                self.assertFalse(engine.tasks_paused())


if __name__ == "__main__":
    unittest.main()
