import unittest

from app import app


class DeploymentPrefixTests(unittest.TestCase):
    def test_manage_tasks_links_use_forwarded_prefix(self):
        with app.test_client() as client:
            response = client.get("/", headers={"X-Forwarded-Prefix": "/apps/infraops"})

        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('href="/apps/infraops/packager"', html)
        self.assertIn('href="/apps/infraops/vibe-code"', html)

    def test_vibe_code_form_uses_forwarded_prefix_for_actions(self):
        with app.test_client() as client:
            response = client.get("/vibe-code", headers={"X-Forwarded-Prefix": "/apps/infraops"})

        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('href="/apps/infraops/"', html)
        self.assertIn('href="/apps/infraops/vibe-code/admin"', html)
        self.assertIn('action="/apps/infraops/vibe-code/upload"', html)


if __name__ == "__main__":
    unittest.main()
