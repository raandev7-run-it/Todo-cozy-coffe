import os
import sqlite3
import tempfile
import unittest
import uuid
from pathlib import Path


_test_directory = tempfile.TemporaryDirectory(prefix="cozy-cafe-tests-")
os.environ["DATABASE_PATH"] = str(Path(_test_directory.name) / "test.sqlite3")
os.environ["SESSION_SECRET"] = "cozy-cafe-test-only-secret"

from main import DATABASE_PATH, app  # noqa: E402


class AuthenticationAndPrivacyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.config.update(TESTING=True)

    @classmethod
    def tearDownClass(cls):
        _test_directory.cleanup()

    def setUp(self):
        self.clients = []
        self.usernames = []

    def tearDown(self):
        connection = sqlite3.connect(DATABASE_PATH)
        connection.execute("PRAGMA foreign_keys = ON")
        for username in self.usernames:
            connection.execute("DELETE FROM users WHERE username = ?", (username,))
        connection.commit()
        connection.close()

    def new_client(self):
        client = app.test_client()
        client.get("/")
        self.clients.append(client)
        return client

    @staticmethod
    def csrf(client):
        with client.session_transaction() as session:
            return session["csrf_token"]

    def create_account(self, display_name):
        client = self.new_client()
        username = f"test_{uuid.uuid4().hex[:12]}"
        password = "cozy-test-password-2026"
        response = client.post(
            "/api/auth/signup",
            json={"name": display_name, "username": username, "password": password},
            headers={"X-CSRF-Token": self.csrf(client)},
        )
        self.assertEqual(response.status_code, 200, response.get_json())
        self.usernames.append(username)
        return client, username, password

    def test_workspace_requires_an_authenticated_session(self):
        client = self.new_client()
        self.assertEqual(client.get("/api/state").status_code, 401)
        self.assertEqual(client.get("/api/community").status_code, 401)

    def test_duplicate_usernames_and_password_policy_are_enforced(self):
        client, username, _password = self.create_account("Test User")
        duplicate = client.post(
            "/api/auth/signup",
            json={"name": "Another User", "username": username, "password": "another-test-password"},
            headers={"X-CSRF-Token": self.csrf(client)},
        )
        self.assertEqual(duplicate.status_code, 409)
        weak = client.post(
            "/api/auth/signup",
            json={"name": "Weak User", "username": f"{username}_weak", "password": "short"},
            headers={"X-CSRF-Token": self.csrf(client)},
        )
        self.assertEqual(weak.status_code, 400)

    def test_accounts_cannot_read_each_others_private_state(self):
        alice, alice_name, _ = self.create_account("Alice")
        bob, bob_name, _ = self.create_account("Bob")
        state = alice.get("/api/state").get_json()["state"]
        state["daymark.tasks.v1"] = [
            {"id": "task-1", "name": "Private draft", "completed": False}
        ]
        state["daymark.habits.v1"] = [{"id": "habit-1", "name": "Private habit"}]
        saved = alice.put(
            "/api/state",
            json={"state": state},
            headers={"X-CSRF-Token": self.csrf(alice)},
        )
        self.assertEqual(saved.status_code, 200)
        self.assertEqual(bob.get("/api/state").get_json()["state"]["daymark.tasks.v1"], [])
        self.assertEqual(bob.get("/api/community").get_json()["profiles"], [])

        shared_profile = alice.patch(
            "/api/profile",
            json={"profilePrivacy": "public", "tasksPrivacy": "public", "habitsPrivacy": "private"},
            headers={"X-CSRF-Token": self.csrf(alice)},
        )
        self.assertEqual(shared_profile.status_code, 200)
        visible = bob.get("/api/community").get_json()["profiles"]
        alice_card = next(profile for profile in visible if profile["username"] == alice_name)
        self.assertEqual(alice_card["tasks"][0]["name"], "Private draft")
        self.assertEqual(alice_card["habits"], [])
        self.assertNotIn(bob_name, [profile["username"] for profile in visible])

        private_again = alice.patch(
            "/api/profile",
            json={"profilePrivacy": "private"},
            headers={"X-CSRF-Token": self.csrf(alice)},
        )
        self.assertEqual(private_again.status_code, 200)
        self.assertEqual(bob.get("/api/community").get_json()["profiles"], [])

    def test_logout_revokes_the_database_session(self):
        client, _username, _password = self.create_account("Logout User")
        response = client.post(
            "/api/auth/logout",
            headers={"X-CSRF-Token": self.csrf(client)},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(client.get("/api/state").status_code, 401)


if __name__ == "__main__":
    unittest.main()
