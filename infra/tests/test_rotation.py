import importlib.util
import json
import os
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

SOURCE = Path(__file__).resolve().parents[2] / "modules/security-baseline/rotation/rotation.py"
spec = importlib.util.spec_from_file_location("fleetsec_rotation", SOURCE)
rotation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rotation)


class RotationTests(unittest.TestCase):
    def setUp(self):
        self.environment = patch.dict(os.environ, {
            "APP_SECRET_ARN": "arn:example:app", "MASTER_SECRET_ARN": "arn:example:master",
            "DB_HOST": "db.example.invalid", "DB_NAME": "fleetsec",
            "ECS_CLUSTER": "fleetsec", "ECS_SERVICE": "fleetsec-api",
        })
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.sm, self.ecs = Mock(), Mock()
        self.sm.describe_secret.return_value = {"RotationEnabled": True, "VersionIdsToStages": {"new": ["AWSPENDING"], "old": ["AWSCURRENT"]}}
        self.sm.exceptions.ResourceNotFoundException = type("NotFound", (Exception,), {})
        self.client = patch.object(rotation, "client", side_effect=lambda service: self.sm if service == "secretsmanager" else self.ecs)
        self.client.start()
        self.addCleanup(self.client.stop)
        self.pending = {"engine": "postgres", "host": "db.example.invalid", "port": 5432,
                        "dbname": "fleetsec", "username": "fleetsec_app", "password": "FICTITIOUS-UNIT-TEST-PLACEHOLDER-ONLY"}
        self.event = {"SecretId": "arn:example:app", "ClientRequestToken": "new"}

    def invoke(self, step):
        rotation.handler({**self.event, "Step": step}, None)

    def test_rejects_foreign_secret_and_unregistered_token(self):
        for change in [{"SecretId": "other"}, {"ClientRequestToken": "forged"}]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                rotation.handler({**self.event, **change, "Step": "createSecret"}, None)
        self.sm.put_secret_value.assert_not_called()

    def test_create_is_idempotent(self):
        self.sm.get_secret_value.return_value = {"SecretString": json.dumps(self.pending)}
        self.invoke("createSecret")
        self.sm.put_secret_value.assert_not_called()

    def test_create_generates_only_at_runtime(self):
        self.sm.get_secret_value.side_effect = self.sm.exceptions.ResourceNotFoundException
        with patch.object(rotation.secrets, "token_urlsafe", return_value=self.pending["password"]):
            self.invoke("createSecret")
        args = self.sm.put_secret_value.call_args.kwargs
        self.assertEqual(args["VersionStages"], ["AWSPENDING"])
        self.assertEqual(json.loads(args["SecretString"]), self.pending)

    def test_rejects_pending_target_substitution(self):
        for field in ["host", "username", "dbname"]:
            self.sm.get_secret_value.return_value = {"SecretString": json.dumps({**self.pending, field: "attacker"})}
            with self.subTest(field=field), self.assertRaises(ValueError), patch.object(rotation, "connect") as connection:
                self.invoke("setSecret")
            connection.assert_not_called()

    def test_sets_password_and_only_runtime_privileges(self):
        self.sm.get_secret_value.side_effect = [
            {"SecretString": json.dumps(self.pending)},
            {"SecretString": json.dumps({"username": "fleetsec_admin", "password": "FICTITIOUS"})},
        ]
        db = Mock()
        db.run.return_value = []
        with patch.object(rotation, "connect", return_value=db):
            self.invoke("setSecret")
        statements = [call.args[0] for call in db.run.call_args_list]
        self.assertTrue(any("NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION" in sql for sql in statements))
        self.assertFalse(any("GRANT ALL" in sql or "GRANT CREATE" in sql for sql in statements))
        self.assertTrue(any("ALTER DEFAULT PRIVILEGES FOR ROLE fleetsec_admin" in sql for sql in statements))
        db.close.assert_called_once()

    def test_tests_new_database_connection(self):
        self.sm.get_secret_value.return_value = {"SecretString": json.dumps(self.pending)}
        db = Mock()
        db.run.return_value = [["fleetsec_app"]]
        with patch.object(rotation, "connect", return_value=db) as connect:
            self.invoke("testSecret")
        connect.assert_called_once_with(self.pending)
        db.close.assert_called_once()

    def test_finish_promotes_then_restarts_ecs(self):
        self.sm.get_secret_value.return_value = {"SecretString": json.dumps(self.pending)}
        self.invoke("finishSecret")
        self.sm.update_secret_version_stage.assert_called_once_with(SecretId="arn:example:app", VersionStage="AWSCURRENT", MoveToVersionId="new", RemoveFromVersionId="old")
        self.ecs.update_service.assert_called_once_with(cluster="fleetsec", service="fleetsec-api", forceNewDeployment=True)

    def test_retry_finish_recovers_failed_rollout(self):
        self.sm.describe_secret.return_value["VersionIdsToStages"] = {"new": ["AWSCURRENT"]}
        self.invoke("finishSecret")
        self.ecs.update_service.assert_called_once()
        self.sm.update_secret_version_stage.assert_not_called()

    def test_tls_verifies_hostname(self):
        context = Mock()
        with patch.object(rotation.ssl, "create_default_context", return_value=context) as tls, patch.object(rotation, "Connection") as connection:
            rotation.connect(self.pending)
        self.assertTrue(tls.call_args.kwargs["cafile"].endswith("rds-ca.pem"))
        self.assertIs(connection.call_args.kwargs["ssl_context"], context)


if __name__ == "__main__":
    unittest.main()
