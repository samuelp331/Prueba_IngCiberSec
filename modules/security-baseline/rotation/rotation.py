"""Secrets Manager four-step rotation. Never logs credential values or SQL.

All connection coordinates and user names are fixed, not trusted from an event.
Single-user rotation: existing sessions survive; new connections can fail until
the forced ECS rollout completes. See infra/README.md for recovery and acceptance.
"""
import json
import os
from pathlib import Path
import secrets
import ssl

import boto3
from pg8000.native import Connection, identifier, literal

USER = "fleetsec_app"


def client(service):
    return boto3.client(service)


def credentials(sm, secret_id, **version):
    return json.loads(sm.get_secret_value(SecretId=secret_id, **version)["SecretString"])


def connect(value):
    context = ssl.create_default_context(cafile=str(Path(__file__).with_name("rds-ca.pem")))
    return Connection(user=value["username"], password=value["password"],
                      host=os.environ["DB_HOST"], database=os.environ["DB_NAME"],
                      port=5432, ssl_context=context, timeout=15)


def validate_pending(value):
    expected = {"username": USER, "host": os.environ["DB_HOST"],
                "dbname": os.environ["DB_NAME"], "port": 5432, "engine": "postgres"}
    if any(value.get(k) != v for k, v in expected.items()):
        raise ValueError("Pending credential does not match the configured database/user")
    if not isinstance(value.get("password"), str) or len(value["password"]) < 32:
        raise ValueError("Invalid pending credential")


def rollout():
    client("ecs").update_service(cluster=os.environ["ECS_CLUSTER"],
                                 service=os.environ["ECS_SERVICE"], forceNewDeployment=True)


def handler(event, context):
    secret_id = event["SecretId"]
    token = event["ClientRequestToken"]
    step = event["Step"]
    if secret_id != os.environ["APP_SECRET_ARN"]:
        raise ValueError("Unexpected secret")
    if step not in {"createSecret", "setSecret", "testSecret", "finishSecret"}:
        raise ValueError("Unexpected rotation step")
    sm = client("secretsmanager")
    metadata = sm.describe_secret(SecretId=secret_id)
    if not metadata.get("RotationEnabled"):
        raise ValueError("Rotation is disabled")
    stages = metadata.get("VersionIdsToStages", {})
    if token not in stages:
        raise ValueError("Token not registered by Secrets Manager")
    if "AWSCURRENT" in stages[token]:
        if step == "finishSecret":
            rollout()  # Recover when promotion succeeded but the previous rollout request failed.
        return
    if "AWSPENDING" not in stages[token]:
        raise ValueError("Token is not pending")
    if step == "createSecret":
        try:
            pending = credentials(sm, secret_id, VersionId=token, VersionStage="AWSPENDING")
            validate_pending(pending)
        except sm.exceptions.ResourceNotFoundException:
            pending = {"engine": "postgres", "host": os.environ["DB_HOST"], "port": 5432,
                       "dbname": os.environ["DB_NAME"], "username": USER,
                       "password": secrets.token_urlsafe(36)}
            sm.put_secret_value(SecretId=secret_id, ClientRequestToken=token,
                                SecretString=json.dumps(pending), VersionStages=["AWSPENDING"])
        return
    pending = credentials(sm, secret_id, VersionId=token, VersionStage="AWSPENDING")
    validate_pending(pending)
    if step == "setSecret":
        master = credentials(sm, os.environ["MASTER_SECRET_ARN"], VersionStage="AWSCURRENT")
        if master.get("username") != "fleetsec_admin":
            raise ValueError("Unexpected administrative user")
        db = connect(master)
        try:
            exists = db.run("SELECT 1 FROM pg_roles WHERE rolname = :user", user=USER)
            if not exists:
                db.run(f"CREATE ROLE {identifier(USER)} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION")
            db.run(f"ALTER ROLE {identifier(USER)} WITH PASSWORD {literal(pending['password'])}")
            db.run(f"GRANT CONNECT ON DATABASE {identifier(os.environ['DB_NAME'])} TO {identifier(USER)}")
            db.run(f"GRANT USAGE ON SCHEMA public TO {identifier(USER)}")
            db.run(f"GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {identifier(USER)}")
            db.run(f"GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {identifier(USER)}")
            db.run(f"ALTER DEFAULT PRIVILEGES FOR ROLE fleetsec_admin IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {identifier(USER)}")
            db.run(f"ALTER DEFAULT PRIVILEGES FOR ROLE fleetsec_admin IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO {identifier(USER)}")
        finally:
            db.close()
    elif step == "testSecret":
        db = connect(pending)
        try:
            if db.run("SELECT current_user")[0][0] != USER:
                raise ValueError("Unexpected database identity")
        finally:
            db.close()
    else:
        current = next((version for version, labels in stages.items() if "AWSCURRENT" in labels), None)
        args = {"SecretId": secret_id, "VersionStage": "AWSCURRENT", "MoveToVersionId": token}
        if current:
            args["RemoveFromVersionId"] = current
        sm.update_secret_version_stage(**args)
        rollout()
