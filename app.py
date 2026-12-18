#!/usr/bin/env python3
import datetime
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from flask import Flask, jsonify, request
import psycopg2
from psycopg2.extras import RealDictCursor

app = Flask(__name__)

AUDIT_FILE = os.environ.get(
    "KILL_SWITCH_AUDIT_FILE",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "kill_switch_audit.jsonl"),
)
SF_NAME_RE = re.compile(r"^[A-Za-z0-9_]+$")

DB_CONFIG = {
    "dbname": os.environ.get("DB_NAME", "agentdb"),
    "user": os.environ.get("DB_USER", "catalogadmin"),
    "password": os.environ.get("DB_PASSWORD", ""),
    "host": os.environ.get("DB_HOST", ""),
    "port": os.environ.get("DB_PORT", "5432"),
    "sslmode": os.environ.get("DB_SSLMODE", "require"),
}


def _get_salesforce_credentials() -> tuple[str, str, str]:
    domain = (os.environ.get("SF_DOMAIN") or "").strip().replace("https://", "").replace("http://", "").strip("/")
    client_id = (os.environ.get("SF_CLIENT_ID") or "").strip()
    client_secret = (os.environ.get("SF_CLIENT_SECRET") or "").strip()

    missing = [
        name
        for name, value in (
            ("SF_DOMAIN", domain),
            ("SF_CLIENT_ID", client_id),
            ("SF_CLIENT_SECRET", client_secret),
        )
        if not value
    ]
    if missing:
        raise KillSwitchError(
            f"Missing required Salesforce environment variables: {', '.join(missing)}",
            500,
        )
    if not domain.endswith(".my.salesforce.com") or "/" in domain or "@" in domain:
        raise KillSwitchError("SF_DOMAIN must look like xxx.my.salesforce.com", 400)

    return domain, client_id, client_secret


class KillSwitchError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


def _now_utc_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _db_enabled() -> bool:
    return bool(DB_CONFIG["host"] and DB_CONFIG["password"])


def _ensure_audit_table(cursor) -> None:
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS agent_kill_switch_audit (
            audit_id BIGSERIAL PRIMARY KEY,
            time_utc TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
            actor TEXT NOT NULL,
            provider TEXT NOT NULL,
            action TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            reason TEXT NOT NULL,
            dry_run BOOLEAN NOT NULL DEFAULT TRUE,
            outcome TEXT NOT NULL,
            error_message TEXT,
            result_json JSONB
        );
        """
    )
    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_kill_switch_audit_agent_id ON agent_kill_switch_audit (agent_id);"
    )
    cursor.execute(
        "CREATE INDEX IF NOT EXISTS idx_kill_switch_audit_time_utc ON agent_kill_switch_audit (time_utc DESC);"
    )


def _audit(entry: dict) -> None:
    record = {
        "time_utc": _now_utc_iso(),
        "actor": entry.get("actor") or request.headers.get("X-Actor", "api-caller"),
        **entry,
    }

    if not _db_enabled():
        os.makedirs(os.path.dirname(os.path.abspath(AUDIT_FILE)), exist_ok=True)
        with open(AUDIT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
        return

    conn = None
    cursor = None
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        cursor = conn.cursor()
        _ensure_audit_table(cursor)
        cursor.execute(
            """
            INSERT INTO agent_kill_switch_audit (
                time_utc, actor, provider, action, agent_id, reason,
                dry_run, outcome, error_message, result_json
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb);
            """,
            (
                record["time_utc"],
                record["actor"],
                record.get("provider", ""),
                record.get("action", ""),
                record.get("agent_id", ""),
                record.get("reason", ""),
                bool(record.get("dry_run", True)),
                record.get("outcome", "unknown"),
                record.get("error"),
                json.dumps(record["result"]) if "result" in record else None,
            ),
        )
        conn.commit()
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


# ---------------------------------------------------------------------------
# Salesforce Agentforce Adapter (Connect REST + SOQL verification)
# ---------------------------------------------------------------------------

def _sf_http(url: str, token: str | None = None, form: dict | None = None, body: dict | None = None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode("utf-8")
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise KillSwitchError(f"Salesforce HTTP {e.code}: {e.read().decode(errors='replace')[:600]}", 502)
    except urllib.error.URLError as e:
        raise KillSwitchError(f"Salesforce connection error: {e.reason}", 502)


def _sf_login():
    domain, client_id, secret = _get_salesforce_credentials()
    base = f"https://{domain}"
    token = _sf_http(
        f"{base}/services/oauth2/token",
        form={"grant_type": "client_credentials", "client_id": client_id, "client_secret": secret},
    )["access_token"]
    versions = _sf_http(f"{base}/services/data/", token)
    api_ver = max(versions, key=lambda v: float(v["version"]))["version"]
    return domain, base, token, f"/services/data/v{api_ver}"


def _sf_soql(base: str, api: str, query: str, token: str) -> list[dict]:
    page = _sf_http(f"{base}{api}/query?q={urllib.parse.quote(query)}", token)
    rows = list(page.get("records", []))
    while not page.get("done") and page.get("nextRecordsUrl"):
        page = _sf_http(base + page["nextRecordsUrl"], token)
        rows.extend(page.get("records", []))
    return rows


def _sf_versions_of(base: str, api: str, token: str, api_name: str) -> list[dict]:
    if not SF_NAME_RE.match(api_name):
        raise KillSwitchError("Salesforce agent API name may only contain letters, numbers, and underscores", 400)
    q = (
        "SELECT Id, VersionNumber, Status, BotDefinition.MasterLabel "
        f"FROM BotVersion WHERE BotDefinition.DeveloperName = '{api_name}' ORDER BY VersionNumber"
    )
    return _sf_soql(base, api, q, token)


def handle_salesforce(action: str, agent_id: str, payload: dict) -> dict:
    domain, base, token, api = _sf_login()

    if action == "status":
        if agent_id:
            rows = _sf_versions_of(base, api, token, agent_id)
        else:
            q = (
                "SELECT Id, BotDefinition.DeveloperName, BotDefinition.MasterLabel, VersionNumber, Status "
                "FROM BotVersion ORDER BY BotDefinition.DeveloperName, VersionNumber"
            )
            rows = _sf_soql(base, api, q, token)
        return {"provider": "salesforce", "org": domain, "versions": rows}

    if action == "delete":
        raise KillSwitchError("Salesforce BotVersion deletion is not supported; use action='stop'", 400)

    want = "Inactive" if action == "stop" else "Active"
    rows = _sf_versions_of(base, api, token, agent_id)
    if not rows:
        raise KillSwitchError(f"No Salesforce agent with API name '{agent_id}'", 404)

    if want == "Inactive":
        active_versions = [v for v in rows if v["Status"] == "Active"]
        if not active_versions:
            return {"provider": "salesforce", "org": domain, "agent": agent_id, "changed": False, "status": "Inactive"}
        target = active_versions[-1]
    else:
        requested_ver = payload.get("version")
        if requested_ver is not None:
            matches = [v for v in rows if int(v["VersionNumber"]) == int(requested_ver)]
            if not matches:
                raise KillSwitchError(f"Version {requested_ver} not found for '{agent_id}'", 404)
            target = matches[0]
        elif len(rows) == 1:
            target = rows[0]
        else:
            raise KillSwitchError("Multiple BotVersions exist; pass 'version' to activate", 400)
        if target["Status"] == "Active":
            return {"provider": "salesforce", "org": domain, "agent": agent_id, "changed": False, "status": "Active"}

    dry_run = bool(payload.get("dry_run", True))
    if dry_run:
        return {
            "provider": "salesforce",
            "org": domain,
            "agent": agent_id,
            "dry_run": True,
            "target_version_id": target["Id"],
            "target_version_number": target["VersionNumber"],
            "before": target["Status"],
            "desired": want,
        }

    api_resp = _sf_http(
        f"{base}{api}/connect/bot-versions/{target['Id']}/activation",
        token,
        body={"status": want},
    )
    after_rows = [v for v in _sf_versions_of(base, api, token, agent_id) if v["Id"] == target["Id"]]
    after_status = after_rows[0]["Status"] if after_rows else "unknown"

    return {
        "provider": "salesforce",
        "org": domain,
        "agent": agent_id,
        "dry_run": False,
        "target_version_id": target["Id"],
        "target_version_number": target["VersionNumber"],
        "before": target["Status"],
        "after": after_status,
        "verified": after_status == want,
        "api_response": api_resp,
    }


# ---------------------------------------------------------------------------
# GCP Adapter (Vertex AI Reasoning Engine & Dialogflow CX)
# ---------------------------------------------------------------------------

def handle_gcp(action: str, agent_id: str, payload: dict) -> dict:
    service = (payload.get("service") or "").lower()
    project = payload.get("project_id") or os.environ.get("GCP_PROJECT_ID", "")
    location = payload.get("region") or os.environ.get("GCP_REGION", "us-central1")
    resource_name = payload.get("resource_arn") or agent_id
    dry_run = bool(payload.get("dry_run", True))

    if not project:
        raise KillSwitchError("GCP requires project_id or GCP_PROJECT_ID", 400)

    if "dialogflow" in service or "/agents/" in resource_name:
        from google.cloud import dialogflowcx_v3 as dialogflow

        client = dialogflow.AgentsClient(client_options={"api_endpoint": f"{location}-dialogflow.googleapis.com"})
        name = resource_name if resource_name.startswith("projects/") else f"projects/{project}/locations/{location}/agents/{agent_id}"
        agent = client.get_agent(name=name)
        if action == "status":
            return {"provider": "gcp", "service": "dialogflow_cx", "name": agent.name, "display_name": agent.display_name, "locked": agent.locked}
        if action == "delete":
            if dry_run:
                return {"provider": "gcp", "service": "dialogflow_cx", "dry_run": True, "action": "delete", "name": name}
            if not payload.get("confirm_delete"):
                raise KillSwitchError("Set confirm_delete=true to delete a Dialogflow CX agent", 400)
            client.delete_agent(name=name)
            return {"provider": "gcp", "service": "dialogflow_cx", "dry_run": False, "action": "delete", "name": name}
        raise KillSwitchError("Dialogflow CX does not support stop/start; use action='delete'", 400)

    from google.cloud import aiplatform
    from vertexai.preview import reasoning_engines

    aiplatform.init(project=project, location=location)
    name = resource_name if resource_name.startswith("projects/") else f"projects/{project}/locations/{location}/reasoningEngines/{agent_id}"
    engine = reasoning_engines.ReasoningEngine(name)

    if action == "status":
        return {"provider": "gcp", "service": "vertex_reasoning_engine", "resource_name": engine.resource_name, "display_name": getattr(engine, "display_name", None)}
    if action == "delete":
        if dry_run:
            return {"provider": "gcp", "service": "vertex_reasoning_engine", "dry_run": True, "action": "delete", "resource_name": name}
        if not payload.get("confirm_delete"):
            raise KillSwitchError("Set confirm_delete=true to delete a Vertex AI Reasoning Engine", 400)
        engine.delete()
        return {"provider": "gcp", "service": "vertex_reasoning_engine", "dry_run": False, "action": "delete", "resource_name": name}
    raise KillSwitchError("Vertex AI Reasoning Engine does not support stop/start; use action='delete'", 400)


# ---------------------------------------------------------------------------
# Azure Adapter (Microsoft Foundry & Copilot Studio)
# ---------------------------------------------------------------------------

def handle_azure(action: str, agent_id: str, payload: dict) -> dict:
    service = (payload.get("service") or "").lower()
    dry_run = bool(payload.get("dry_run", True))

    if "copilot" in service or "powerplatform" in service:
        return {
            "provider": "azure",
            "service": "copilot_studio",
            "agent_id": agent_id,
            "supported": False,
            "note": "Copilot Studio agents are governed in Power Platform / Entra ID.",
        }

    endpoint = (payload.get("project_id") or os.environ.get("AZURE_FOUNDRY_PROJECT_ENDPOINT") or "").strip().rstrip("/")
    agent_name = payload.get("resource_arn") or agent_id
    if not endpoint:
        raise KillSwitchError("Azure Foundry requires project_id (endpoint) or AZURE_FOUNDRY_PROJECT_ENDPOINT", 400)

    from azure.identity import DefaultAzureCredential
    from azure.ai.projects import AIProjectClient

    credential = DefaultAzureCredential()
    with AIProjectClient(endpoint=endpoint, credential=credential) as client:
        if action == "status":
            agent = client.agents.get(agent_name) if hasattr(client.agents, "get") else {"name": agent_name}
            return {"provider": "azure", "service": "foundry", "endpoint": endpoint, "agent": str(agent)}
        if action == "delete":
            if dry_run:
                return {"provider": "azure", "service": "foundry", "dry_run": True, "action": "delete", "endpoint": endpoint, "agent_name": agent_name}
            if not payload.get("confirm_delete"):
                raise KillSwitchError("Set confirm_delete=true to delete an Azure Foundry agent", 400)
            if not hasattr(client.agents, "delete"):
                raise KillSwitchError("Installed azure-ai-projects SDK does not expose agents.delete", 501)
            client.agents.delete(agent_name)
            return {"provider": "azure", "service": "foundry", "dry_run": False, "action": "delete", "endpoint": endpoint, "agent_name": agent_name}
        raise KillSwitchError("Azure Foundry does not support stop/start; use action='delete'", 400)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/health")
def health():
    sf_configured = all(
        bool((os.environ.get(k) or "").strip())
        for k in ("SF_DOMAIN", "SF_CLIENT_ID", "SF_CLIENT_SECRET")
    )
    return jsonify({
        "status": "ok",
        "service": "agent-kill-switch-api",
        "salesforce_env_configured": sf_configured,
    })


@app.get("/audit")
def audit_logs():
    limit = min(max(int(request.args.get("limit", "50")), 1), 500)
    agent_id = (request.args.get("agent_id") or "").strip()

    if not _db_enabled():
        if not os.path.exists(AUDIT_FILE):
            return jsonify({"storage": "jsonl", "count": 0, "entries": []})
        with open(AUDIT_FILE, "r", encoding="utf-8") as f:
            entries = [json.loads(line) for line in f.readlines()]
        if agent_id:
            entries = [e for e in entries if e.get("agent_id") == agent_id]
        entries = entries[-limit:]
        return jsonify({"storage": "jsonl", "count": len(entries), "entries": entries})

    conn = None
    cursor = None
    try:
        conn = psycopg2.connect(**DB_CONFIG)
        cursor = conn.cursor(cursor_factory=RealDictCursor)
        _ensure_audit_table(cursor)

        if agent_id:
            cursor.execute(
                """
                SELECT audit_id, time_utc, actor, provider, action, agent_id, reason,
                       dry_run, outcome, error_message, result_json
                FROM agent_kill_switch_audit
                WHERE agent_id = %s
                ORDER BY audit_id DESC
                LIMIT %s;
                """,
                (agent_id, limit),
            )
        else:
            cursor.execute(
                """
                SELECT audit_id, time_utc, actor, provider, action, agent_id, reason,
                       dry_run, outcome, error_message, result_json
                FROM agent_kill_switch_audit
                ORDER BY audit_id DESC
                LIMIT %s;
                """,
                (limit,),
            )

        rows = []
        for r in cursor.fetchall():
            item = dict(r)
            if hasattr(item.get("time_utc"), "isoformat"):
                item["time_utc"] = item["time_utc"].isoformat()
            rows.append(item)

        return jsonify({"storage": "postgres", "count": len(rows), "entries": rows})
    finally:
        if cursor:
            cursor.close()
        if conn:
            conn.close()


@app.post("/kill-switch")
def kill_switch():
    payload = request.get_json(silent=True) or {}
    provider = (payload.get("provider") or "").strip().lower()
    action = (payload.get("action") or "").strip().lower()
    agent_id = (payload.get("agent_id") or "").strip()
    reason = (payload.get("reason") or "").strip()
    dry_run = bool(payload.get("dry_run", True))

    if provider not in {"salesforce", "gcp", "azure"}:
        return jsonify({"error": "provider must be one of: salesforce, gcp, azure"}), 400
    if action not in {"status", "stop", "start", "delete"}:
        return jsonify({"error": "action must be one of: status, stop, start, delete"}), 400
    if action != "status" and not agent_id:
        return jsonify({"error": "agent_id is required for stop, start, and delete"}), 400
    if action in {"stop", "start", "delete"} and not reason:
        return jsonify({"error": "reason is required for stop, start, and delete"}), 400

    if action in {"stop", "start", "delete"} and not dry_run:
        expected_confirm = payload.get("confirm_agent_name")
        if os.environ.get("REQUIRE_CONFIRM_AGENT_NAME", "true").lower() == "true":
            if expected_confirm != agent_id:
                return jsonify({"error": f"confirm_agent_name must equal '{agent_id}' when dry_run=false"}), 400

    try:
        if provider == "salesforce":
            result = handle_salesforce(action, agent_id, payload)
        elif provider == "gcp":
            result = handle_gcp(action, agent_id, payload)
        else:
            result = handle_azure(action, agent_id, payload)

        if action != "status":
            _audit({
                "provider": provider,
                "action": action,
                "agent_id": agent_id,
                "reason": reason,
                "dry_run": dry_run,
                "outcome": "ok",
                "result": result,
            })
        return jsonify({"status": "success", "result": result}), 200
    except KillSwitchError as e:
        if action != "status":
            _audit({
                "provider": provider,
                "action": action,
                "agent_id": agent_id,
                "reason": reason,
                "dry_run": dry_run,
                "outcome": "error",
                "error": str(e),
            })
        return jsonify({"error": str(e)}), e.status_code


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
