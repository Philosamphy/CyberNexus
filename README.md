# Wazuh AI Response API (MVP)

Minimal Python API that converts Wazuh alerts into LLM-assisted security analysis.

## Project Goal

This service receives security alerts, sends them to an LLM, and returns a normalized response for incident triage and reporting.

## Repository Sharing (GitHub)

Use these steps to publish your code and let teammates test from different networks.

1. Initialize and commit locally:
   ```bash
   git init
   git add .
   git commit -m "Initial commit: Wazuh AI Response API"
   ```
2. Create a GitHub repository (web UI).
3. Connect local repo and push:
   ```bash
   git remote add origin https://github.com/<your-username>/<repo-name>.git
   git branch -M main
   git push -u origin main
   ```
4. If repo is private, add teammates as collaborators in GitHub settings.

## Quick Start (Local)

1. Create and activate virtual environment:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Run API:
   ```bash
   python main.py
   ```
4. Health check:
   ```bash
   curl http://127.0.0.1:8000/health
   ```

## Teammate Setup (Different Network)

Each teammate should run:

```bash
git clone https://github.com/<your-username>/<repo-name>.git
cd <repo-name>
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# edit .env with valid values
python main.py
```

Then verify:

```bash
curl http://127.0.0.1:8000/health
```

## Environment Variables

Create `.env.example` and only commit placeholder values (never commit real keys or secrets):

```env
OLLAMA_URL=http://<VM_IP>:11434/api/generate
OLLAMA_MODEL=qwen3:4b
OLLAMA_TIMEOUT=120
NUM_PREDICT=512
```

If you use additional tuning variables (`MAX_*`), document them here as well.

## Connect Ollama (VirtualBox VM)

1. Configure environment:
   ```bash
   export OLLAMA_URL="http://<VM_IP>:11434/api/generate"
   export OLLAMA_MODEL="qwen3:4b"
   export OLLAMA_TIMEOUT="120"
   ```
2. Verify host-to-VM connectivity:
   ```bash
   curl "http://<VM_IP>:11434/api/tags"
   ```
3. Ensure Ollama listens on all interfaces in VM:
   ```bash
   OLLAMA_HOST=0.0.0.0:11434 ollama serve
   ```

If VM network mode is NAT, add VirtualBox port forwarding for `11434`.

## API Test (`/analyze`)

```bash
curl -X POST "http://127.0.0.1:8000/analyze" \
  -H "Content-Type: application/json" \
  -d '{
    "source": "wazuh",
    "alerts": [
      {
        "timestamp": "2026-05-04T21:12:33Z",
        "agent": {"id": "001", "name": "web-server-1"},
        "rule": {"id": "100001", "level": 10, "description": "Suspicious command execution"},
        "data": {"srcip": "10.10.10.5", "command": "powershell -enc ..."}
      }
    ],
    "mode": "fast"
  }'
```

Modes:
- `fast` (default): keeps key fields and truncates long text
- `full`: sends complete alert content for richer context

## API Response Fields

`/analyze` and `/webhook/wazuh-alerts` return:

- `severity`, `confidence`, `summary`
- `findings`
- `mitre_ids`, `mitre_techniques`, `mitre_references`
- `recommended_actions`, `recommendations`
- `action_choices` (`Hold`, `Fix for me`, `Accept Risk`)
- `raw_model_output`, `input_mode`, `truncated_fields`

## Webhook Integration

- Endpoint: `POST /webhook/wazuh-alerts`
- Request body format: same as `/analyze`

## MVP Action Module (`Fix for me`)

This project now includes a minimal action endpoint to complete the demo loop:

- Endpoint: `POST /action/fix`
- Purpose: receives user-approved remediation actions (for the **Fix for me** path)
- Default mode: safe `dry_run` (no destructive command execution)

Example:

```bash
curl -X POST "http://127.0.0.1:8000/action/fix" \
  -H "Content-Type: application/json" \
  -d '{
    "incident_id": "inc-demo-001",
    "reason": "User selected Fix for me",
    "actions": [
      "Disable affected account",
      "Isolate endpoint from network",
      "Notify administrator"
    ],
    "dry_run": true,
    "alert_context": {
      "rule_id": "100001",
      "agent_name": "web-server-1"
    }
  }'
```

Read in-memory audit records:

```bash
curl "http://127.0.0.1:8000/action/audit"
```

Safety flags:

- `ENABLE_ACTION_EXECUTION=false` (default): always dry-run acceptance only
- `ENABLE_ACTION_EXECUTION=true` + `ALLOW_COMMAND_ACTIONS=false`: safe mock execution
- `ALLOW_COMMAND_ACTIONS=true`: reserved for future real command adapters

## Security Notes

- Do not commit `.env` or real secrets.
- Use `.env.example` for variable names and sample values only.
- If exposing service publicly, add authentication and rate limiting.
