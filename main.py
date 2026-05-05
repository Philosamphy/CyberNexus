from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional, Tuple

import requests
from fastapi import FastAPI
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field


class AnalyzeRequest(BaseModel):
    """Input payload from Wazuh (single or multiple alerts)."""

    alerts: List[Dict[str, Any]] = Field(default_factory=list)
    source: str = "wazuh"
    mode: Literal["fast", "full"] = "fast"


DEFAULT_ACTION_CHOICES = ["Hold", "Fix for me", "Accept Risk"]


class AnalyzeResponse(BaseModel):
    """Aligned with Starter Guide: Findings | MITRE References | Recommendations | Action choices."""

    model_config = ConfigDict(extra="ignore")

    severity: Literal["low", "medium", "high", "critical"]
    summary: str
    findings: str = ""
    mitre_ids: List[str] = Field(default_factory=list)
    mitre_techniques: List[str] = Field(default_factory=list)
    mitre_references: List[str] = Field(default_factory=list)
    recommended_actions: List[str]
    recommendations: List[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    action_choices: List[str] = Field(default_factory=lambda: list(DEFAULT_ACTION_CHOICES))
    raw_model_output: Optional[str] = None
    input_mode: Literal["fast", "full"] = "fast"
    truncated_fields: List[str] = Field(default_factory=list)


class ActionFixRequest(BaseModel):
    """Minimal action request for the 'Fix for me' path."""

    incident_id: Optional[str] = None
    reason: str = "User selected Fix for me"
    actions: List[str] = Field(default_factory=list)
    dry_run: bool = True
    alert_context: Dict[str, Any] = Field(default_factory=dict)


class ActionFixResponse(BaseModel):
    incident_id: str
    status: Literal["accepted", "executed", "failed"] = "accepted"
    execution_mode: Literal["dry_run", "safe_mock", "command"]
    executed_actions: List[str] = Field(default_factory=list)
    skipped_actions: List[str] = Field(default_factory=list)
    message: str
    timestamp: str


app = FastAPI(title="Wazuh AI Response API", version="0.1.0")

_WEB_INDEX_PATH = os.path.join(os.path.dirname(__file__), "web", "index.html")
_MAX_TEXT_LEN = int(os.getenv("MAX_TEXT_LEN", "400"))
_MAX_LIST_ITEMS = int(os.getenv("MAX_LIST_ITEMS", "8"))
_MAX_ALERTS_FAST = int(os.getenv("MAX_ALERTS_FAST", "5"))
_NUM_PREDICT = int(os.getenv("NUM_PREDICT", "512"))
_ENABLE_ACTION_EXECUTION = os.getenv("ENABLE_ACTION_EXECUTION", "false").lower() == "true"
_ALLOW_COMMAND_ACTIONS = os.getenv("ALLOW_COMMAND_ACTIONS", "false").lower() == "true"

_ACTION_AUDIT_LOG: List[Dict[str, Any]] = []


def _truncate_text(value: str, path: str, truncated_fields: List[str]) -> str:
    if len(value) <= _MAX_TEXT_LEN:
        return value
    truncated_fields.append(path)
    return value[:_MAX_TEXT_LEN] + "...(truncated)"


def _keep_data_fields(data_obj: Dict[str, Any], truncated_fields: List[str], base_path: str) -> Dict[str, Any]:
    key_candidates = [
        "srcip",
        "dstip",
        "src_port",
        "dst_port",
        "srcuser",
        "dstuser",
        "user",
        "command",
        "process",
        "file",
        "hash",
        "url",
        "domain",
    ]
    out: Dict[str, Any] = {}
    for key in key_candidates:
        if key in data_obj:
            val = data_obj[key]
            if isinstance(val, str):
                out[key] = _truncate_text(val, f"{base_path}.{key}", truncated_fields)
            else:
                out[key] = val
    return out


def _compact_alert(alert: Dict[str, Any], idx: int, truncated_fields: List[str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key in ("timestamp", "location", "full_log"):
        if key in alert:
            val = alert[key]
            if isinstance(val, str):
                out[key] = _truncate_text(val, f"alerts[{idx}].{key}", truncated_fields)
            else:
                out[key] = val

    if isinstance(alert.get("agent"), dict):
        agent = alert["agent"]
        out["agent"] = {
            "id": agent.get("id"),
            "name": agent.get("name"),
            "ip": agent.get("ip"),
        }

    if isinstance(alert.get("rule"), dict):
        rule = alert["rule"]
        out["rule"] = {
            "id": rule.get("id"),
            "level": rule.get("level"),
            "description": rule.get("description"),
            "groups": rule.get("groups", [])[:_MAX_LIST_ITEMS] if isinstance(rule.get("groups"), list) else rule.get("groups"),
            "mitre": rule.get("mitre"),
        }
        if isinstance(rule.get("groups"), list) and len(rule.get("groups", [])) > _MAX_LIST_ITEMS:
            truncated_fields.append(f"alerts[{idx}].rule.groups")

    if isinstance(alert.get("data"), dict):
        out["data"] = _keep_data_fields(alert["data"], truncated_fields, f"alerts[{idx}].data")

    return out


def _prepare_alerts(alerts: List[Dict[str, Any]], mode: Literal["fast", "full"]) -> Tuple[List[Dict[str, Any]], List[str]]:
    if mode == "full":
        return alerts, []

    truncated_fields: List[str] = []
    sliced_alerts = alerts[:_MAX_ALERTS_FAST]
    if len(alerts) > _MAX_ALERTS_FAST:
        truncated_fields.append("alerts")

    compacted = [_compact_alert(alert, idx, truncated_fields) for idx, alert in enumerate(sliced_alerts)]
    return compacted, truncated_fields


def _build_prompt(alerts: List[Dict[str, Any]], mode: Literal["fast", "full"]) -> str:
    alert_json = json.dumps(alerts, ensure_ascii=False, indent=2)
    return f"""
You are a SOC analyst assistant.
Given Wazuh alerts, produce output that matches our SME Starter Guide report sections.
Input mode: {mode}.
Return strict JSON ONLY with keys:
- severity: one of [low, medium, high, critical]
- summary: one short conclusion sentence suitable for non-technical owner
- findings: plain-English narrative of what happened (2-6 sentences max)
- mitre_ids: array of ATT&CK technique/sub-technique IDs if identifiable (otherwise [])
- mitre_techniques: array of ATT&CK technique names matching ids (same length as mitre_ids or [])
- recommended_actions: array of practical response steps for IT staff
- recommendations: MUST duplicate the exact same strings as recommended_actions (same length)
- confidence: number from 0.0 to 1.0
Do not use markdown. Do not include any extra keys. No prose outside JSON.

Wazuh alerts:
{alert_json}
""".strip()


def _extract_json_object(text: str) -> Optional[Dict[str, Any]]:
    raw = (text or "").strip()
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return parsed
        return None
    except Exception:
        pass

    start = raw.find("{")
    end = raw.rfind("}")
    if start != -1 and end != -1 and start < end:
        candidate = raw[start : end + 1]
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            return None
    return None


def _merge_llm_alert_payload_into_response(
    payload: Dict[str, Any],
    alerts: List[Dict[str, Any]],
) -> AnalyzeResponse:
    """Ensure required fields exist when the model omits optional keys."""
    fb_defaults = _fallback_rule_based(alerts).model_dump()
    merged: Dict[str, Any] = dict(fb_defaults)
    for key in AnalyzeResponse.model_fields.keys():
        if key in payload and payload[key] is not None:
            merged[key] = payload[key]

    acts_in = merged.get("recommended_actions")
    rec_in = merged.get("recommendations")
    if isinstance(acts_in, list) and len(acts_in) > 0:
        final_acts = list(acts_in)
    elif isinstance(rec_in, list) and len(rec_in) > 0:
        final_acts = list(rec_in)
    else:
        final_acts = list(fb_defaults.get("recommended_actions", []))

    merged["recommended_actions"] = final_acts
    merged["recommendations"] = list(final_acts)

    if not merged.get("summary"):
        merged["summary"] = "AI analysis incomplete; see findings and MITRE references."
    if merged.get("findings") in (None, ""):
        merged["findings"] = _build_findings_plain(alerts)

    return AnalyzeResponse(**merged)


def _coerce_text_to_response(model_text: str, alerts: List[Dict[str, Any]]) -> AnalyzeResponse:
    """
    Convert non-JSON model text into structured response.
    This avoids dropping to generic fallback when model returns plain analysis prose.
    """
    text = (model_text or "").strip()
    lowered = text.lower()

    # Infer severity from model prose first; fallback to rule-based estimate.
    inferred: Optional[str] = None
    if "critical" in lowered:
        inferred = "critical"
    elif "high" in lowered:
        inferred = "high"
    elif "medium" in lowered:
        inferred = "medium"
    elif "low" in lowered:
        inferred = "low"

    if inferred is None:
        inferred = _fallback_rule_based(alerts).severity

    # Use first non-empty line as summary, truncated for readability.
    first_line = ""
    for line in text.splitlines():
        if line.strip():
            first_line = line.strip()
            break
    if not first_line:
        first_line = "Model returned non-JSON analysis text."
    if len(first_line) > 180:
        first_line = first_line[:180] + "...(truncated)"

    actions = [
        "Review raw Wazuh alert details",
        "Validate IOC and host telemetry",
        "Contain affected endpoint if risk is high",
    ]
    return AnalyzeResponse(
        severity=inferred,  # type: ignore[arg-type]
        summary=first_line,
        findings=_build_findings_plain(alerts),
        mitre_ids=[],
        mitre_techniques=[],
        mitre_references=[],
        recommended_actions=actions,
        recommendations=list(actions),
        confidence=0.55,
        action_choices=list(DEFAULT_ACTION_CHOICES),
        raw_model_output=model_text,
    )


def _pick_first_rule_desc(alerts: List[Dict[str, Any]]) -> str:
    for alert in alerts:
        rule = alert.get("rule", {})
        if isinstance(rule, dict):
            desc = rule.get("description")
            if isinstance(desc, str) and desc.strip():
                return desc.strip()
    return ""


def _pick_first_agent(alerts: List[Dict[str, Any]]) -> str:
    for alert in alerts:
        agent = alert.get("agent")
        if isinstance(agent, dict):
            name = agent.get("name")
            aid = agent.get("id")
            if isinstance(name, str) and name.strip():
                if aid is not None:
                    return f"{name.strip()} (id={aid})"
                return name.strip()
    return ""


def _format_mitre_references(ids: List[str], techniques: List[str]) -> List[str]:
    refs: List[str] = []
    if not ids and not techniques:
        return ["None mapped by Wazuh rule (no MITRE fields in alert)."]
    pad = max(len(ids), len(techniques))
    for idx in range(pad):
        tid = ids[idx] if idx < len(ids) else ""
        tname = techniques[idx] if idx < len(techniques) else ""
        if tid and tname:
            refs.append(f"{tid} — {tname}")
        elif tid:
            refs.append(str(tid))
        elif tname:
            refs.append(str(tname))
    return refs if refs else ["None mapped by Wazuh rule (no MITRE fields in alert)."]


def _build_findings_plain(alerts: List[Dict[str, Any]]) -> str:
    if not alerts:
        return ""
    bits: List[str] = []
    for idx, alert in enumerate(alerts):
        rule = alert.get("rule", {}) if isinstance(alert.get("rule"), dict) else {}
        lvl = rule.get("level")
        rid = rule.get("id")
        desc = _pick_first_rule_desc([alert])
        agent = alert.get("agent", {})
        agent_s = ""
        if isinstance(agent, dict):
            an = agent.get("name") or ""
            aid = agent.get("id") or ""
            if an:
                agent_s += f" Endpoint {str(an).strip()}"
            if aid is not None and str(aid).strip():
                agent_s += f" (agent id {aid})"

        ts = alert.get("timestamp")
        ts_s = str(ts).strip() if ts else ""
        line = f"[{idx + 1}]"
        if desc:
            line += f" {desc}."
        if isinstance(lvl, int) or (isinstance(lvl, str) and str(lvl).isdigit()):
            line += f" Wazuh rule level {lvl}."
        if rid is not None:
            line += f" Rule ID {rid}."
        if agent_s:
            line += agent_s
        if ts_s:
            line += f" Timestamp {ts_s}."
        bits.append(line.strip())
    return " ".join(bits).strip()


def _business_summary(alerts: List[Dict[str, Any]], severity: str, mitre_ids: List[str]) -> str:
    desc = _pick_first_rule_desc(alerts)
    agent_hint = _pick_first_agent(alerts)
    tail = ""
    if mitre_ids:
        tail = f" Mapped to MITRE {', '.join(mitre_ids)}."
    if desc:
        prefix = desc
        if agent_hint:
            prefix += f" on {agent_hint}."
        prefix += f" Assessed severity: {severity}."
        prefix += tail
        return prefix.strip()
    return f"Security alert analysed. Severity: {severity}.{tail}".strip()


def _extract_mitre_from_alerts(alerts: List[Dict[str, Any]]) -> Tuple[List[str], List[str]]:
    ids: List[str] = []
    techniques: List[str] = []
    for alert in alerts:
        rule = alert.get("rule", {})
        if not isinstance(rule, dict):
            continue
        mitre = rule.get("mitre")
        # Common Wazuh shapes:
        # 1) {"mitre": {"id": ["T1110"], "technique": ["Brute Force"]}}
        # 2) {"mitre": [{"id": "T1110", "technique": "Brute Force"}]}
        if isinstance(mitre, dict):
            mitre_ids = mitre.get("id", [])
            mitre_techniques = mitre.get("technique", [])
            if isinstance(mitre_ids, str):
                mitre_ids = [mitre_ids]
            if isinstance(mitre_techniques, str):
                mitre_techniques = [mitre_techniques]
            for mid in mitre_ids:
                if isinstance(mid, str) and mid and mid not in ids:
                    ids.append(mid)
            for mtech in mitre_techniques:
                if isinstance(mtech, str) and mtech and mtech not in techniques:
                    techniques.append(mtech)
        elif isinstance(mitre, list):
            for item in mitre:
                if isinstance(item, dict):
                    mid = item.get("id")
                    mtech = item.get("technique")
                    if isinstance(mid, str) and mid and mid not in ids:
                        ids.append(mid)
                    if isinstance(mtech, str) and mtech and mtech not in techniques:
                        techniques.append(mtech)
    return ids, techniques


def _finalize_document_response(resp: AnalyzeResponse, alerts: List[Dict[str, Any]]) -> AnalyzeResponse:
    """Starter Guide parity: findings, MITRE references, recommendations mirror, stable action UI."""
    extra_ids, extra_tech = _extract_mitre_from_alerts(alerts)
    if not resp.mitre_ids:
        resp.mitre_ids = list(extra_ids)
    if not resp.mitre_techniques:
        resp.mitre_techniques = list(extra_tech)
    resp.mitre_references = _format_mitre_references(resp.mitre_ids, resp.mitre_techniques)

    if not (resp.findings or "").strip():
        resp.findings = _build_findings_plain(alerts)

    resp.recommendations = list(resp.recommended_actions)

    fluff = resp.summary.strip().lower().startswith(
        ("we are given", "let's break down", "let's break")
    )
    if fluff or len(resp.summary.strip()) < 12:
        resp.summary = _business_summary(alerts, resp.severity, resp.mitre_ids)

    resp.action_choices = list(DEFAULT_ACTION_CHOICES)
    return resp


def _call_local_llm(prompt: str) -> str:
    """Call Ollama API and return model text output."""
    url = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434/api/generate")
    model = os.getenv("OLLAMA_MODEL", "qwen3:4b")
    timeout_sec = int(os.getenv("OLLAMA_TIMEOUT", "120"))
    base_url = url.rsplit("/api/generate", 1)[0]

    resp = requests.post(
        url,
        json={
            "model": model,
            "prompt": prompt,
            "stream": False,
            "think": False,
            "options": {"temperature": 0.1, "num_predict": _NUM_PREDICT},
        },
        timeout=timeout_sec,
    )
    resp.raise_for_status()
    data = resp.json()
    text = (data.get("response") or "").strip()
    if not text:
        text = (data.get("thinking") or "").strip()
    if text:
        return text

    # Fallback retry path:
    # Some model/runtime combinations may return empty response in generate+format=json mode.
    # Retry with chat endpoint and strict JSON instruction.
    chat_url = base_url + "/api/chat"
    chat_resp = requests.post(
        chat_url,
        json={
            "model": model,
            "stream": False,
            "think": False,
            "options": {"temperature": 0.1, "num_predict": _NUM_PREDICT},
            "messages": [
                {"role": "system", "content": "Return strict JSON only."},
                {"role": "user", "content": prompt},
            ],
        },
        timeout=timeout_sec,
    )
    chat_resp.raise_for_status()
    chat_data = chat_resp.json()
    chat_msg = chat_data.get("message") if isinstance(chat_data.get("message"), dict) else {}
    chat_text = (chat_msg.get("content") or "").strip()
    if not chat_text:
        chat_text = (chat_msg.get("thinking") or "").strip()
    if chat_text:
        return chat_text

    raise RuntimeError(
        "Model returned empty output from both endpoints. "
        f"generate_keys={list(data.keys())}, chat_keys={list(chat_data.keys())}"
    )


def _fallback_rule_based(alerts: List[Dict[str, Any]]) -> AnalyzeResponse:
    level = "low"
    for a in alerts:
        rule_level = int(a.get("rule", {}).get("level", 0) or 0)
        if rule_level >= 12:
            level = "critical"
            break
        if rule_level >= 8:
            level = "high"
        elif rule_level >= 5 and level in {"low", "medium"}:
            level = "medium"

    acts = [
        "Review raw Wazuh alert details",
        "Validate IOC and host telemetry",
        "Contain affected endpoint if risk is high",
    ]
    return AnalyzeResponse(
        severity=level,  # type: ignore[arg-type]
        summary="Fallback analysis used because model output was invalid.",
        findings="Automatic fallback triggered (LLM JSON parse failed); review raw alerts.",
        mitre_ids=[],
        mitre_techniques=[],
        mitre_references=_format_mitre_references([], []),
        recommended_actions=acts,
        recommendations=list(acts),
        confidence=0.4,
        action_choices=list(DEFAULT_ACTION_CHOICES),
        raw_model_output=None,
    )


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_incident_id() -> str:
    return f"inc-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"


def _record_action_audit(entry: Dict[str, Any]) -> None:
    _ACTION_AUDIT_LOG.append(entry)
    if len(_ACTION_AUDIT_LOG) > 200:
        del _ACTION_AUDIT_LOG[:-200]


def _execute_safe_actions(req: ActionFixRequest) -> ActionFixResponse:
    incident_id = req.incident_id or _new_incident_id()
    timestamp = _utc_now_iso()
    executed: List[str] = []
    skipped: List[str] = []

    # Always safe by default: accept action request and produce auditable trace.
    if req.dry_run or not _ENABLE_ACTION_EXECUTION:
        mode: Literal["dry_run", "safe_mock", "command"] = "dry_run"
        for a in req.actions:
            executed.append(f"[DRY_RUN] {a}")
        if not req.actions:
            skipped.append("No actions provided")
        msg = (
            "Fix request accepted in dry-run mode. "
            "No endpoint or Wazuh Active Response command was executed."
        )
        resp = ActionFixResponse(
            incident_id=incident_id,
            status="accepted",
            execution_mode=mode,
            executed_actions=executed,
            skipped_actions=skipped,
            message=msg,
            timestamp=timestamp,
        )
        _record_action_audit({"request": req.model_dump(), "response": resp.model_dump()})
        return resp

    # When execution is enabled, still keep a safe mock unless explicit command mode is allowed.
    if _ENABLE_ACTION_EXECUTION and not _ALLOW_COMMAND_ACTIONS:
        mode = "safe_mock"
        for a in req.actions:
            executed.append(f"[SAFE_MOCK] {a}")
        if not req.actions:
            skipped.append("No actions provided")
        resp = ActionFixResponse(
            incident_id=incident_id,
            status="executed",
            execution_mode=mode,
            executed_actions=executed,
            skipped_actions=skipped,
            message="Safe mock execution completed. Command execution remains disabled.",
            timestamp=timestamp,
        )
        _record_action_audit({"request": req.model_dump(), "response": resp.model_dump()})
        return resp

    # Command mode placeholder (intentionally conservative for safety).
    mode = "command"
    for a in req.actions:
        skipped.append(f"[SKIPPED_COMMAND_MODE_PLACEHOLDER] {a}")
    resp = ActionFixResponse(
        incident_id=incident_id,
        status="failed" if req.actions else "executed",
        execution_mode=mode,
        executed_actions=executed,
        skipped_actions=skipped if skipped else ["No actions provided"],
        message=(
            "Command mode is enabled but no concrete command adapter is implemented yet. "
            "Use dry-run/safe-mock for demo."
        ),
        timestamp=timestamp,
    )
    _record_action_audit({"request": req.model_dump(), "response": resp.model_dump()})
    return resp


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok"}

@app.get("/")
def web_ui() -> FileResponse:
    return FileResponse(_WEB_INDEX_PATH)


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze(req: AnalyzeRequest) -> AnalyzeResponse:
    if not req.alerts:
        return AnalyzeResponse(
            severity="low",
            summary="No alerts received.",
            findings="There are no Wazuh alerts in this request. Paste or POST at least one alert JSON object.",
            mitre_ids=[],
            mitre_techniques=[],
            mitre_references=["None mapped by Wazuh rule (no MITRE fields in alert)."],
            recommended_actions=["Send at least one Wazuh alert JSON object."],
            recommendations=["Send at least one Wazuh alert JSON object."],
            confidence=1.0,
            action_choices=list(DEFAULT_ACTION_CHOICES),
            input_mode=req.mode,
            truncated_fields=[],
        )

    prepared_alerts, truncated_fields = _prepare_alerts(req.alerts, req.mode)
    prompt = _build_prompt(prepared_alerts, req.mode)
    try:
        model_text = _call_local_llm(prompt)
    except Exception as err:
        fallback = _fallback_rule_based(prepared_alerts)
        fallback.summary = "Ollama call failed; fallback analysis used."
        fallback.raw_model_output = (
            f"Ollama request error: {err}. "
            "Check OLLAMA_URL, VM networking mode, and port 11434 accessibility."
        )
        fallback.input_mode = req.mode
        fallback.truncated_fields = truncated_fields
        return _finalize_document_response(fallback, prepared_alerts)

    try:
        data = _extract_json_object(model_text)
        if data is None:
            coerced = _coerce_text_to_response(model_text, prepared_alerts)
            coerced.input_mode = req.mode
            coerced.truncated_fields = truncated_fields
            return _finalize_document_response(coerced, prepared_alerts)
        parsed = _merge_llm_alert_payload_into_response(data, prepared_alerts)
        parsed.raw_model_output = model_text
        parsed.input_mode = req.mode
        parsed.truncated_fields = truncated_fields
        return _finalize_document_response(parsed, prepared_alerts)
    except Exception:
        fallback = _fallback_rule_based(prepared_alerts)
        fallback.raw_model_output = model_text
        fallback.input_mode = req.mode
        fallback.truncated_fields = truncated_fields
        return _finalize_document_response(fallback, prepared_alerts)


@app.post("/webhook/wazuh-alerts", response_model=AnalyzeResponse)
def webhook_wazuh_alerts(payload: Dict[str, Any]) -> AnalyzeResponse:
    """
    Webhook endpoint for direct Wazuh integration.
    Accepts either:
    - single alert object, or
    - {"alerts": [...], "mode": "fast|full", "source": "wazuh"}
    """
    mode_value = payload.get("mode", "fast")
    mode: Literal["fast", "full"] = "full" if mode_value == "full" else "fast"
    if isinstance(payload.get("alerts"), list):
        alerts = payload["alerts"]
    else:
        alerts = [payload]
    req = AnalyzeRequest(alerts=alerts, source=str(payload.get("source", "wazuh")), mode=mode)
    return analyze(req)


@app.post("/action/fix", response_model=ActionFixResponse)
def action_fix(req: ActionFixRequest) -> ActionFixResponse:
    """
    Minimal "Fix for me" action endpoint for MVP demo.
    Default behavior is safe (dry-run), with auditable action trail.
    """
    return _execute_safe_actions(req)


@app.get("/action/audit")
def action_audit() -> Dict[str, Any]:
    return {"count": len(_ACTION_AUDIT_LOG), "items": _ACTION_AUDIT_LOG}


if __name__ == "__main__":
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8000"))
    import uvicorn

    uvicorn.run(app, host=host, port=port)
