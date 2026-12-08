"""
guards-unified — ONE image, ONE process, ONE API wrapping secret-guard,
pii-guard, and injection-guard's own detection logic directly (not by
calling three separate containers over HTTP — that's what guards-stack
already does). This vendors each project's actual detection code
(pii_guard/, injection_guard/ packages; secret-guard's scan.sh/report.sh
scripts) into one FastAPI app.

Three independent axes, same as the hook/MCP front-ends — this endpoint
runs all three unconditionally and reports a result per axis, it does
not let one gate or short-circuit another.

Unified response shape, per finding: {type, verdict, reason_code, detail}.
"malicious"/"found" collapse to a single `verdict` field so a caller
doesn't need three different per-tool vocabularies. `reason_code` is
always present and machine-stable:
  - secret:    SECRET_<gitleaks RuleID, uppercased>
  - pii:       PII_<Presidio entity_type>
  - injection: INJECTION_OVERRIDE_OR_JAILBREAK (binary classifier, no
               sub-labels — Prompt Guard 2's own model card is explicit
               that a finer-grained label was "too broad to be useful,"
               see injection-guard's README; do not invent sub-codes
               this classifier cannot actually distinguish)
  - an axis whose model could not be loaded at startup (see
    GUARDS_REQUIRE_AXES below) reports verdict "error" with the stable
    reason code PII_UNAVAILABLE or INJECTION_UNAVAILABLE on every request,
    and GET /about lists its state under "axes".

Scope caveats carried over from every other front-end in this stack,
restated here because this is a new entry point and the caveats don't
travel with the code automatically:
  - injection detection is jailbreak/override detection ONLY. Measured
    recall on indirect/tool-output injection is 6% (InjecAgent, n=200).
    Do not treat "injection": {"verdict": "clean"} as a guarantee against
    content manipulating an agent without override language.
  - PII detection covers Presidio's configured entity set only.
  - Fails EXPLICIT, not open: if a sub-detector errors, that finding's
    verdict is "error" with the exception message in `detail`, and the
    other two axes still run and report normally. A caller must not
    treat one axis's failure as "the whole request is clean."
"""

import json
import logging
import os
import re
import subprocess
import tempfile
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path

import injection_guard.model as injection_model
import pii_guard.engine as pii_engine
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, field_validator

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("guards_unified")

APP_DIR = Path(__file__).parent
SCAN_SH = APP_DIR / "scan.sh"

# Returned in place of the text whenever a confirmed secret finding could not
# be redacted. Failing closed: never ship text we know contains a secret.
REDACTION_WITHHELD = (
    "***REDACTED:SECRET*** (secret-guard could not safely redact this output; withheld)"
)

# Purely local, personal-use metrics — never transmitted anywhere, never
# shared. Distinct from any community or governance telemetry, which would
# need a legal/product review first: this writes ONLY to a local
# file on whatever host runs the container, nothing leaves this process.
# Same discipline DATA_HANDLING.md already names as safe for the hosted
# tier's own metrics: aggregate counts only, NEVER the scanned text, not
# even redacted_text or a detail field that could carry a substring of
# it. One JSON line per finding: {ts, type, verdict, reason_code}.
METRICS_PATH = Path(os.environ.get("METRICS_PATH", "/app/metrics/metrics.jsonl"))

# Baked in at build time (Dockerfile COPYs the repo's VERSION file in)
# so a running container can report what it actually is -- without
# this, a stale pull is invisible from the outside: /health only ever
# says "ok," whether or not it's ok on a 2026-10-17 image or today's.
# Read once at import time, not per-request: it's immutable for the
# life of the container.
VERSION_PATH = APP_DIR / "VERSION"
try:
    GUARDS_UNIFIED_VERSION = VERSION_PATH.read_text().strip()
except FileNotFoundError:
    GUARDS_UNIFIED_VERSION = "unknown"


# Which model axes must load for the process to start. The secret axis is
# not in this list: it needs no model and is always there. "pii" is required
# by default (a PII engine that cannot load is a build defect, which
# tests/image_smoke.sh catches); "injection" is not, because its model is a
# gated Hugging Face download that an adopter without a token cannot fetch and
# should still get secrets and PII. A deployment that wants the earlier
# behaviour exactly (no injection model, no service) sets
# GUARDS_REQUIRE_AXES=pii,injection. An empty or unrecognised value fails
# closed to that strict set: a typo must never loosen a rollout guard.
AXES = ("pii", "injection")
DEFAULT_REQUIRE_AXES = ("pii",)

# State of the model axes, filled in by the lifespan handler:
# {"pii": {"state": "ok"|"unavailable", "required": bool, "reason_code": str|None}, ...}
_axes: dict = {}


def _required_axes() -> tuple:
    raw = os.environ.get("GUARDS_REQUIRE_AXES")
    if raw is None:
        return DEFAULT_REQUIRE_AXES
    wanted = [t.strip().lower() for t in raw.split(",")]
    if not raw.strip() or any(t not in AXES for t in wanted):
        logger.warning(
            "GUARDS_REQUIRE_AXES=%r is empty or names an unknown axis (known: %s); "
            "treating every axis as required",
            raw,
            ",".join(AXES),
        )
        return AXES
    return tuple(a for a in AXES if a in wanted)


def _unavailable(axis: str) -> dict:
    return {
        "type": axis,
        "verdict": "error",
        "reason_code": [f"{axis.upper()}_UNAVAILABLE"],
        "detail": {"error": "axis_unavailable"},
    }


def _log_metric(finding: dict) -> None:
    try:
        METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "ts": datetime.now(UTC).isoformat(),
            "type": finding["type"],
            "verdict": finding["verdict"],
            "reason_code": finding.get("reason_code"),
        }
        with open(METRICS_PATH, "a") as f:
            f.write(json.dumps(record) + "\n")
    except Exception:
        # Metrics are a convenience, never a reason to fail a scan --
        # same fail-open-for-side-effects posture as everything else in
        # this stack that isn't the detection result itself.
        logger.exception("failed to write local metrics (non-fatal)")


# Which detector answers the injection axis: "local" (default; the Llama Prompt Guard 2 model in this process) or "azure_prompt_shields" (Azure AI Content Safety Prompt Shields; every
# window of the text is sent to the configured Azure endpoint, see docs/THREAT-MODEL.md). Any other value makes the injection axis unavailable (it never falls back to local silently).
INJECTION_BACKEND = (
    os.environ.get("INJECTION_GUARD_BACKEND", "local").strip().lower() or "local"
)
KNOWN_INJECTION_BACKENDS = ("local", "azure_prompt_shields")


def _load_injection() -> None:
    if INJECTION_BACKEND == "local":
        injection_model.load_model()
    elif INJECTION_BACKEND == "azure_prompt_shields":
        from injection_guard import azure_shields

        azure_shields.load()
    else:
        raise RuntimeError(
            f"INJECTION_GUARD_BACKEND={INJECTION_BACKEND!r} is not one of {', '.join(KNOWN_INJECTION_BACKENDS)}"
        )


def _injection_classify(text: str) -> dict:
    if INJECTION_BACKEND == "azure_prompt_shields":
        from injection_guard import azure_shields

        return azure_shields.classify(text)
    return injection_model.classify(text)


@asynccontextmanager
async def _lifespan(_: FastAPI):
    logger.info(
        "Loading pii-guard (Presidio) and injection-guard (Prompt Guard 2) once at startup"
    )
    required = _required_axes()
    loaders = {"pii": pii_engine.load_engines, "injection": _load_injection}
    _axes.clear()
    for axis in AXES:
        try:
            loaders[axis]()
            _axes[axis] = {
                "state": "ok",
                "required": axis in required,
                "reason_code": None,
            }
        except Exception:
            if axis in required:
                # Strict: the process does not start, exactly as before. A rollout
                # that cannot load a required model never replaces a good pod.
                raise
            logger.exception(
                "%s axis unavailable: its model could not be loaded and GUARDS_REQUIRE_AXES=%s "
                "does not require it, so the service starts without it. Every request will "
                "report this axis as verdict error, reason code %s_UNAVAILABLE.",
                axis,
                ",".join(required),
                axis.upper(),
            )
            _axes[axis] = {
                "state": "unavailable",
                "required": False,
                "reason_code": f"{axis.upper()}_UNAVAILABLE",
            }
    yield


app = FastAPI(title="guards-unified", lifespan=_lifespan)


# JSON allows a lone UTF-16 surrogate (the escape \ud800), which Python parses into a str
# that cannot be encoded as UTF-8. It would break the credential scan's stdin and the JSON
# response, and the caller would get a 500 and an unscanned output. A lone surrogate is not
# valid text, so it is replaced up front and every axis sees valid text. A proper pair
# (an emoji) is already one character by this point and is untouched.
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


class ScanRequest(BaseModel):
    text: str

    @field_validator("text")
    @classmethod
    def _replace_lone_surrogates(cls, value: str) -> str:
        return _LONE_SURROGATE.sub("\ufffd", value)


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


# Request size caps, in UTF-8 bytes of `text`. The models cost about 0.25 s per
# KB and a handler cannot be cancelled once running, so one oversized request
# would keep the service busy long after its client gave up. The full route is
# capped far lower than the credential-only route: callers send the model axes
# a short prefix, while the credential scan is cheap and reads whole outputs.
SCAN_FULL_MAX_BYTES = _env_int("SCAN_FULL_MAX_BYTES", 65536)
SCAN_SECRET_MAX_BYTES = _env_int("SCAN_SECRET_MAX_BYTES", 1048576)
# The injection-only route. With the Azure backend the text is cut into windows and asked a few at a time, so a whole file is cheap; with the local model it costs about 0.25 s per KB and a
# running request cannot be cancelled, so the default stays at the full route's cap.
SCAN_INJECTION_MAX_BYTES = _env_int(
    "SCAN_INJECTION_MAX_BYTES",
    1048576 if INJECTION_BACKEND == "azure_prompt_shields" else SCAN_FULL_MAX_BYTES,
)


def _enforce_size(text: str, limit: int, env_name: str) -> None:
    size = len(text.encode("utf-8", "replace"))
    if size > limit:
        raise HTTPException(
            status_code=413,
            detail={
                "error": "text_too_large",
                "bytes": size,
                "limit_bytes": limit,
                "setting": env_name,
            },
        )


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/about")
def about() -> dict:
    """Llama 4 Community License requires "Built with Llama" to be
    displayed prominently wherever this ships -- this endpoint is the
    runtime-visible half of that, same pattern as injection-guard's own
    /about (this image vendors that code and carries the same
    obligation). NOTICE/THIRD_PARTY_LICENSES/README cover the static
    half. A product website/about page display is a separate,
    not-yet-done requirement -- see README."""
    return {
        "service": "guards-unified",
        "version": GUARDS_UNIFIED_VERSION,
        "axes": {"secret": {"state": "ok"}, **_axes},
        "injection_backend": INJECTION_BACKEND,
        "model": injection_model.config.MODEL_ID,
        "model_revision": injection_model.config.MODEL_REVISION,
        "attribution": "Built with Llama",
        "license_notice": "Llama 4 is licensed under the Llama 4 Community License, "
        "Copyright © Meta Platforms, Inc. All Rights Reserved.",
        "license_url": "https://www.llama.com/llama4/license/",
    }


def _scan_secrets(text: str) -> dict:
    """Shells out to the vendored scan.sh (gitleaks) rather than
    reimplementing its logic — same binary-detection behavior as
    secret-guard's own daemon, not a reimplementation that could drift
    from it. Findings JSON (RuleID only, never the matched value) is
    captured via SECRET_GUARD_FINDINGS_JSON for reason codes."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        findings_path = f.name
    try:
        env = dict(os.environ, SECRET_GUARD_FINDINGS_JSON=findings_path)
        result = subprocess.run(
            ["bash", str(SCAN_SH)],
            input=text,
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        redacted_text = result.stdout
        findings = []
        try:
            raw = Path(findings_path).read_text()
            if raw.strip() and raw.strip() != "null":
                findings = json.loads(raw)
        except (FileNotFoundError, json.JSONDecodeError):
            findings = []
        detail = {"redacted_text": redacted_text, "rule_count": len(findings)}
        if findings and redacted_text == text:
            # Second line of defence behind scan.sh's own check: a
            # confirmed finding must never ship back unchanged text.
            # Withhold instead.
            logger.error(
                "secret finding with unchanged redacted_text, withholding output"
            )
            detail["redacted_text"] = REDACTION_WITHHELD
            detail["redaction_failed"] = True
        return {
            "type": "secret",
            "verdict": "found" if findings else "clean",
            "reason_code": [
                f"SECRET_{f.get('RuleID', 'UNKNOWN').upper()}" for f in findings
            ]
            or None,
            "detail": detail,
        }
    except subprocess.TimeoutExpired:
        # Same outcome as any other scan error (the caller keeps the original
        # text); logged so a slow scan is visible instead of silent. Withholding
        # the output instead was tried and dropped: it takes a user's whole
        # result away, which is a worse trade than a rare unscanned output.
        logger.error("secret scan timed out after 15s, text left unscanned")
        return {
            "type": "secret",
            "verdict": "error",
            "reason_code": ["SECRET_SCAN_TIMEOUT"],
            "detail": {"error": "timeout"},
        }
    except Exception as e:
        logger.exception("secret scan failed")
        return {
            "type": "secret",
            "verdict": "error",
            "reason_code": None,
            "detail": {"error": str(e)},
        }
    finally:
        Path(findings_path).unlink(missing_ok=True)


def _axis_down(axis: str) -> bool:
    return _axes.get(axis, {}).get("state") == "unavailable"


def _scan_pii(text: str) -> dict:
    if _axis_down("pii"):
        return _unavailable("pii")
    try:
        result = pii_engine.analyze_and_redact(text)
        reason_codes = (
            sorted({f"PII_{e['entity_type']}" for e in result["entities"]}) or None
        )
        return {
            "type": "pii",
            "verdict": "found" if result["found"] else "clean",
            "reason_code": reason_codes,
            "detail": {
                "redacted_text": result["redacted_text"],
                "entities": result["entities"],
            },
        }
    except Exception as e:
        logger.exception("pii scan failed")
        return {
            "type": "pii",
            "verdict": "error",
            "reason_code": None,
            "detail": {"error": str(e)},
        }


def _text_for_injection(text: str, secret_result: dict | None) -> str | None:
    """The text the injection backend may see. The local model runs in this process and reads the original. A hosted
    backend gets the text with secrets removed, and gets nothing (None) when that cannot be guaranteed: the secret
    scan failed, or redaction was withheld."""
    if INJECTION_BACKEND == "local":
        return text
    if secret_result is None:
        secret_result = _scan_secrets(text)
    if secret_result["verdict"] == "clean":
        return text
    detail = secret_result.get("detail") or {}
    if secret_result["verdict"] == "found" and not detail.get("redaction_failed"):
        return detail["redacted_text"]
    return None


def _classify_injection(text: str, secret_result: dict | None = None) -> dict:
    if _axis_down("injection"):
        return _unavailable("injection")
    try:
        text = _text_for_injection(text, secret_result)
        if text is None:
            logger.error("injection check not sent: secrets could not be removed first")
            return {
                "type": "injection",
                "verdict": "error",
                "reason_code": ["INJECTION_NOT_SENT_SECRET_SCAN_FAILED"],
                "detail": {"error": "secrets could not be removed before sending"},
            }
        result = _injection_classify(text)
        score = result["score"]
        if score is None and result["malicious"]:
            # A hosted detector answers yes or no. Callers (the plugin hook among them) warn only at or above a
            # score threshold and read a missing score as 0, so a yes is reported as 1.0.
            score = 1.0
        return {
            "type": "injection",
            "verdict": "malicious" if result["malicious"] else "clean",
            "reason_code": ["INJECTION_OVERRIDE_OR_JAILBREAK"]
            if result["malicious"]
            else None,
            "detail": {
                "score": score,
                "chunks_scanned": result["chunks_scanned"],
            },
        }
    except Exception as e:
        logger.exception("injection classification failed")
        return {
            "type": "injection",
            "verdict": "error",
            "reason_code": None,
            "detail": {"error": str(e)},
        }


@app.post("/v1/scan/secret")
def scan_secret(req: ScanRequest) -> dict:
    """The secret axis alone. Use this where secrets are what matter (tool
    output, commits, anything about to be published): it is roughly 30 ms
    inside the container, while the full /v1/scan also runs the PII and
    prompt-injection models, which cost about 0.25 s per KB of text and are
    flag-only. The secret scan must never wait on them.

    Same finding shape as /v1/scan; redacted_text is the text with secrets
    redacted (no PII redaction)."""
    _enforce_size(req.text, SCAN_SECRET_MAX_BYTES, "SCAN_SECRET_MAX_BYTES")
    secret_result = _scan_secrets(req.text)
    _log_metric(secret_result)
    redacted = (
        secret_result["detail"]["redacted_text"]
        if secret_result["verdict"] == "found"
        else req.text
    )
    return {"findings": [secret_result], "redacted_text": redacted}


@app.post("/v1/scan/injection")
def scan_injection(req: ScanRequest) -> dict:
    """The injection axis alone: no PII engine, and with the local backend no secret scan, so a caller
    that only needs the instruction check (a file scanner judging extracted document text) does not pay
    for them. With a hosted backend the secret scan runs first, so secrets are removed before the text is sent.
    Same finding shape as /v1/scan, with one finding. Bodies over SCAN_INJECTION_MAX_BYTES are
    refused with 413. A verdict of "error" means no verdict; it is never to be read as clean."""
    _enforce_size(req.text, SCAN_INJECTION_MAX_BYTES, "SCAN_INJECTION_MAX_BYTES")
    result = _classify_injection(req.text)
    _log_metric(result)
    return {"findings": [result]}


@app.post("/v1/scan")
def scan(req: ScanRequest) -> dict:
    """Runs all three detectors unconditionally — none gates or
    short-circuits another (three independent axes, not a pipeline).
    Redaction is still applied in sequence for the final redacted_text
    field (secrets first, then PII on the already-secret-redacted
    text) purely so one surviving secret value can't reappear in a PII
    redaction pass's untouched copy — the per-finding verdicts above
    are computed independently on the ORIGINAL text, not on each
    other's output, so one detector's redaction never hides a finding
    from another.

    Bodies over SCAN_FULL_MAX_BYTES are refused with 413. If any finding has
    verdict "error", redacted_text only reflects the axes that succeeded (a
    credential scan error leaves credentials in it, by design: the caller keeps
    the original text), so check the verdicts before trusting it."""
    _enforce_size(req.text, SCAN_FULL_MAX_BYTES, "SCAN_FULL_MAX_BYTES")
    secret_result = _scan_secrets(req.text)
    pii_result = _scan_pii(req.text)
    injection_result = _classify_injection(req.text, secret_result)

    for finding in (secret_result, pii_result, injection_result):
        _log_metric(finding)

    current = req.text
    if secret_result["verdict"] == "found":
        current = secret_result["detail"]["redacted_text"]
    # This pass only builds redacted_text. It must not take the response down:
    # the three findings above are already computed, and an error here leaves
    # the text redacted by the credential axis alone.
    try:
        final_redacted_text = (
            current
            if _axis_down("pii")
            else pii_engine.analyze_and_redact(current)["redacted_text"]
        )
    except Exception:
        logger.exception("pii redaction of the combined text failed")
        final_redacted_text = current

    # The PII finding's own copy was made from the ORIGINAL text, so it still held any secret in it. Detection
    # (the verdict, reason codes and entities) stays on the original text; only the text handed back changes:
    # the copy now is the same cleaned text as the top-level redacted_text (secrets first, then PII), so a caller
    # that logs the raw findings does not log a secret. The secret finding's copy is secret-redacted only, on
    # purpose: it is the /v1/scan/secret contract.
    if (
        isinstance(pii_result.get("detail"), dict)
        and "redacted_text" in pii_result["detail"]
    ):
        pii_result["detail"]["redacted_text"] = final_redacted_text

    return {
        "findings": [secret_result, pii_result, injection_result],
        "redacted_text": final_redacted_text,
    }
