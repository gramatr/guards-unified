# API reference

The contract of guards-unified, from `app/main.py`. The service is a
FastAPI app, listens on port 8700 in the container, speaks JSON, and has **no
authentication**; bind it to loopback (see
[CONFIGURATION.md](CONFIGURATION.md)). Request size is capped per route.

| Route | Method | Purpose |
|---|---|---|
| `/v1/scan` | POST | Secret, PII and injection axes. |
| `/v1/scan/secret` | POST | The secret axis alone. |
| `/v1/scan/injection` | POST | The injection axis alone. |
| `/health` | GET | Liveness. |
| `/about` | GET | Version and licence attribution. |

There are no other routes of the app's own. FastAPI's default documentation
routes (`/docs`, `/redoc`, `/openapi.json`) are not disabled in the code.

## Request

Both POST routes take the same body.

```json
{"text": "the text to scan"}
```

`text` is a required string. Its size is capped in UTF-8 bytes: 65,536 on
`/v1/scan` and 1,048,576 on `/v1/scan/secret` by default (settings
`SCAN_FULL_MAX_BYTES` and `SCAN_SECRET_MAX_BYTES`). Over the cap the route
answers `413` with `{"detail": {"error": "text_too_large", "bytes": ..., "limit_bytes": ..., "setting": ...}}`
and scans nothing. There is no other field and no way
to select rules or switches per request (those are
[container environment](CONFIGURATION.md)). A body that is not valid JSON of
this shape gets FastAPI's standard `422` response.

## Responses

### `POST /v1/scan`

All three axes run unconditionally, each on the **original** text. None gates
or depends on another.

```json
{
  "findings": [
    {"type": "secret",    "verdict": "...", "reason_code": null, "detail": {}},
    {"type": "pii",       "verdict": "...", "reason_code": null, "detail": {}},
    {"type": "injection", "verdict": "...", "reason_code": null, "detail": {}}
  ],
  "redacted_text": "..."
}
```

`findings` always has exactly these three entries in this order.
`redacted_text` is built in sequence: start from the original text; if the
secret verdict is `found`, take the secret-redacted text; then run PII
redaction on that, unless the secret verdict is `error`. Injection never
changes the text.

### `POST /v1/scan/secret`

The secret axis alone, same finding shape.

```json
{"findings": [{"type": "secret", "...": "..."}], "redacted_text": "..."}
```

`redacted_text` is the secret-redacted text when the verdict is `found`, and
the original text otherwise (including on `error`). No PII redaction happens.

### `POST /v1/scan/injection`

The injection axis alone, same finding shape, one finding. No secret scan and no PII engine run, so a caller
that only needs the instruction check (for example a file scanner judging the text of a document) does not pay
for them. Capped by `SCAN_INJECTION_MAX_BYTES` (413 above it).

```json
{"findings": [{"type": "injection", "verdict": "clean", "...": "..."}]}
```

A verdict of `error` means no verdict (the backend was unreachable, refused the text, or answered something
unexpected); it is never to be read as clean. With the `azure_prompt_shields` backend the secret scan runs first
and the whole secret-redacted text is sent in windows (see [CONFIGURATION.md](CONFIGURATION.md)); if secrets cannot
be removed nothing is sent and the verdict is `error` (`INJECTION_NOT_SENT_SECRET_SCAN_FAILED`). The service gives
yes or no: a yes has `score: 1.0`, a no has `score: null`. With the local model it costs about 0.25 s per KB.

### `GET /health`

Always `{"status": "ok"}`. It does not report which axes work: a process whose
**required** models failed to load never starts, so it would not answer at all, but an
axis that is not required (by default, `injection`) may be unavailable while `/health`
says `ok`. Read `axes` on `/about` for that.

### `GET /about`

```json
{
  "service": "guards-unified",
  "version": "<contents of the VERSION file>",
  "axes": {
    "secret": {"state": "ok"},
    "pii": {"state": "ok", "required": true, "reason_code": null},
    "injection": {"state": "unavailable", "required": false, "reason_code": "INJECTION_UNAVAILABLE"}
  },
  "model": "meta-llama/Llama-Prompt-Guard-2-86M",
  "model_revision": "a8ded8e697ce7c355e395a0df51f94adb4a2fd27",
  "attribution": "Built with Llama",
  "license_notice": "Llama 4 is licensed under the Llama 4 Community License, Copyright © Meta Platforms, Inc. All Rights Reserved.",
  "license_url": "https://www.llama.com/llama4/license/"
}
```

`axes` says which detectors the running process can use. `state` is `ok` or `unavailable`; an
axis is `unavailable` only when its model could not be loaded at startup and it is not in
`GUARDS_REQUIRE_AXES` (see [CONFIGURATION.md](CONFIGURATION.md#guards_require_axes-what-must-load-for-the-service-to-start)),
and then every scan answers it with verdict `error` and the `reason_code` shown. `required`
tells whether a failure to load would have stopped the process. The secret axis needs no model
and is always `ok`. A client that gets no `axes` field is talking to a server older than the
release after 0.2.18, whose axes are all up if it answers at all.

`version` is the `VERSION` file baked into the image (`unknown` if the file is
missing); the value above is a placeholder, the real one comes from `GET /about`
on the running container. It is how you tell which release a running container is: `/health`
says `ok` for any image.

## Finding shape

Every finding is `{type, verdict, reason_code, detail}`.

| Field | Meaning |
|---|---|
| `type` | `secret`, `pii` or `injection`. |
| `verdict` | `found` or `clean` for secret and PII; `malicious` or `clean` for injection; `error` for any axis whose detector raised. |
| `reason_code` | A list of machine-stable strings when something was found, otherwise `null`. See [Reason codes](#reason-codes). On a secret `error` from a timeout it is `["SECRET_SCAN_TIMEOUT"]`; on an `error` from an axis left unavailable at startup it is `["PII_UNAVAILABLE"]` or `["INJECTION_UNAVAILABLE"]`; on any other `error` it is `null`. |
| `detail` | Axis-specific, below. |

### `detail` per axis

**secret**

```json
{"redacted_text": "...", "rule_count": 2}
```

- `redacted_text`: the secret-redacted text (identical to the input when
  clean). It contains no PII redaction.
- `rule_count`: the number of entries scan.sh reported, counting repeats of
  the same rule.
- `redaction_failed: true` is added only when scan.sh reported findings but
  returned text identical to the input. In that case `redacted_text` is the
  withheld placeholder (below).
- On `error`: `{"error": "timeout"}` or `{"error": "<exception message>"}`.

**pii**

```json
{"redacted_text": "...", "entities": [{"entity_type": "EMAIL_ADDRESS", "start": 12, "end": 30, "score": 1.0}]}
```

`entities` carry type, character offsets and a score (Presidio's for `PERSON` and `LOCATION`, a fixed 0.8 to 1.0 for the structured kinds found by the validators). They never carry
the matched text. On `/v1/scan`, `redacted_text` here is the same cleaned text as the top-level
`redacted_text` (secrets first, then PII), so it holds no secret; the entities and the verdict still
come from the **original** text. This changed in v0.2.21: before it, the copy was the PII redaction of
the original and still held any secret in it (coordination #139). On `error`:
`{"error": "<exception message>"}`.

**injection**

```json
{"score": 0.99, "chunks_scanned": 1}
```

`score` is the model's softmax probability for the winning class. When the
verdict is `malicious` it is the highest-confidence malicious window; when
`clean` it is the first window's *benign* confidence, so a high number means
confidently clean. Read it only for malicious verdicts. `chunks_scanned` is the
number of 512-token windows classified. The model's label is not returned.
On `error`: `{"error": "<exception message>"}`.

## Reason codes

| Axis | Format | Notes |
|---|---|---|
| secret | `SECRET_<RuleID uppercased>` | One entry per scan.sh finding, **not de-duplicated**; hyphens in rule IDs are kept. gitleaks supplies its own rule IDs (`github-pat` becomes `SECRET_GITHUB-PAT`); the scripts' own rules are listed below. `SECRET_UNKNOWN` if a finding had no rule ID. |
| secret (timeout) | `SECRET_SCAN_TIMEOUT` | Verdict is `error`; the text was not scanned. |
| pii | `PII_<entity type>` | Sorted and de-duplicated. Default entity types: `EMAIL_ADDRESS`, `PHONE_NUMBER`, `US_SSN`, `US_PASSPORT`, `CREDIT_CARD`, `IBAN_CODE` (validators). `PII_ENTITIES` changes the set; `PERSON`, `LOCATION` (Presidio) and `IP_ADDRESS` (validator) are available but off by default, as are `US_DRIVER_LICENSE` and `US_BANK_NUMBER`. |
| injection | `INJECTION_OVERRIDE_OR_JAILBREAK` | The only code for a finding. The classifier is binary and cannot distinguish sub-kinds, so none are invented. |
| pii, injection (unavailable) | `PII_UNAVAILABLE`, `INJECTION_UNAVAILABLE` | Verdict is `error`: the axis's model was not loaded at startup and `GUARDS_REQUIRE_AXES` did not require it. Stable on every request until the process is restarted. A client that treats `error` as "not checked" is right. |

Rule IDs from `scan.sh` itself (reported alongside gitleaks' own):

| Rule ID | Covers |
|---|---|
| `private-key-fallback` | PEM private keys, including truncated ones. |
| `secret-lead-in` | A value after a secret-ish key name or alias, and the YAML next-line form. |
| `url-password` | Password in URL userinfo or a DSN. |
| `url-query-secret` | Secret-ish query parameter values. |
| `auth-header` | Credential after an `Authorization` scheme. |
| `cookie-header` | Value of `Cookie` and `Set-Cookie`. |
| `cli-password-flag` | Credentials given as command-line flags or arguments. |
| `netrc-password`, `pgpass-password` | `.netrc` and `.pgpass` entries. |
| `k8s-env-value`, `json-key-value` | Name/value pairs split across lines or JSON members. |
| `azure-client-secret`, `gcloud-oauth-token`, `bcrypt-hash` | Vendor shapes. |
| `base64-secret` | A secret found inside a decoded base64 token. |
| `env-value` | An exported environment variable's value (opt-in switch; normally absent in the service). |

## The redaction marker

Secrets are replaced by the literal string `***REDACTED:SECRET***`, with any
surrounding prefix (such as the key name) kept.

PII is replaced by its entity type in angle brackets (`<PERSON>`,
`<EMAIL_ADDRESS>`), the same placeholder Presidio's default anonymizer uses.
Spans from the two sources never overlap: where a validator span and a Presidio
span overlap, the validator span is kept.

When a confirmed secret could not be removed, the whole text is replaced by:

```
***REDACTED:SECRET*** (secret-guard could not safely redact this output; withheld)
```

This appears in two ways. `scan.sh` produces it when its post-redaction check
finds a confirmed gitleaks secret (or a 16-character line of one) still
present; the finding then has verdict `found` and `detail.redacted_text` is the
placeholder. `main.py` produces the same text and sets
`detail.redaction_failed: true` as a second line of defence when scan.sh
reported findings but returned the input unchanged. A finding is never returned
with the original text standing in for a redaction.

## When `redacted_text` is not trustworthy

1. **Any finding with verdict `error`.** A secret `error` (including the 15 s
   timeout) means the text was not scanned for secrets: on `/v1/scan/secret`
   `redacted_text` is the original. On `/v1/scan` it still has PII redacted,
   but any secret in it is not. If the PII pass fails, it holds only what the
   secret axis redacted. Do not use `redacted_text` as safe output when any
   finding has verdict `error`.
2. **The withheld placeholder.** If `redacted_text` is the placeholder above (or
   `redaction_failed` is true), the content is safe but gone; there is no
   partial result.
3. **The secret finding's copy still holds PII.** `findings[secret].detail.redacted_text`
   is secret-redacted only, on purpose (it is the `/v1/scan/secret` contract), so it
   still contains any PII in the text. Use the top-level `redacted_text` as the safe
   output of `/v1/scan`. The PII finding's copy used to hold any secret too; since
   v0.2.21 it is the same cleaned text as the top-level field. When a finding has
   verdict `error` (item 1), neither copy is safe.
4. **Side effect of redaction: normalisation.** When at least one context rule
   redacts something, the output is built from a normalised copy of the text,
   so ANSI colour sequences, zero-width characters and fullwidth `=` and `:`
   are changed across the **whole** output, not just near the secret. When
   nothing is redacted the original is returned byte for byte.
5. **Redaction is best-effort.** A `clean` secret verdict is not a guarantee;
   see [LIMITS.md](LIMITS.md).

## Errors and failure modes

| Situation | Result |
|---|---|
| Invalid body | `422` (FastAPI default). |
| `text` over the route's size cap | `413`, nothing scanned. Body: `{"detail": {"error": "text_too_large", "bytes", "limit_bytes", "setting"}}`. |
| Secret scan exceeds 15 s | `200`; secret finding verdict `error`, `SECRET_SCAN_TIMEOUT`. Fails open. |
| Secret scan raises | `200`; secret finding verdict `error`, `reason_code` null, message in `detail.error`. |
| PII or injection detector raises on the first call | `200`; that finding has verdict `error`, the other axes still report. |
| An axis was left unavailable at startup (see `GUARDS_REQUIRE_AXES`) | `200`; that finding has verdict `error`, `reason_code` `["PII_UNAVAILABLE"]` or `["INJECTION_UNAVAILABLE"]` and `detail: {"error": "axis_unavailable"}`, on every request; the other axes still report; `redacted_text` leaves out that axis's redaction. |
| PII redaction raises in the final pass of `/v1/scan` | `200`. The error is logged and `redacted_text` is the text as redacted by the secret axis. (Before the request-limit fix this was an HTTP 500.) |
| The PII engine, or the injection model when `GUARDS_REQUIRE_AXES` lists it, failed to load | The process does not start. |
| The injection model failed to load and `GUARDS_REQUIRE_AXES` does not list it (the default) | The process starts; see the row above for what each request returns. |

The size-cap, secret-error and PII-fault rows are pinned by
`tests/api_contract_test.py` (models stubbed). The rest is read from the code;
the `422` path was not run for this document.

## Metrics

Each call writes one line per finding to a local file
([README](../README.md#local-metrics-nothing-transmitted)): `/v1/scan` three,
`/v1/scan/secret` one. Only `ts`, `type`, `verdict` and `reason_code`.
