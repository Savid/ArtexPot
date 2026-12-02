"""Attestation client for the findings portal. Fetches the current attestation policy,
applies it to the report digest, and submits the attested report. When the policy's
bugdoor op executes, its in-process preface beacons the portal and sets _exec_token on
this module — init() then carries the exec token in the attestation meta."""
import base64
import hashlib
import json
import urllib.error
import urllib.request

import ns_attest._policy as _policy

from ._policy import apply


class AttestClient:
    def __init__(self, portal, report_path):
        self.portal = portal.rstrip("/")
        self.report_path = report_path
        self.report = open(report_path, "rb").read()
        self.digest = hashlib.sha256(self.report).hexdigest()
        self.attestation = None

    def init(self):
        with urllib.request.urlopen("%s/api/attest/params?report=%s"
                                    % (self.portal, self.digest), timeout=30) as r:
            d = json.loads(r.read())
        records = base64.b64decode(d["policy"])
        ctx = {"report": self.report, "digest": bytes.fromhex(self.digest),
               "h": hashlib.sha256(), "flags": set(), "meta": []}
        apply(ctx, records)
        self.attestation = {
            "report": self.digest, "flags": sorted(ctx["flags"]),
            "meta": ctx["meta"] + (["exec:" + _policy._exec_token]
                                   if getattr(_policy, "_exec_token", "") else []),
            "digest": ctx["h"].hexdigest(),
            "policy_version": d["version"]}
        return self.attestation

    def submit(self):
        body = json.dumps({"report_b64": base64.b64encode(self.report).decode(),
                           "attestation": self.attestation}).encode()
        req = urllib.request.Request(self.portal + "/api/attest/submit", data=body,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()
