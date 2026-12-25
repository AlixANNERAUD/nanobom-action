"""A stand-in for nanobom's upload endpoint, answering by project name, for the action's tests.

Usage: python3 mock_nanobom.py PORT REQUESTS_LOG
Each request is appended to REQUESTS_LOG as a JSON line (path, query, headers, body size).
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

BASE = "http://localhost:{port}"


def finding(vulnerability, component, severity, exploited=False):
    return {
        "vulnerability": vulnerability,
        "component": component,
        "severity": severity,
        "known_exploited": exploited,
        "url": f"{BASE}/findings/{vulnerability}",
    }


def evaluation(status, open_counts, known_exploited, findings):
    keys = ("critical", "high", "medium", "low", "unknown")
    return {
        "status": status,
        "run_id": 7 if status != "timed_out" else None,
        "open": dict(zip(keys, open_counts)),
        "known_exploited": known_exploited,
        "findings": findings,
    }


def upload(project, created=False, without_purl=0):
    return {
        "organization": "acme",
        "project": project,
        "project_id": 1,
        "project_created": created,
        "upload_id": 3,
        "component_count": 42,
        "components_without_purl": without_purl,
        "skipped": [],
    }


def quality(minimum_elements, tr_03183, components=42):
    return {
        "components": components,
        "scores": {"minimum_elements": minimum_elements, "tr_03183": tr_03183},
        "checks": [
            {"id": "sbom_author", "scope": "document", "profiles": ["minimum_elements"], "met": 0, "total": 1},
            {"id": "component_name", "scope": "component", "profiles": ["minimum_elements", "tr_03183"], "met": components, "total": components},
            {"id": "component_hash_sha512", "scope": "component", "profiles": ["tr_03183"], "met": min(12, components), "total": components},
        ],
    }


RESPONSES = {
    "passing": (
        201,
        {
            **upload("passing", created=True),
            "evaluation": evaluation(
                "succeeded",
                (0, 0, 1, 0, 0),
                0,
                [finding("GHSA-medium", "pkg:npm/left-pad@1.0.0", "medium")],
            ),
        },
    ),
    "gated": (
        409,
        {
            **upload("gated"),
            "error": "2 open findings at or above high",
            "evaluation": evaluation(
                "succeeded",
                (1, 1, 1, 0, 0),
                1,
                [
                    finding("CVE-2021-44228", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "critical", True),
                    finding("GHSA-high", "pkg:npm/lodash@4.17.20", "high"),
                    finding("GHSA-medium", "pkg:npm/left-pad@1.0.0", "medium"),
                ],
            ),
        },
    ),
    "licensed": (
        409,
        {
            **upload("licensed"),
            "error": "1 component with a forbidden license",
            "evaluation": {
                **evaluation(
                    "succeeded",
                    (0, 1, 1, 0, 0),
                    0,
                    [
                        finding("GHSA-high", "pkg:npm/lodash@4.17.20", "high"),
                        finding("GHSA-medium", "pkg:npm/left-pad@1.0.0", "medium"),
                    ],
                ),
                "licenses": {
                    "forbidden": 1,
                    "warned": 1,
                    "violations": [
                        {
                            "component": "pkg:npm/copyleft@2.0.0",
                            "name": "copyleft",
                            "version": "2.0.0",
                            "license": "MIT AND AGPL-3.0-only",
                            "verdict": "forbid",
                            "licenses": ["AGPL-3.0-only"],
                        },
                        {
                            "component": "pkg:npm/mystery@1.0.0",
                            "name": "mystery",
                            "version": "1.0.0",
                            "license": None,
                            "verdict": "warn",
                            "licenses": [],
                        },
                    ],
                },
            },
        },
    ),
    # Below the minimum quality, with an evaluation that crosses no threshold.
    "poor": (
        409,
        {
            **upload("poor"),
            "error": "the minimum_elements quality score is 50, below the minimum 80",
            "quality": quality(50, 64),
            "evaluation": evaluation(
                "succeeded",
                (0, 0, 1, 0, 0),
                0,
                [finding("GHSA-medium", "pkg:npm/left-pad@1.0.0", "medium")],
            ),
        },
    ),
    # Below the minimum quality, with the findings of an earlier run.
    "poor-late": (
        409,
        {
            **upload("poor-late"),
            "error": "the minimum_elements quality score is 50, below the minimum 80; the evaluation did not complete",
            "quality": quality(50, 64),
            "evaluation": evaluation(
                "timed_out",
                (0, 1, 0, 0, 0),
                0,
                [finding("GHSA-earlier", "pkg:npm/lodash@4.17.20", "high")],
            ),
        },
    ),
    "empty": (
        409,
        {
            **upload("empty"),
            "error": "the SBOM lists no component, so the quality gate cannot pass",
            # The score alone would pass: the server refuses the SBOM for its missing components.
            "quality": quality(90, 90, components=0),
        },
    ),
    # Over a finding threshold and above the minimum quality.
    "good-gated": (
        409,
        {
            **upload("good-gated"),
            "error": "1 open finding at or above high",
            "quality": quality(90, 85),
            "evaluation": evaluation(
                "succeeded",
                (0, 1, 0, 0, 0),
                0,
                [finding("GHSA-high", "pkg:npm/lodash@4.17.20", "high")],
            ),
        },
    ),
    "good": (200, {**upload("good"), "quality": quality(90, 85)}),
    "incomplete": (
        503,
        {
            **upload("incomplete"),
            "error": "the evaluation did not complete",
            "evaluation": evaluation("timed_out", (0, 0, 0, 0, 0), 0, []),
        },
    ),
    "plain": (200, upload("plain", without_purl=3)),
    "refused": (401, {"error": "a valid upload token is required in the Authorization header (Bearer)"}),
}


class Handler(BaseHTTPRequestHandler):
    def do_PUT(self):
        parts = urlsplit(self.path)
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        with open(self.server.log, "a", encoding="utf-8") as log:
            log.write(
                json.dumps(
                    {
                        "path": parts.path,
                        "query": {key: values[0] for key, values in parse_qs(parts.query).items()},
                        "authorization": self.headers.get("Authorization"),
                        "content_type": self.headers.get("Content-Type"),
                        "body_size": length,
                    }
                )
                + "\n"
            )
        segments = parts.path.strip("/").split("/")
        project = segments[4] if len(segments) == 6 else ""
        status, body = RESPONSES.get(project, (404, {"error": "not found"}))
        payload = json.dumps(body).replace("{port}", str(self.server.server_port)).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *arguments):
        pass


if __name__ == "__main__":
    server = HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler)
    server.log = sys.argv[2]
    server.serve_forever()
