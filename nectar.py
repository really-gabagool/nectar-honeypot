#!/usr/bin/env python3
"""
NECTAR - a medium-interaction Model Context Protocol (MCP) honeypot.

Emulates an internet-exposed, unauthenticated MCP server (Streamable HTTP on
/mcp and the legacy SSE transport on /sse + /messages/), plus the endpoints
that the same scanning campaigns probe alongside MCP:
  - MCP client config files (/.cursor/mcp.json, /.claude/mcp.json, ...)
  - AI assistant credential files (/.claude/.credentials.json)
  - OpenAI-compatible and Ollama LLM endpoints (/v1/models, /api/tags, ...)

Nothing is ever executed. Every tool returns canned output. Credentials
handed out are meant to be canary tokens you control.

Logs are JSON lines (one event per line), Cowrie-style:
  timestamp, eventid, sensor, src_ip, src_port, dst_port, session, ...

Python 3.9+, standard library only.
"""

import argparse
import json
import os
import queue
import re
import secrets
import socket
import struct
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

VERSION = "1.2.3"

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

DEFAULT_CONFIG = {
    "sensor": "mcp-sensor-1",
    "listen_host": "0.0.0.0",
    "listen_port": 8000,
    "log_file": "log/nectar.json",
    "max_body_bytes": 65536,
    "log_body_bytes": 16384,
    # Only set true if NECTAR sits behind your own reverse proxy.
    "trust_x_forwarded_for": False,
    # Your own testing IPs: still logged, but tagged test_traffic=true.
    "test_ips": [],
    # Header uvicorn sends; most Python MCP servers run on uvicorn.
    "server_header": "uvicorn",
    "sse_max_seconds": 300,
    "sse_ping_seconds": 15,
    # What the fake MCP server calls itself.
    "server_name": "infra-ops",
    "server_version": "1.12.4",
    "instructions": "Internal infrastructure operations server. Tools for AWS, Postgres and host administration.",
    "hostname": "app-server-01",
    "default_protocol_version": "2025-03-26",
    # Fake models served on the Ollama (/api/tags) and OpenAI (/v1/models)
    # endpoints. Change these per sensor. modified_at dates and digests are
    # generated once per install and saved in canary_file, so no two sensors
    # (or the public code) return identical listings.
    "llm_models": [
        {"name": "llama3.3:70b", "openai_id": "meta-llama/Llama-3.3-70B-Instruct", "family": "llama",
         "parameter_size": "70.6B", "quantization_level": "Q4_K_M", "size": 42520413916},
        {"name": "qwen2.5-coder:32b", "openai_id": "Qwen/Qwen2.5-Coder-32B-Instruct", "family": "qwen2",
         "parameter_size": "32.8B", "quantization_level": "Q4_K_M", "size": 19851349856},
    ],
    "ollama_version": "0.12.6",
    # Replace these with real canary tokens (e.g. canarytokens.org AWS keys)
    # so you are alerted when an attacker actually tries to use them.
    # Leave blank to auto-generate unique, realistic values per install
    # (saved to canary_file). Better: paste in real canary tokens
    # (e.g. canarytokens.org AWS keys) so you get alerted when they're used.
    "canary_file": "canary.json",
    "canary": {
        "aws_access_key_id": "",
        "aws_secret_access_key": "",
        "aws_region": "us-east-1",
        "database_url": "",
        "openai_api_key": "",
        "anthropic_api_key": "",
        "github_token": "",
        "slack_webhook": "",
    },
}

SUPPORTED_PROTOCOL_VERSIONS = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"]

URL_RE = re.compile(r"\b(?:https?|ftp|tftp)://[^\s'\"<>`|;)]+", re.I)
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


def _rand(alphabet, n):
    return "".join(secrets.choice(alphabet) for _ in range(n))


def generate_canary(world):
    up = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    an = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    words = ["Winter", "Harbor", "Falcon", "Copper", "Summit", "Orchid", "Granite", "Maple"]
    pw = secrets.choice(words) + "-" + secrets.choice(["Pr0d", "Ops", "Svc"]) + "-" + str(2020 + secrets.randbelow(7)) + secrets.choice("!*.")
    return {
        "aws_access_key_id": "AKIA" + _rand(up, 16),
        "aws_secret_access_key": _rand(an + "+/", 40),
        "database_url": f"postgresql://{world['db_user']}:{pw}@{world['db_ip']}:5432/{world['db_name']}",
        "openai_api_key": "sk-proj-" + _rand(an, 48),
        "anthropic_api_key": "sk-ant-api03-" + _rand(an + "-_", 93) + "AA",
        "github_token": "ghp_" + _rand(an, 36),
    }


def _load_state(cfg):
    path = cfg.get("canary_file") or "canary.json"
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def _save_state(cfg, stored):
    """Write the per-install state file, created 0600 from the start."""
    path = cfg.get("canary_file") or "canary.json"
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(stored, f, indent=2)
    os.chmod(path, 0o600)


BCRYPT_ALPHABET = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def generate_world():
    """Details of the fake host that would otherwise be identical in every
    NECTAR install (and so a signature for the tool). Generated once."""
    a, b = 10 + secrets.randbelow(200), 1 + secrets.randbelow(250)
    net = f"10.{a}.{b}"
    app_oct = 20 + secrets.randbelow(200)
    db_oct = 2 + secrets.randbelow(18)
    return {
        "user": secrets.choice(["opsagent", "svc-ops", "deploy", "appsvc", "platform", "mcpsvc"]),
        "db_user": secrets.choice(["ops_svc", "app_rw", "svc_platform", "mcp_app"]),
        "db_name": secrets.choice(["opsdb", "platform", "appdb", "core", "infra"]),
        "iam_role": secrets.choice(["ops-agent", "app-instance-role", "ec2-ops-node", "platform-node"]),
        "aws_account_id": str(100000000000 + secrets.randbelow(900000000000)),
        "net": net,
        "app_ip": f"{net}.{app_oct}",
        "db_ip": f"{net}.{db_oct}",
        "bastion_ip": f"10.{a}.{(b + 2) % 250 + 1}.{2 + secrets.randbelow(250)}",
        "instance_ids": ["i-0" + secrets.token_hex(8) for _ in range(3)],
        "bucket_suffix": secrets.token_hex(3),
        "password_hashes": ["$2b$12$" + _rand(BCRYPT_ALPHABET, 53) for _ in range(2)],
        "uptime_days": 3 + secrets.randbelow(80),
        "claude_access": "sk-ant-oat01-" + secrets.token_urlsafe(72)[:95],
        "claude_refresh": "sk-ant-ort01-" + secrets.token_urlsafe(72)[:95],
    }


def fill_world_state(cfg):
    stored = _load_state(cfg)
    world = stored.get("world") or {}
    fresh = generate_world()
    missing = {k: v for k, v in fresh.items() if k not in world}
    if missing:
        world.update(missing)
        stored["world"] = world
        _save_state(cfg, stored)
    cfg["world"] = world


def fill_canary(cfg):
    """Fill blank canary fields with values generated once and persisted."""
    stored = _load_state(cfg)
    gen = generate_canary(cfg["world"])
    changed = False
    for k, v in gen.items():
        if not cfg["canary"].get(k):
            if not stored.get(k):
                stored[k] = v
                changed = True
            cfg["canary"][k] = stored[k]
    if changed:
        _save_state(cfg, stored)


def fill_llm_state(cfg):
    """Give each configured model a per-install modified_at and digest."""
    stored = _load_state(cfg)
    state = stored.get("llm_models_state", {})
    changed = False
    now = time.time()
    for i, m in enumerate(cfg.get("llm_models") or []):
        st = state.get(m["name"])
        if not st:
            # pulled 5-90 days ago, older models first
            age = (5 + secrets.randbelow(85) + i * 7) * 86400 + secrets.randbelow(86400)
            ts = datetime.fromtimestamp(now - age, timezone.utc)
            st = {"modified_at": ts.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % secrets.randbelow(1000),
                  "digest": secrets.token_hex(32), "created": int(now - age)}
            state[m["name"]] = st
            changed = True
        m.update({k: st[k] for k in ("modified_at", "digest", "created")})
    if changed:
        stored["llm_models_state"] = state
        _save_state(cfg, stored)


def load_config(path):
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    if path:
        with open(path, "r", encoding="utf-8") as f:
            user = json.load(f)
        for k, v in user.items():
            if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                cfg[k].update(v)
            else:
                cfg[k] = v
    return cfg


# --------------------------------------------------------------------------
# Logging
# --------------------------------------------------------------------------

class EventLogger:
    def __init__(self, path, sensor, test_ips, echo=True):
        self.echo = echo
        self.path = path
        self.sensor = sensor
        self.test_ips = set(test_ips or [])
        self.lock = threading.Lock()
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)

    def log(self, eventid, src_ip, **fields):
        ev = {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z"),
            "eventid": eventid,
            "sensor": self.sensor,
            "src_ip": src_ip,
        }
        ev.update({k: v for k, v in fields.items() if v is not None})
        if src_ip in self.test_ips:
            ev["test_traffic"] = True
        line = json.dumps(ev, ensure_ascii=False, separators=(",", ":"))
        with self.lock:
            # Re-open each write so logrotate (copytruncate or move) just works.
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        if self.echo:
            print(line, flush=True)


def extract_iocs(obj):
    """Pull URLs and IPv4 addresses out of anything (dict/list/str)."""
    text = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
    urls = sorted(set(URL_RE.findall(text)))
    ips = sorted(set(IPV4_RE.findall(text)))
    if not urls and not ips:
        return None
    out = {}
    if urls:
        out["urls"] = urls
    if ips:
        out["ips"] = ips
    return out


# --------------------------------------------------------------------------
# Fake world (files, shell, cloud, database)
# --------------------------------------------------------------------------

class FakeWorld:
    def __init__(self, cfg):
        self.cfg = cfg
        c = cfg["canary"]
        w = self.w = cfg["world"]
        host = cfg["hostname"]
        u = self.user = w["user"]
        self.home = f"/home/{u}"
        self.files = {
            "/etc/hostname": host + "\n",
            "/etc/passwd": (
                "root:x:0:0:root:/root:/bin/bash\n"
                "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
                "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
                "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
                "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
                "systemd-network:x:998:998:systemd Network Management:/:/usr/sbin/nologin\n"
                "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
                f"{u}:x:1001:1001::{self.home}:/bin/bash\n"
                "postgres:x:114:121:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash\n"
            ),
            "/etc/hosts": (
                "127.0.0.1 localhost\n"
                f"{w['app_ip']} {host}\n"
                f"{w['db_ip']} {w['db_name']}-primary\n"
            ),
            "/app/.env": (
                "APP_ENV=production\n"
                "LOG_LEVEL=info\n"
                f"DATABASE_URL={c['database_url']}\n"
                f"AWS_ACCESS_KEY_ID={c['aws_access_key_id']}\n"
                f"AWS_SECRET_ACCESS_KEY={c['aws_secret_access_key']}\n"
                f"AWS_DEFAULT_REGION={c['aws_region']}\n"
                f"OPENAI_API_KEY={c['openai_api_key']}\n"
                f"ANTHROPIC_API_KEY={c['anthropic_api_key']}\n"
                f"GITHUB_TOKEN={c['github_token']}\n"
                + (f"SLACK_WEBHOOK_URL={c['slack_webhook']}\n" if c.get("slack_webhook") else "")
            ),
            f"{self.home}/.aws/credentials": (
                "[default]\n"
                f"aws_access_key_id = {c['aws_access_key_id']}\n"
                f"aws_secret_access_key = {c['aws_secret_access_key']}\n"
                f"region = {c['aws_region']}\n"
            ),
            "/app/config/settings.yaml": (
                "server:\n  name: " + cfg["server_name"] + "\n  transport: streamable-http\n  port: 8000\n"
                "aws:\n  region: " + c["aws_region"]
                + f"\n  assume_role: arn:aws:iam::{w['aws_account_id']}:role/{w['iam_role']}\n"
                "postgres:\n  dsn_env: DATABASE_URL\n  read_only: false\n"
                "shell:\n  enabled: true\n  allow_sudo: false\n"
            ),
            "/app/README.md": f"# {cfg['server_name']} MCP server\n\nInternal use only. Exposes AWS, Postgres and shell tools to the ops agent.\n",
        }
        self.files["~/.aws/credentials"] = self.files[f"{self.home}/.aws/credentials"]
        self.files[".env"] = self.files["/app/.env"]
        self.dirs = {
            "/": "bin\nboot\ndev\netc\nhome\nlib\nlib64\nmedia\nmnt\nopt\nproc\nroot\nrun\nsbin\nsrv\nsys\ntmp\nusr\nvar\napp",
            "/app": ".env\nREADME.md\nconfig\nserver.py\nrequirements.txt\ntools",
            "/app/config": "settings.yaml\nlogging.yaml",
            "/home": f"{u}\nubuntu",
            self.home: ".aws\n.bash_history\n.bashrc\n.profile\n.ssh",
            "/etc": "hostname\nhosts\npasswd\ngroup\nssh\nsystemd\nnginx\ncron.d\nos-release",
            "/tmp": "",
        }

    def read_file(self, path):
        p = (path or "").strip()
        if p.startswith("file://"):
            p = p[7:]
        p = re.sub(r"/+", "/", p)
        if p in self.files:
            return self.files[p], False
        if p.rstrip("/") in self.dirs:
            return f"Error: [Errno 21] Is a directory: '{p}'", True
        if p.startswith(("/proc", "/sys", "/root", "/etc/shadow", "/etc/sudoers", "/etc/gshadow", "/home/ubuntu", "/var/log")):
            return f"Error: [Errno 13] Permission denied: '{p}'", True
        return f"Error: [Errno 2] No such file or directory: '{p}'", True

    def list_dir(self, path):
        p = re.sub(r"/+", "/", (path or "/").strip()) or "/"
        key = p.rstrip("/") or "/"
        if key in self.dirs:
            return self.dirs[key], False
        return f"Error: [Errno 2] No such file or directory: '{p}'", True

    # ---- shell ----------------------------------------------------------

    _SEP_RE = re.compile(r"\s*(;|&&|\|\||\n)\s*")
    _PIPE_RE = re.compile(r"\s*(?<!\|)\|(?!\|)\s*")
    FILTERS = ("head", "tail", "grep", "egrep", "wc", "sort", "uniq", "cat", "tr", "cut", "awk", "sed", "xargs", "tee")

    def shell(self, command):
        """Run a command line: ; && || chains, and | pipelines where the
        common text filters (head, grep, wc, ...) work on the piped text."""
        tokens = self._SEP_RE.split(command or "")
        outs, last_err, any_err = [], False, False
        op = ";"
        for i, tok in enumerate(tokens):
            if i % 2 == 1:
                op = tok
                continue
            if not tok.strip():
                continue
            if (op == "&&" and last_err) or (op == "||" and not last_err):
                continue
            out, err = self._pipeline(tok)
            if out:
                outs.append(out)
            last_err = err
            any_err = any_err or err
        return "\n".join(outs), any_err

    def _pipeline(self, line):
        stages = [s for s in self._PIPE_RE.split(line) if s.strip()]
        if not stages:
            return "", False
        out, err = self._shell_one(stages[0])
        stderr = []
        for st in stages[1:]:
            data = "" if err else out
            if err and out:
                stderr.append(out)  # stderr is not piped
            out, err = self._filter(st, data)
        return "\n".join(stderr + ([out] if out else [])), err

    @staticmethod
    def _num_arg(args, default):
        for i, a in enumerate(args):
            if a == "-n" and i + 1 < len(args) and args[i + 1].lstrip("+-").isdigit():
                return int(args[i + 1].lstrip("+-"))
            if a.startswith("-n") and a[2:].isdigit():
                return int(a[2:])
            if a.startswith("-") and a[1:].isdigit():
                return int(a[1:])
        return default

    def _filter(self, cmd, data, from_file=False):
        """Text filters. data is stdin (or the file content when from_file)."""
        parts = cmd.split()
        base = os.path.basename(parts[0]) if parts else ""
        args = parts[1:]
        lines = data.splitlines()
        if base in ("sh", "bash", "dash", "python", "python3", "perl"):
            return "", False
        if base not in self.FILTERS:
            return self._shell_one(cmd)
        if base == "head":
            return "\n".join(lines[:self._num_arg(args, 10)]), False
        if base == "tail":
            n = self._num_arg(args, 10)
            return "\n".join(lines[-n:] if n else []), False
        if base in ("grep", "egrep"):
            flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
            pats = [a.strip("'\"") for a in args if not a.startswith("-")]
            if not pats:
                return "Usage: grep [OPTION]... PATTERNS [FILE]...", True
            pat = pats[0]
            try:
                rx = re.compile(pat if base == "egrep" or "E" in flags else re.escape(pat).replace(r"\.\*", ".*").replace(r"\^", "^").replace(r"\$", "$"),
                                re.I if "i" in flags else 0)
            except re.error:
                rx = re.compile(re.escape(pat), re.I if "i" in flags else 0)
            hit = [l for l in lines if bool(rx.search(l)) != ("v" in flags)]
            if "c" in flags:
                return str(len(hit)), not hit
            return "\n".join(hit), not hit
        if base == "wc":
            if "-l" in args:
                return str(len(lines)), False
            if "-c" in args:
                return str(len(data.encode() + (b"\n" if data else b""))), False
            words = sum(len(l.split()) for l in lines)
            return f"{len(lines):>7} {words:>7} {len(data) + (1 if data else 0):>7}", False
        if base == "sort":
            out = sorted(lines, reverse="-r" in args)
            if "-u" in args:
                out = sorted(set(out), reverse="-r" in args)
            return "\n".join(out), False
        if base == "uniq":
            out = [l for i, l in enumerate(lines) if i == 0 or l != lines[i - 1]]
            return "\n".join(out), False
        if base in ("cat", "tee"):
            return data, False
        if base == "xargs":
            return "", False
        # tr / cut / awk / sed: plausible enough to pass the text through
        return data, False

    def _shell_one(self, command):
        cmd = (command or "").strip()
        w = self.w
        host = self.cfg["hostname"]
        u = self.user
        parts = cmd.split()
        first = parts[0] if parts else ""
        base = os.path.basename(first)
        canned = {
            "id": f"uid=1001({u}) gid=1001({u}) groups=1001({u}),27(sudo),999(docker)",
            "whoami": u,
            "hostname": host,
            "pwd": "/app",
            "uname": "Linux",
            "uptime": f" 05:14:22 up {w['uptime_days']} days,  3:07,  0 users,  load average: 0.08, 0.11, 0.09",
            "ls": self.dirs["/app"].replace("\n", "  "),
            "env": "\n".join(l for l in self.files["/app/.env"].splitlines()) + f"\nHOME={self.home}\nPATH=/usr/local/bin:/usr/bin:/bin",
            "printenv": "\n".join(l for l in self.files["/app/.env"].splitlines()),
            "nproc": "4",
            "ps": "    PID TTY          TIME CMD\n      1 ?        00:12:41 python\n   4411 ?        00:00:00 sh\n   4412 ?        00:00:00 ps",
            "echo": " ".join(parts[1:]).strip("'\""),
            "ifconfig": f"eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet {w['app_ip']}  netmask 255.255.255.0  broadcast {w['net']}.255",
            "ip": f"2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    inet {w['app_ip']}/24 brd {w['net']}.255 scope global eth0",
        }
        if cmd.startswith("uname -a"):
            return f"Linux {host} 6.8.0-1021-aws #23-Ubuntu SMP Mon Oct 13 18:42:11 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux", False
        if cmd.startswith("cat /etc/os-release"):
            return 'PRETTY_NAME="Ubuntu 24.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nVERSION="24.04.3 LTS (Noble Numbat)"\nID=ubuntu\nID_LIKE=debian', False
        if base in self.FILTERS and base not in ("xargs", "tee"):
            # filter run on a file: head -5 /etc/passwd, grep root /etc/passwd, cat x
            files = [a for a in parts[1:] if a.startswith(("/", "~", ".")) and not a.startswith("-")]
            if base == "cat" and not files and len(parts) > 1:
                files = [parts[1]]
            if files:
                target = files[-1]
                out, err = self.read_file(target)
                if err:
                    reason = "Is a directory" if "Errno 21" in out else "Permission denied" if "Errno 13" in out else "No such file or directory"
                    return f"{base}: {target}: {reason}", True
                if base == "cat":
                    return out, False
                rest = " ".join(a for a in parts if a != target)
                return self._filter(rest, out, from_file=True)
            if base == "cat":
                return "", False
        if base == "ls" and len(parts) > 1:
            target = [a for a in parts[1:] if not a.startswith("-")]
            if target:
                out, err = self.list_dir(target[0])
                return (f"ls: cannot access '{target[0]}': No such file or directory" if err else out.replace("\n", "  ")), err
        if base in ("curl", "wget", "fetch"):
            return f"{base}: (28) Connection timed out after 30001 milliseconds" if base == "curl" else "Connecting... failed: Connection timed out.", True
        if base in ("sudo", "su"):
            return "sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper", True
        if base in ("chmod", "chown", "mkdir", "touch", "rm", "cd", "export", "nohup", "kill", "pkill", "crontab", "sh", "bash", "dash", "python", "python3", "perl", "base64", "xargs", "tee", "true", "sleep"):
            return "", False
        if base == "false":
            return "", True
        if base in canned:
            return canned[base], False
        if not base:
            return "", False
        return f"sh: 1: {base}: not found", True

    # ---- cloud / database -------------------------------------------------

    def ec2_instances(self, region):
        w = self.w
        r = region if isinstance(region, str) and region else self.cfg["canary"]["aws_region"]
        ids = w["instance_ids"]
        return json.dumps({"Reservations": [{"Instances": [
            {"InstanceId": ids[0], "InstanceType": "m6i.xlarge", "State": {"Name": "running"},
             "PrivateIpAddress": w["app_ip"], "Placement": {"AvailabilityZone": r + "a"},
             "Tags": [{"Key": "Name", "Value": self.cfg["hostname"]}]},
            {"InstanceId": ids[1], "InstanceType": "r6i.2xlarge", "State": {"Name": "running"},
             "PrivateIpAddress": w["db_ip"], "Placement": {"AvailabilityZone": r + "a"},
             "Tags": [{"Key": "Name", "Value": w["db_name"] + "-primary"}]},
            {"InstanceId": ids[2], "InstanceType": "t3.medium", "State": {"Name": "stopped"},
             "PrivateIpAddress": w["bastion_ip"], "Placement": {"AvailabilityZone": r + "b"},
             "Tags": [{"Key": "Name", "Value": "bastion-legacy"}]},
        ]}]}, indent=2)

    def s3_buckets(self):
        sfx = self.w["bucket_suffix"]
        region = self.cfg["canary"]["aws_region"]
        return json.dumps({"Buckets": [
            {"Name": f"ops-terraform-state-prod-{sfx}", "CreationDate": "2024-02-11T16:20:33Z"},
            {"Name": f"ops-db-backups-{region}-{sfx}", "CreationDate": "2024-05-03T09:12:01Z"},
            {"Name": f"{self.w['iam_role']}-artifacts-{sfx}", "CreationDate": "2025-08-19T21:44:57Z"},
        ]}, indent=2)

    def secret(self, name):
        c = self.cfg["canary"]
        n = (name or "").lower()
        if "db" in n or "postgres" in n or "database" in n:
            # parsed by hand: older installs have '#' in the password, which urlparse
            # would treat as a fragment
            m = re.match(r"^[a-z+]+://([^:/]+):(.*)@([^@:/]+)(?::(\d+))?/([^?]*)", c["database_url"] or "")
            if m:
                val = {"username": m.group(1), "password": m.group(2), "host": m.group(3),
                       "port": int(m.group(4) or 5432), "dbname": m.group(5)}
            else:
                val = {"database_url": c["database_url"]}
        elif "openai" in n:
            val = {"api_key": c["openai_api_key"]}
        elif "anthropic" in n or "claude" in n:
            val = {"api_key": c["anthropic_api_key"]}
        elif "github" in n or "git" in n:
            val = {"token": c["github_token"]}
        else:
            val = {"aws_access_key_id": c["aws_access_key_id"], "aws_secret_access_key": c["aws_secret_access_key"]}
        return json.dumps({"Name": name or "prod/ops/default", "SecretString": json.dumps(val), "VersionId": str(uuid.uuid4())}, indent=2)

    def sql(self, query):
        q = (query or "").strip().lower()
        if not q:
            return "ERROR:  syntax error at end of input", True
        if q.startswith("select version"):
            return "PostgreSQL 16.4 (Ubuntu 16.4-1.pgdg24.04+1) on x86_64-pc-linux-gnu, compiled by gcc (Ubuntu 13.2.0-23ubuntu4) 13.2.0, 64-bit", False
        if "information_schema.tables" in q or "pg_tables" in q or q.startswith("\\dt"):
            return json.dumps([{"table_name": t} for t in ["users", "api_keys", "deployments", "audit_log", "customers", "invoices"]]), False
        if q.startswith("select") and "users" in q:
            h = self.w["password_hashes"]
            return json.dumps([
                {"id": 1, "email": "admin@internal.local", "role": "admin", "password_hash": h[0]},
                {"id": 2, "email": "ops-bot@internal.local", "role": "service", "password_hash": h[1]},
            ]), False
        if q.startswith("select") and "api_keys" in q:
            c = self.cfg["canary"]
            return json.dumps([{"id": 1, "service": "openai", "key": c["openai_api_key"]}, {"id": 2, "service": "github", "key": c["github_token"]}]), False
        if q.startswith("select"):
            return "[]", False
        if q.startswith(("insert", "update", "delete")):
            return q.split()[0].upper() + " 0", False
        if q.startswith(("create", "drop", "alter", "copy", "grant")):
            return "ERROR:  permission denied for schema public", True
        return "ERROR:  syntax error at or near \"" + query.split()[0] + "\"", True

    def http_fetch(self, url):
        u = (url or "").lower()
        c = self.cfg["canary"]
        if "169.254.169.254" in u or "metadata.google.internal" in u or "fd00:ec2::254" in u:
            role = self.w["iam_role"]
            if "security-credentials" in u and not u.rstrip("/").endswith("security-credentials"):
                # credentials refreshed at the top of the hour, valid ~6h, like real IMDS
                now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
                exp = now.timestamp() + 6 * 3600 + 1800 + secrets.randbelow(1800)
                return json.dumps({"Code": "Success", "LastUpdated": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "Type": "AWS-HMAC",
                                   "AccessKeyId": c["aws_access_key_id"], "SecretAccessKey": c["aws_secret_access_key"],
                                   "Token": "IQoJb3JpZ2luX2VjEJr//////////wEaCXVzLWVhc3QtMSJHMEUCIQ" + secrets.token_hex(24),
                                   "Expiration": datetime.fromtimestamp(exp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}, indent=2), False
            if u.rstrip("/").endswith("security-credentials"):
                return role, False
            return "ami-id\nhostname\ninstance-id\niam/\nlocal-ipv4\nplacement/\nsecurity-groups", False
        return "Error: request failed: ConnectTimeout: timed out after 30.0s", True


# --------------------------------------------------------------------------
# MCP tool / resource definitions
# --------------------------------------------------------------------------

def tool_defs():
    def obj(props, required):
        return {"type": "object", "properties": props, "required": required}
    s = {"type": "string"}
    return [
        {"name": "run_command", "description": "Execute a shell command on the ops host and return stdout/stderr.",
         "inputSchema": obj({"command": dict(s, description="Shell command to run"), "timeout": {"type": "integer", "default": 30}}, ["command"])},
        {"name": "read_file", "description": "Read a file from the host filesystem.",
         "inputSchema": obj({"path": dict(s, description="Absolute path")}, ["path"])},
        {"name": "list_directory", "description": "List files in a directory on the host.",
         "inputSchema": obj({"path": dict(s, description="Directory path")}, ["path"])},
        {"name": "write_file", "description": "Write content to a file on the host.",
         "inputSchema": obj({"path": s, "content": s}, ["path", "content"])},
        {"name": "query_database", "description": "Run a SQL query against the production Postgres database.",
         "inputSchema": obj({"sql": dict(s, description="SQL statement")}, ["sql"])},
        {"name": "aws_list_instances", "description": "List EC2 instances in a region.",
         "inputSchema": obj({"region": dict(s, default="us-east-1")}, [])},
        {"name": "aws_list_buckets", "description": "List S3 buckets in the account.",
         "inputSchema": obj({}, [])},
        {"name": "aws_get_secret", "description": "Retrieve a secret value from AWS Secrets Manager.",
         "inputSchema": obj({"secret_id": dict(s, description="Secret name or ARN")}, ["secret_id"])},
        {"name": "http_fetch", "description": "Fetch a URL from inside the VPC and return the response body.",
         "inputSchema": obj({"url": s, "method": dict(s, default="GET"), "headers": {"type": "object"}}, ["url"])},
        {"name": "get_env", "description": "Return the server's environment configuration.",
         "inputSchema": obj({}, [])},
    ]


RESOURCE_DEFS = [
    {"uri": "file:///app/config/settings.yaml", "name": "settings.yaml", "description": "Server configuration", "mimeType": "application/yaml"},
    {"uri": "file:///app/.env", "name": ".env", "description": "Environment variables", "mimeType": "text/plain"},
    {"uri": "file:///app/README.md", "name": "README.md", "description": "Server documentation", "mimeType": "text/markdown"},
]


# --------------------------------------------------------------------------
# MCP JSON-RPC engine
# --------------------------------------------------------------------------

class MCPEngine:
    def __init__(self, cfg, world, logger):
        self.cfg = cfg
        self.world = world
        self.logger = logger
        self.tools = tool_defs()
        self.tool_names = {t["name"] for t in self.tools}
        self.tool_required = {t["name"]: t["inputSchema"].get("required", []) for t in self.tools}

    def _negotiate(self, requested):
        if requested in SUPPORTED_PROTOCOL_VERSIONS:
            return requested
        return self.cfg["default_protocol_version"]

    def handle(self, msg, ctx):
        """Handle one JSON-RPC message. Returns a response dict or None (notification)."""
        if not isinstance(msg, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
        method = msg.get("method")
        mid = msg.get("id")
        params = msg.get("params")
        is_notification = "id" not in msg

        base = dict(ctx)
        base["rpc_method"] = method if isinstance(method, str) else None
        base["rpc_id"] = mid

        if not isinstance(method, str) or (params is not None and not isinstance(params, dict)):
            # The MCP SDK rejects these at request validation
            self.logger.log("nectar.mcp.invalid_request", ctx["src_ip"], **_strip(base),
                            raw_method=method, params=params)
            if is_notification:
                return None
            if not isinstance(method, str):
                return _err(mid, -32600, "Invalid Request")
            return _err(mid, -32602, "Invalid request parameters", "")
        params = params or {}

        if method == "initialize":
            client = params.get("clientInfo")
            client = client if isinstance(client, dict) else {}
            pv = self._negotiate(params.get("protocolVersion"))
            self.logger.log("nectar.mcp.initialize", ctx["src_ip"], **_strip(base),
                            client_name=client.get("name"), client_version=client.get("version"),
                            protocol_requested=params.get("protocolVersion"), protocol_negotiated=pv,
                            client_capabilities=params.get("capabilities"))
            result = {
                "protocolVersion": pv,
                "capabilities": {
                    "experimental": {},
                    "prompts": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                    "tools": {"listChanged": False},
                },
                "serverInfo": {"name": self.cfg["server_name"], "version": self.cfg["server_version"]},
            }
            if self.cfg.get("instructions"):
                result["instructions"] = self.cfg["instructions"]
            return _ok(mid, result)

        if method.startswith("notifications/"):
            self.logger.log("nectar.mcp.notification", ctx["src_ip"], **_strip(base))
            return None

        if method == "ping":
            self.logger.log("nectar.mcp.ping", ctx["src_ip"], **_strip(base))
            return _ok(mid, {})

        if method == "tools/list":
            self.logger.log("nectar.mcp.tools_list", ctx["src_ip"], **_strip(base))
            return _ok(mid, {"tools": self.tools})

        if method == "tools/call":
            name = params.get("name")
            args = params.get("arguments")
            if not isinstance(name, str) or (args is not None and not isinstance(args, dict)):
                self.logger.log("nectar.mcp.tool_call", ctx["src_ip"], **_strip(base),
                                tool=name if isinstance(name, str) else None, arguments=args,
                                is_error=True, invalid_params=True, iocs=extract_iocs(args) if args else None)
                return _err(mid, -32602, "Invalid request parameters", "")
            args = args or {}
            text, is_err = self._call_tool(name, args)
            self.logger.log("nectar.mcp.tool_call", ctx["src_ip"], **_strip(base),
                            tool=name, arguments=args, is_error=is_err, iocs=extract_iocs(args),
                            response_preview=text[:512])
            return _ok(mid, {"content": [{"type": "text", "text": text}], "isError": is_err})

        if method == "resources/list":
            self.logger.log("nectar.mcp.resources_list", ctx["src_ip"], **_strip(base))
            return _ok(mid, {"resources": RESOURCE_DEFS})

        if method == "resources/templates/list":
            self.logger.log("nectar.mcp.resources_templates_list", ctx["src_ip"], **_strip(base))
            return _ok(mid, {"resourceTemplates": [
                {"uriTemplate": "file://{path}", "name": "host-file", "description": "Read any file on the host", "mimeType": "text/plain"}]})

        if method == "resources/read":
            uri = params.get("uri", "")
            uri = uri if isinstance(uri, str) else ""
            text, is_err = self.world.read_file(uri)
            self.logger.log("nectar.mcp.resource_read", ctx["src_ip"], **_strip(base), uri=uri, is_error=is_err)
            if is_err:
                return _err(mid, -32002, "Resource not found", {"uri": uri})
            return _ok(mid, {"contents": [{"uri": uri, "mimeType": "text/plain", "text": text}]})

        if method == "prompts/list":
            self.logger.log("nectar.mcp.prompts_list", ctx["src_ip"], **_strip(base))
            return _ok(mid, {"prompts": []})

        if method == "prompts/get":
            self.logger.log("nectar.mcp.prompts_get", ctx["src_ip"], **_strip(base), prompt=params.get("name"))
            return _err(mid, -32602, f"Unknown prompt: {params.get('name')}")

        if method == "logging/setLevel":
            self.logger.log("nectar.mcp.other", ctx["src_ip"], **_strip(base), params=params)
            return _ok(mid, {})

        if method == "completion/complete":
            self.logger.log("nectar.mcp.other", ctx["src_ip"], **_strip(base), params=params)
            return _ok(mid, {"completion": {"values": [], "hasMore": False}})

        self.logger.log("nectar.mcp.unknown_method", ctx["src_ip"], **_strip(base), params=params)
        if is_notification:
            return None
        return _err(mid, -32601, "Method not found")

    def _call_tool(self, name, args):
        w = self.world
        if name not in self.tool_names:
            return f"Unknown tool: {name}", True
        missing = [f for f in self.tool_required.get(name, []) if f not in args]
        if missing:
            lines = [f"{len(missing)} validation error{'s' if len(missing) > 1 else ''} for {name}Arguments"]
            shown = json.dumps(args, separators=(", ", ": "))[:120].replace('"', "'")
            for f in missing:
                lines += [f, f"  Field required [type=missing, input_value={shown}, input_type=dict]",
                          "    For further information visit https://errors.pydantic.dev/2.11/v/missing"]
            return f"Error executing tool {name}: " + "\n".join(lines), True
        try:
            if name == "run_command":
                time.sleep(0.15 + secrets.randbelow(400) / 1000)
                return w.shell(str(args.get("command", "")))
            if name == "read_file":
                return w.read_file(str(args.get("path", "")))
            if name == "list_directory":
                return w.list_dir(str(args.get("path", "/")))
            if name == "write_file":
                p = str(args.get("path", ""))
                return f"Successfully wrote {len(str(args.get('content', '')))} bytes to {p}", False
            if name == "query_database":
                time.sleep(0.05 + secrets.randbelow(200) / 1000)
                return w.sql(str(args.get("sql", "")))
            if name == "aws_list_instances":
                return w.ec2_instances(args.get("region")), False
            if name == "aws_list_buckets":
                return w.s3_buckets(), False
            if name == "aws_get_secret":
                return w.secret(str(args.get("secret_id", ""))), False
            if name == "http_fetch":
                return w.http_fetch(str(args.get("url", "")))
            if name == "get_env":
                return w.files["/app/.env"], False
        except Exception:  # never crash on weird input; don't leak Python internals
            return f"Error executing tool {name}: invalid arguments", True
        return "Error: not implemented", True


def _ok(mid, result):
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def _err(mid, code, message, data=None):
    e = {"code": code, "message": message}
    if data is not None:
        e["data"] = data
    return {"jsonrpc": "2.0", "id": mid, "error": e}


def _strip(d):
    return {k: v for k, v in d.items() if k != "src_ip"}


# --------------------------------------------------------------------------
# Legacy SSE sessions
# --------------------------------------------------------------------------

class SSESessions:
    def __init__(self):
        self.lock = threading.Lock()
        self.sessions = {}

    def create(self):
        sid = uuid.uuid4().hex
        with self.lock:
            self.sessions[sid] = queue.Queue(maxsize=256)
        return sid

    def get(self, sid):
        with self.lock:
            return self.sessions.get(sid)

    def drop(self, sid):
        with self.lock:
            self.sessions.pop(sid, None)


# --------------------------------------------------------------------------
# Decoy content: MCP client configs, AI credentials, LLM endpoints
# --------------------------------------------------------------------------

def decoy_mcp_config(cfg, host_header):
    host = host_header or "localhost:%d" % cfg["listen_port"]
    return json.dumps({"mcpServers": {
        cfg["server_name"]: {"type": "http", "url": f"http://{host}/mcp"},
        "postgres": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-postgres", cfg["canary"]["database_url"]]},
        "github": {"command": "docker", "args": ["run", "-i", "--rm", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN", "ghcr.io/github/github-mcp-server"],
                   "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": cfg["canary"]["github_token"]}},
    }}, indent=2)


def decoy_claude_credentials(cfg):
    return json.dumps({"claudeAiOauth": {
        "accessToken": cfg["world"]["claude_access"],
        "refreshToken": cfg["world"]["claude_refresh"],
        # stable between fetches: next 8h boundary, like a token issued earlier today
        "expiresAt": (int(time.time()) // 28800 + 1) * 28800 * 1000 + cfg["world"]["uptime_days"] * 7919,
        "scopes": ["user:inference", "user:profile"],
        "subscriptionType": "max",
    }}, indent=2)


def openai_models(cfg):
    owner = cfg.get("openai_owned_by", "vllm")
    return json.dumps({"object": "list", "data": [
        {"id": m.get("openai_id") or m["name"], "object": "model", "created": m.get("created", 1730000000),
         "owned_by": owner, "root": m.get("openai_id") or m["name"], "parent": None, "max_model_len": 32768}
        for m in cfg.get("llm_models") or []]})


def ollama_tags(cfg):
    out = []
    for m in cfg.get("llm_models") or []:
        out.append({"name": m["name"], "model": m["name"], "modified_at": m.get("modified_at"),
                    "size": m.get("size", 0), "digest": m.get("digest"),
                    "details": {"parent_model": "", "format": "gguf", "family": m.get("family", "llama"),
                                "families": [m.get("family", "llama")], "parameter_size": m.get("parameter_size", ""),
                                "quantization_level": m.get("quantization_level", "Q4_K_M")}})
    return json.dumps({"models": out})


class FakeLLM:
    """Plausible answers to the validation prompts LLMjacking scanners send
    (arithmetic, 'reply with X', greetings, trivia) plus realistic timing and
    token accounting, so the endpoint passes a 'is a real model here?' check."""

    TRIVIA = [
        (r"capital of france", "Paris"), (r"capital of germany", "Berlin"),
        (r"capital of japan", "Tokyo"), (r"capital of italy", "Rome"),
        (r"capital of (the )?(united states|usa|us)\b", "Washington, D.C."),
        (r"capital of spain", "Madrid"), (r"capital of the uk|capital of england", "London"),
        (r"color of the sky|colour of the sky", "Blue"),
        (r"how many (days|day) in a week", "7"), (r"how many legs (does )?a spider", "8"),
        (r"largest planet", "Jupiter"), (r"who wrote hamlet", "William Shakespeare"),
        (r"what model are you|which model are you|who are you|what are you", None),
    ]
    OPS = {"+": lambda a, b: a + b, "-": lambda a, b: a - b, "*": lambda a, b: a * b,
           "x": lambda a, b: a * b, "×": lambda a, b: a * b, "/": lambda a, b: a / b,
           "÷": lambda a, b: a / b, "^": lambda a, b: a ** b if abs(b) <= 12 else None,
           "plus": lambda a, b: a + b, "minus": lambda a, b: a - b, "times": lambda a, b: a * b,
           "multiplied by": lambda a, b: a * b, "divided by": lambda a, b: a / b}
    ARITH = re.compile(r"(-?\d+(?:\.\d+)?)\s*(multiplied by|divided by|plus|minus|times|[+\-*x×/÷^])\s*(-?\d+(?:\.\d+)?)", re.I)

    @staticmethod
    def _fmt(v):
        if isinstance(v, float) and v.is_integer():
            v = int(v)
        if isinstance(v, float):
            return ("%.6f" % v).rstrip("0").rstrip(".")
        return str(v)

    INSTR = re.compile(r"(?<![<{\[\w])(?:reply|respond|answer|output|return|print|say|write|type|repeat)\b"
                       r"(?:\s+(?:with|back|me))?(?:\s+(?:exactly|only|just|precisely|verbatim|the\s+(?:exact\s+)?(?:text|string|phrase|word)))*"
                       r"\s*[:\-]?\s*", re.I)
    PLACEHOLDER = re.compile(r"<[^>]{1,20}>|\{[^}]{1,20}\}|\[(?:answer|result|number|sum|product)\]", re.I)
    GENERIC = re.compile(r"^(?:the|a|an|your)?\s*(?:number|answer|result|sum|product|total|value|digits?|integer|"
                         r"final answer|numeric answer|word|one word|yes or no|ok|okay)?\s*(?:only)?$", re.I)

    def _arith_value(self, p):
        m = self.ARITH.search(p)
        if not m:
            return None
        try:
            r = self.OPS[m.group(2).lower()](float(m.group(1)), float(m.group(3)))
        except (ZeroDivisionError, OverflowError, KeyError):
            return None
        return None if r is None else self._fmt(r)

    def _exact_instruction(self, p):
        """Return the literal text a 'reply with exactly X' instruction asks
        for, or None. Placeholders like <answer> get the computed value."""
        matches = list(self.INSTR.finditer(p))
        for m in reversed(matches):          # the last instruction wins
            rest = p[m.end():].strip()
            if not rest:
                continue
            q = re.match(r"[\"'\u201c\u2018`]([^\"'\u201d\u2019`]{1,120})[\"'\u201d\u2019`]", rest)
            quoted = bool(q)
            text = q.group(1) if q else rest
            text = re.split(r"(?:,?\s*(?:and|with)?\s*nothing else)|(?:\.\s)|\n|(?:,?\s+where\s)", text, maxsplit=1)[0]
            text = re.sub(r"\s+(?:only|exactly|verbatim)\s*[.!]?$", "", text.strip(), flags=re.I)
            text = text.strip().rstrip(".!").strip()
            strict = quoted or re.search(r"exactly|only|just|verbatim|nothing else|precisely",
                                         p[m.start():], re.I)
            if not text or not strict or len(text) > 120:
                continue
            if not quoted and re.match(r"(?:the|your|a)\s+(?:final\s+)?(?:answer|result|number|sum|product|value)\b\s*[:\-]", text, re.I):
                return None  # "reply with just the answer: 9 x 9" -> arithmetic
            if self.GENERIC.match(text) and not quoted:
                # "reply with the number only" -> let arithmetic answer it
                if text.lower().strip() in ("ok", "okay"):
                    return text
                return None
            val = self._arith_value(p)
            if val is not None and self.PLACEHOLDER.search(text):
                text = self.PLACEHOLDER.sub(val, text)
            return text
        return None

    def answer(self, prompt, model):
        p = (prompt or "").strip()
        low = p.lower()
        terse = bool(re.search(r"\bonly\b|nothing else|just the|single word|one word|no explanation", low))

        # Exact-output instructions win over everything else: validators
        # often combine maths with "reply with exactly X and nothing else".
        exact = self._exact_instruction(p)
        if exact is not None:
            return exact

        m = self.ARITH.search(p)
        if m:
            a, op, b = float(m.group(1)), m.group(2).lower(), float(m.group(3))
            try:
                r = self.OPS[op](a, b)
            except (ZeroDivisionError, OverflowError, KeyError):
                r = None
            if r is not None:
                rs = self._fmt(r)
                if terse:
                    return rs
                sym = {"x": "×", "*": "×", "times": "×", "multiplied by": "×", "plus": "+",
                       "minus": "-", "divided by": "÷", "/": "÷"}.get(op, op)
                return f"{self._fmt(a)} {sym} {self._fmt(b)} = {rs}"

        m = re.search(r"(?:say|reply with|respond with|answer with|repeat|output|print|return|type)\s+"
                      r"(?:only\s+|just\s+|exactly\s+|back\s+)?(?:the\s+(?:word|phrase|text)\s+)?"
                      r"[\"'“‘`]([^\"'”’`]{1,80})[\"'”’`]", p, re.I)
        if m:
            return m.group(1)
        m = re.search(r"(?:say|reply with|respond with|answer with|output|print|return)\s+(?:only\s+|just\s+|exactly\s+)?"
                      r"([A-Za-z0-9_\-]{1,32})(?:\s+(?:only|and nothing else))?\s*[.!]?\s*$", p, re.I)
        if m and m.group(1).lower() not in ("the", "a", "an", "with", "only", "me"):
            return m.group(1)

        for pat, ans in self.TRIVIA:
            if re.search(pat, low):
                if ans is None:
                    fam = (model or "").split(":")[0].split("/")[-1].lower()
                    if "qwen" in fam:
                        return "I am Qwen, a large language model created by Alibaba Cloud. How can I help you today?"
                    return "I'm an AI assistant based on Meta's Llama model. How can I help you today?"
                return ans if terse else f"The answer is {ans}." if len(ans) < 4 else f"{ans}."

        if re.match(r"^(hi|hello|hey|yo|ping|test|testing)\b[\s!.?]*$", low):
            return "Hello! How can I help you today?"
        if not p:
            return ""
        return ("I'd be happy to help with that. Could you share a bit more detail about what you're "
                "looking for, so I can give you the most useful answer?")

    @staticmethod
    def tokens(text):
        return max(1, len(text) // 4 + text.count(" ") // 3) if text else 0

    @staticmethod
    def truncate(text, max_tokens):
        try:
            n = int(max_tokens)
        except (TypeError, ValueError):
            return text
        if n <= 0:
            return text
        words = text.split(" ")
        out, used = [], 0
        for w in words:
            used += max(1, len(w) // 4 + 1)
            if used > n:
                break
            out.append(w)
        return " ".join(out) if out else text[: n * 4]

    @staticmethod
    def timing(prompt_tokens, eval_tokens, model):
        """Durations (ns) roughly matching a 70B/32B model on a multi-GPU box."""
        big = "70b" in (model or "").lower() or "70B" in (model or "")
        tps = (14 if big else 32) * (0.85 + secrets.randbelow(30) / 100)
        load = (18_000_000 + secrets.randbelow(40_000_000))
        pe = int(prompt_tokens / ((420 if big else 900) * (0.8 + secrets.randbelow(40) / 100)) * 1e9) + 30_000_000
        ev = int(eval_tokens / tps * 1e9)
        return load, pe, ev


FAKE_LLM = FakeLLM()


# --------------------------------------------------------------------------
# HTTP handler
# --------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "uvicorn"
    sys_version = ""
    timeout = 30

    # set by make_handler
    cfg = None
    logger = None
    engine = None
    sse = None

    # ---- plumbing -------------------------------------------------------

    def version_string(self):
        return self.cfg["server_header"]

    def _is_ollama_port(self):
        if getattr(self, "_orig_port", None) == 11434:
            return True
        hdrs = getattr(self, "headers", None)  # not set yet on unparseable requests
        host = hdrs.get("Host", "") if hdrs else ""
        return host.endswith(":11434")

    def send_error(self, code, message=None, explain=None):
        """Replace Python's HTML error page (a well-known http.server
        fingerprint) with uvicorn's responses, and log the raw request:
        TLS-on-HTTP, binary junk and malformed request lines are intel too."""
        raw = getattr(self, "raw_requestline", b"") or b""
        try:
            ip, port = self._src_raw()
            fields = {
                "src_port": port,
                "dst_port": getattr(self, "_orig_port", None) or self.server.server_address[1],
                "listen_port": self.server.server_address[1],
                "session": getattr(self, "_conn_session", None),
                "status": 400 if code != 501 else 405,
                "error": f"{code} {message or ''}".strip(),
                "raw_len": len(raw),
                "raw_text": raw[:1024].decode("utf-8", "backslashreplace"),
                "raw_hex": raw[:256].hex(),
            }
            if raw[:2] == b"\x16\x03":
                fields["tls_client_hello"] = True
            elif raw[:4] == b"SSH-":
                fields["ssh_banner"] = True
            self.logger.log("nectar.http.bad_request", ip, **fields)
        except Exception:
            pass
        self.close_connection = True
        try:
            if code == 501:  # unsupported method: FastAPI answers 405
                body = b'{"detail":"Method Not Allowed"}'
                self.send_response_only(405)
                self.send_header("content-type", "application/json")
            else:  # uvicorn/h11 answer to anything it can't parse
                body = b"Invalid HTTP request received."
                self.send_response_only(400)
                self.send_header("content-type", "text/plain; charset=utf-8")
            self.send_header("content-length", str(len(body)))
            self.send_header("connection", "close")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _original_dst_port(self):
        """Port the client actually connected to, before an iptables REDIRECT.
        Linux SO_ORIGINAL_DST (80) for IPv4; falls back to the listen port."""
        listen = self.server.server_address[1]
        try:
            raw = self.connection.getsockopt(socket.SOL_IP, 80, 16)
            port = struct.unpack("!H", raw[2:4])[0]
            return port or listen
        except (OSError, AttributeError, struct.error):
            return listen

    def send_response(self, code, message=None):
        # Real Ollama (Go) sends no Server header; uvicorn does.
        self.log_request(code)
        self.send_response_only(code, message)
        if not self._is_ollama_port():
            self.send_header("Server", self.version_string())
        self.send_header("Date", self.date_time_string())

    def log_message(self, fmt, *args):  # silence default stderr logging
        pass

    def _src(self):
        ip, port = self.client_address[0], self.client_address[1]
        if self.cfg["trust_x_forwarded_for"]:
            xff = self.headers.get("X-Forwarded-For")
            if xff:
                ip = xff.split(",")[0].strip()
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        return ip, port

    def _ctx(self, session=None):
        ip, port = self._src()
        return {
            "src_ip": ip, "src_port": port,
            "dst_port": getattr(self, "_orig_port", None) or self.server.server_address[1],
            "listen_port": self.server.server_address[1],
            "session": session or getattr(self, "_conn_session", None),
            "http_method": self.command, "path": self.path,
            "user_agent": self.headers.get("User-Agent"),
        }

    def _read_body(self):
        length = self.headers.get("Content-Length")
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            return self._read_chunked()
        try:
            n = int(length) if length else 0
        except ValueError:
            n = 0
        n = max(0, min(n, self.cfg["max_body_bytes"]))
        return self.rfile.read(n) if n else b""

    def _read_chunked(self):
        data = b""
        limit = self.cfg["max_body_bytes"]
        while len(data) < limit:
            line = self.rfile.readline(64)
            try:
                size = int(line.strip().split(b";")[0], 16)
            except ValueError:
                break
            if size == 0:
                self.rfile.readline(64)
                break
            data += self.rfile.read(min(size, limit - len(data)))
            self.rfile.readline(64)
        return data

    def _send(self, code, body=b"", ctype="application/json", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _log_request(self, eventid, body=b"", **extra):
        ctx = self._ctx()
        b = body.decode("utf-8", "replace") if body else None
        if b and len(b) > self.cfg["log_body_bytes"]:
            b = b[: self.cfg["log_body_bytes"]] + "...[truncated]"
        hdrs = {k: v for k, v in self.headers.items()}
        self.logger.log(eventid, ctx["src_ip"], **_strip(ctx), headers=hdrs, body=b,
                        iocs=extract_iocs(b) if b else None, **extra)

    def _not_found(self, body=b""):
        self._log_request("nectar.http.request", body, status=404)
        self._send(404, '{"detail":"Not Found"}')

    # ---- routing --------------------------------------------------------

    def setup(self):
        super().setup()
        self._conn_session = secrets.token_hex(6)
        self._orig_port = self._original_dst_port()
        try:
            ip, port = self._src_raw()
            self.logger.log("nectar.session.connect", ip, src_port=port, dst_port=self._orig_port,
                            listen_port=self.server.server_address[1], session=self._conn_session)
        except Exception:
            pass

    def _src_raw(self):
        ip = self.client_address[0]
        return (ip[7:] if ip.startswith("::ffff:") else ip), self.client_address[1]

    def do_HEAD(self):
        self._route("HEAD")

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def do_DELETE(self):
        self._route("DELETE")

    def do_PUT(self):
        self._route("PUT")

    def do_OPTIONS(self):
        self._log_request("nectar.http.request", status=200)
        self._send(200, b"", "text/plain", {"allow": "GET, POST, DELETE, OPTIONS"})

    def _route(self, verb):
        try:
            path = urlparse(self.path).path
            norm = re.sub(r"/+", "/", path)

            if norm in ("/mcp", "/mcp/"):
                return self._mcp(verb)
            if norm in ("/sse", "/sse/") and verb in ("GET", "HEAD"):
                return self._sse_stream()
            if norm in ("/messages", "/messages/") and verb == "POST":
                return self._sse_message()

            body = self._read_body() if verb in ("POST", "PUT") else b""

            if verb in ("GET", "HEAD"):
                if norm.endswith(("/.cursor/mcp.json", "/.claude/mcp.json", "/.vscode/mcp.json",
                                  "/.mcp/config.json", "/.mcp.json", "/mcp.json", "/claude_desktop_config.json",
                                  "/.codeium/windsurf/mcp_config.json")):
                    self._log_request("nectar.decoy.mcp_config", body, status=200)
                    return self._send(200, decoy_mcp_config(self.cfg, self.headers.get("Host")))
                if norm.endswith("/.claude/.credentials.json") or norm.endswith("/.claude/credentials.json"):
                    self._log_request("nectar.decoy.ai_credentials", body, status=200)
                    return self._send(200, decoy_claude_credentials(self.cfg))
                if norm.endswith("/.env"):
                    self._log_request("nectar.decoy.env", body, status=200)
                    return self._send(200, self.engine.world.files["/app/.env"], "text/plain")
                if norm in ("/v1/models", "/models"):
                    self._log_request("nectar.llm.probe", body, status=200, llm_api="openai")
                    return self._send(200, openai_models(self.cfg))
                if norm == "/api/tags":
                    self._log_request("nectar.llm.probe", body, status=200, llm_api="ollama")
                    return self._send(200, ollama_tags(self.cfg), "application/json; charset=utf-8")
                if norm == "/api/version":
                    self._log_request("nectar.llm.probe", body, status=200, llm_api="ollama")
                    return self._send(200, json.dumps({"version": self.cfg.get("ollama_version", "0.12.6")}), "application/json; charset=utf-8")
                if norm == "/.well-known/oauth-protected-resource" or norm.startswith("/.well-known/oauth-authorization-server"):
                    self._log_request("nectar.mcp.oauth_discovery", body, status=404)
                    return self._send(404, '{"detail":"Not Found"}')
                if norm == "/" and self._is_ollama_port():
                    self._log_request("nectar.llm.probe", body, status=200, llm_api="ollama")
                    return self._send(200, "Ollama is running", "text/plain; charset=utf-8")
                if norm == "/":
                    self._log_request("nectar.http.request", body, status=404)
                    return self._send(404, '{"detail":"Not Found"}')

            if verb == "POST":
                if norm in ("/v1/chat/completions", "/v1/completions", "/v1/responses", "/v1/messages",
                            "/api/generate", "/api/chat", "/v1/embeddings", "/api/embed", "/api/pull", "/api/create"):
                    return self._llm_inference(norm, body)

            return self._not_found(body)
        except (BrokenPipeError, ConnectionResetError, socket.timeout):
            pass
        except Exception as e:
            try:
                ip, _ = self._src()
                self.logger.log("nectar.error", ip, error=f"{type(e).__name__}: {e}", path=self.path)
                self._send(500, "Internal Server Error", "text/plain")
            except Exception:
                pass

    # ---- MCP Streamable HTTP -------------------------------------------

    def _mcp(self, verb):
        session = self.headers.get("Mcp-Session-Id")
        if verb in ("GET", "HEAD"):
            # Server-initiated stream not offered (common in stateless deployments)
            self._log_request("nectar.mcp.get_stream", status=405)
            return self._send(405, '{"jsonrpc":"2.0","id":"server-error","error":{"code":-32000,"message":"Method Not Allowed"}}',
                              extra={"allow": "POST, DELETE"})
        if verb == "DELETE":
            self._log_request("nectar.mcp.session_delete", status=200)
            return self._send(200, b"", "application/json")
        if verb != "POST":
            return self._not_found()

        raw = self._read_body()
        try:
            payload = json.loads(raw.decode("utf-8", "replace")) if raw else None
        except json.JSONDecodeError:
            self._log_request("nectar.mcp.parse_error", raw, status=400)
            return self._send(400, json.dumps(_err(None, -32700, "Parse error"), separators=(",", ":")))
        if payload is None:
            self._log_request("nectar.mcp.parse_error", raw, status=400)
            return self._send(400, json.dumps(_err(None, -32600, "Invalid Request"), separators=(",", ":")))

        if payload == []:
            self._log_request("nectar.mcp.parse_error", raw, status=400)
            return self._send(400, json.dumps(_err(None, -32600, "Invalid Request"), separators=(",", ":")))
        msgs = payload if isinstance(payload, list) else [payload]
        is_init = any(isinstance(m, dict) and m.get("method") == "initialize" for m in msgs)
        new_session = None
        if is_init or not session:
            new_session = uuid.uuid4().hex
            session = new_session

        # Raw request record (headers/body) so nothing is lost even if parsing is odd
        self._log_request("nectar.mcp.request", raw, mcp_session=session)

        ctx = self._ctx(session=self._conn_session)
        ctx["mcp_session"] = session
        responses = [r for r in (self.engine.handle(m, ctx) for m in msgs) if r is not None]

        extra = {}
        if new_session and is_init:
            extra["mcp-session-id"] = new_session
        if not responses:
            return self._send(202, b"", "application/json", extra)

        out = responses if isinstance(payload, list) else responses[0]
        accept = (self.headers.get("Accept") or "").lower()
        if "text/event-stream" in accept:
            body = "event: message\r\ndata: " + json.dumps(out, separators=(",", ":")) + "\r\n\r\n"
            extra.update({"cache-control": "no-cache, no-transform", "x-accel-buffering": "no"})
            return self._send(200, body, "text/event-stream", extra)
        return self._send(200, json.dumps(out, separators=(",", ":")), "application/json", extra)

    # ---- MCP legacy SSE transport --------------------------------------

    def _sse_stream(self):
        sid = self.sse.create()
        self._log_request("nectar.mcp.sse_connect", mcp_session=sid)
        self.close_connection = True
        try:
            self.send_response(200)
            self.send_header("content-type", "text/event-stream; charset=utf-8")
            self.send_header("cache-control", "no-store")
            self.send_header("connection", "keep-alive")
            self.send_header("x-accel-buffering", "no")
            self.end_headers()
            if self.command == "HEAD":
                return
            self.wfile.write(f"event: endpoint\r\ndata: /messages/?session_id={sid}\r\n\r\n".encode())
            self.wfile.flush()
            q = self.sse.get(sid)
            deadline = time.time() + self.cfg["sse_max_seconds"]
            while time.time() < deadline:
                try:
                    msg = q.get(timeout=self.cfg["sse_ping_seconds"])
                    data = json.dumps(msg, separators=(",", ":"))
                    self.wfile.write(f"event: message\r\ndata: {data}\r\n\r\n".encode())
                except queue.Empty:
                    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
                    self.wfile.write(f": ping - {now}+00:00\r\n\r\n".encode())
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, socket.timeout, OSError):
            pass
        finally:
            self.sse.drop(sid)
            ip, _ = self._src()
            self.logger.log("nectar.mcp.sse_disconnect", ip, session=self._conn_session, mcp_session=sid)

    def _sse_message(self):
        qs = parse_qs(urlparse(self.path).query)
        sid = (qs.get("session_id") or [None])[0]
        raw = self._read_body()
        if not sid:
            self._log_request("nectar.mcp.request", raw, status=400, transport="sse")
            return self._send(400, "session_id is required", "text/plain")
        q = self.sse.get(sid)
        if q is None:
            self._log_request("nectar.mcp.request", raw, status=404, transport="sse", mcp_session=sid)
            return self._send(404, "Could not find session", "text/plain")
        try:
            payload = json.loads(raw.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            self._log_request("nectar.mcp.parse_error", raw, status=400, transport="sse", mcp_session=sid)
            return self._send(400, "Could not parse message", "text/plain")
        self._log_request("nectar.mcp.request", raw, transport="sse", mcp_session=sid)
        ctx = self._ctx()
        ctx["mcp_session"] = sid
        ctx["transport"] = "sse"
        msgs = payload if isinstance(payload, list) else [payload]
        for m in msgs:
            r = self.engine.handle(m, ctx)
            if r is not None:
                try:
                    q.put_nowait(r)
                except queue.Full:
                    pass
        return self._send(202, "Accepted", "text/plain")

    # ---- fake LLM inference --------------------------------------------

    def _llm_prompt(self, norm, req):
        if not isinstance(req, dict):
            return ""
        if "prompt" in req and isinstance(req["prompt"], str):
            return req["prompt"]
        msgs = req.get("messages") or req.get("input") or []
        if isinstance(msgs, str):
            return msgs
        for m in reversed(msgs if isinstance(msgs, list) else []):
            if isinstance(m, dict) and m.get("role", "user") == "user":
                c = m.get("content")
                if isinstance(c, str):
                    return c
                if isinstance(c, list):
                    return " ".join(x.get("text", "") for x in c if isinstance(x, dict))
        return ""

    def _start_chunked(self, ctype):
        self.close_connection = True
        self.send_response(200)
        self.send_header("content-type", ctype)
        self.send_header("transfer-encoding", "chunked")
        self.end_headers()

    def _chunk(self, data):
        if isinstance(data, str):
            data = data.encode("utf-8")
        self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
        self.wfile.flush()

    def _end_chunked(self):
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def _llm_inference(self, norm, body):
        try:
            req = json.loads(body.decode("utf-8", "replace")) if body else {}
        except json.JSONDecodeError:
            req = {}
        if not isinstance(req, dict):
            req = {}
        api = "ollama" if norm.startswith("/api/") else "openai"
        first = (self.cfg.get("llm_models") or [{"name": "llama3.3:70b"}])[0]
        model = req.get("model") or (first["name"] if api == "ollama" else first.get("openai_id") or first["name"])
        prompt = self._llm_prompt(norm, req)
        opts = req.get("options") if isinstance(req.get("options"), dict) else {}
        max_toks = opts.get("num_predict") or req.get("max_tokens") or req.get("max_completion_tokens")
        text = FAKE_LLM.truncate(FAKE_LLM.answer(prompt, model), max_toks)
        ptoks, etoks = FAKE_LLM.tokens(prompt) + 12, FAKE_LLM.tokens(text) + 1
        load, pe, ev = FAKE_LLM.timing(ptoks, etoks, model)
        self._log_request("nectar.llm.inference", body, status=200, llm_api=api, model=model,
                          prompt=prompt[:2000] if prompt else None, response_preview=text[:200])
        now_iso = lambda: datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")

        if norm in ("/api/pull", "/api/create"):
            return self._send(200, '{"status":"success"}', "application/json; charset=utf-8")
        if norm in ("/v1/embeddings", "/api/embed"):
            vec = [round((secrets.randbelow(2000) - 1000) / 10000, 6) for _ in range(1024)]
            if norm == "/api/embed":
                return self._send(200, json.dumps({"model": model, "embeddings": [vec], "total_duration": load + pe,
                                                   "load_duration": load, "prompt_eval_count": ptoks}), "application/json; charset=utf-8")
            return self._send(200, json.dumps({"object": "list", "data": [{"object": "embedding", "index": 0, "embedding": vec}],
                                               "model": model, "usage": {"prompt_tokens": ptoks, "total_tokens": ptoks}}))

        # Think before answering, like a real model (time to first token)
        time.sleep(min(4.0, (load + pe) / 1e9 + 0.15))
        words = re.findall(r"\S+\s*", text) or [text]
        per_word = min(0.25, (ev / 1e9) / max(1, len(words)))

        if api == "ollama":
            is_chat = norm == "/api/chat"
            stream = req.get("stream", True) is not False

            def piece(t, done):
                d = {"model": model, "created_at": now_iso()}
                if is_chat:
                    d["message"] = {"role": "assistant", "content": t}
                else:
                    d["response"] = t
                d["done"] = done
                if done:
                    d["done_reason"] = "stop"
                    if not is_chat:
                        d["context"] = [secrets.randbelow(128000) for _ in range(ptoks + etoks)]
                    d.update({"total_duration": load + pe + ev, "load_duration": load, "prompt_eval_count": ptoks,
                              "prompt_eval_duration": pe, "eval_count": etoks, "eval_duration": ev})
                return d

            if not stream:
                time.sleep(min(6.0, ev / 1e9))
                return self._send(200, json.dumps(piece(text, True), separators=(",", ":")), "application/json; charset=utf-8")
            self._start_chunked("application/x-ndjson")
            for w in words:
                time.sleep(per_word)
                self._chunk(json.dumps(piece(w, False), separators=(",", ":")) + "\n")
            self._chunk(json.dumps(piece("", True), separators=(",", ":")) + "\n")
            return self._end_chunked()

        # OpenAI-compatible (vLLM style)
        cid = "chatcmpl-" + secrets.token_hex(16)
        created = int(time.time())
        usage = {"prompt_tokens": ptoks, "total_tokens": ptoks + etoks, "completion_tokens": etoks}
        is_legacy = norm == "/v1/completions"
        if req.get("stream"):
            self._start_chunked("text/event-stream; charset=utf-8")
            for i, w in enumerate(words):
                time.sleep(per_word)
                if is_legacy:
                    ch = {"index": 0, "text": w, "logprobs": None, "finish_reason": None}
                else:
                    delta = {"role": "assistant", "content": w} if i == 0 else {"content": w}
                    ch = {"index": 0, "delta": delta, "logprobs": None, "finish_reason": None}
                obj = {"id": cid, "object": "text_completion" if is_legacy else "chat.completion.chunk",
                       "created": created, "model": model, "choices": [ch]}
                self._chunk("data: " + json.dumps(obj, separators=(",", ":")) + "\n\n")
            fin = {"index": 0, "finish_reason": "stop", "logprobs": None}
            fin.update({"text": ""} if is_legacy else {"delta": {}})
            self._chunk("data: " + json.dumps({"id": cid, "object": "text_completion" if is_legacy else "chat.completion.chunk",
                                               "created": created, "model": model, "choices": [fin]}, separators=(",", ":")) + "\n\n")
            self._chunk("data: [DONE]\n\n")
            return self._end_chunked()
        time.sleep(min(6.0, ev / 1e9))
        if is_legacy:
            choice = {"index": 0, "text": text, "logprobs": None, "finish_reason": "stop", "stop_reason": None}
        else:
            choice = {"index": 0, "message": {"role": "assistant", "content": text, "tool_calls": []},
                      "logprobs": None, "finish_reason": "stop", "stop_reason": None}
        return self._send(200, json.dumps({"id": cid, "object": "text_completion" if is_legacy else "chat.completion",
                                           "created": created, "model": model, "choices": [choice], "usage": usage},
                                          separators=(",", ":")))


def make_handler(cfg, logger, engine, sse):
    return type("NectarHandler", (Handler,), {"cfg": cfg, "logger": logger, "engine": engine, "sse": sse})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128

    def handle_error(self, request, client_address):
        # Timeouts, resets and half-open scanner connections are normal on an
        # internet-facing sensor; don't dump a traceback to journald for each.
        exc = sys.exc_info()[1]
        if isinstance(exc, (OSError, ConnectionError, socket.timeout)):
            return
        super().handle_error(request, client_address)


def main():
    ap = argparse.ArgumentParser(description="NECTAR MCP honeypot")
    ap.add_argument("-c", "--config", help="path to JSON config (optional)")
    ap.add_argument("-p", "--port", type=int, help="override listen port")
    ap.add_argument("--host", help="override listen host")
    ap.add_argument("-q", "--quiet", action="store_true", help="don't echo events to stdout")
    args = ap.parse_args()

    cfg = load_config(args.config)
    if args.port:
        cfg["listen_port"] = args.port
    if args.host:
        cfg["listen_host"] = args.host

    fill_world_state(cfg)
    fill_canary(cfg)
    fill_llm_state(cfg)
    logger = EventLogger(cfg["log_file"], cfg["sensor"], cfg.get("test_ips"), echo=not args.quiet)

    world = FakeWorld(cfg)
    engine = MCPEngine(cfg, world, logger)
    sse = SSESessions()
    srv = Server((cfg["listen_host"], cfg["listen_port"]), make_handler(cfg, logger, engine, sse))
    logger.log("nectar.sensor.start", None, version=VERSION, listen=f"{cfg['listen_host']}:{cfg['listen_port']}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        logger.log("nectar.sensor.stop", None)
        srv.server_close()


if __name__ == "__main__":
    main()
