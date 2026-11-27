"""Committee node with private share storage and certificate-bound peer identities."""

import argparse
import asyncio
import json
import os
import pathlib
import sqlite3
import time

from counters import node_counters
from crypto_core import (
    G1,
    ZR,
    G,
    digest,
    evaluate,
    evaluate_commit,
    fresh_scalar,
    gd,
    gs,
    lagrange,
    prove,
    sd,
)
from transport import context, peer_identity, read_frame, rpc, write_frame


class Node:
    def __init__(self, config):
        self.cfg = config
        self.identity = config["identity"]
        self.folder = pathlib.Path(config["state_dir"])
        self.folder.mkdir(parents=True, exist_ok=True)
        self.folder.chmod(0o700)
        self.current = None
        self.session = None
        self.received = {}
        self.pending = None
        self.errors = []
        self.peer_bytes = 0
        self.peer_messages = 0
        self.started = time.monotonic()
        self.tls = context(config["tls_dir"])
        self.server_tls = context(config["tls_dir"], True)
        path = self.folder / "active-private.json"
        if path.exists():
            self.current = json.loads(path.read_text())

    def save(self, name, value):
        target = self.folder / name
        temporary = self.folder / (name + ".new")
        with os.fdopen(
            os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w"
        ) as stream:
            json.dump(value, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(str(temporary), str(target))

    def event(self, name, **values):
        print(
            json.dumps(
                dict(node=self.identity, event=name, monotonic_s=time.monotonic(), **values)
            ),
            flush=True,
        )

    def public(self):
        return None if self.current is None else self.current["public"]

    async def send(self, destination, message):
        answer, size = await rpc(self.cfg["peers"], destination, message, self.tls)
        self.peer_bytes += size
        self.peer_messages += 1
        return destination, answer

    async def dispatch(self, sender, request):
        command = request.get("command")
        if command != "DEAL" and sender != "CONTROL":
            raise ValueError("management_identity_required")
        if command == "DEVICE_INIT":
            if self.identity != "N":
                raise ValueError("device_emulator_role_required")
            count = request["count"]
            if not isinstance(count, int) or not 0 <= count <= 20000:
                raise ValueError("device_count")
            gd(request["public_key"])
            self.device_cohort = request["cohort"]
            with sqlite3.connect(str(self.folder / "synthetic-devices.sqlite")) as db:
                db.execute(
                    "CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY, key_id TEXT, public_key TEXT)"
                )
                db.execute("DELETE FROM devices")
                db.executemany(
                    "INSERT INTO devices VALUES(?,?,?)",
                    ((i, request["key_id"], request["public_key"]) for i in range(count)),
                )
            return {"devices_initialized": count, "synthetic_clients": True}
        if command == "DEVICE_UPDATE":
            if self.identity != "N" or request["cohort"] != getattr(self, "device_cohort", None):
                raise ValueError("device_cohort")
            ids = request["ids"]
            if not isinstance(ids, list) or len(ids) > 100 or len(ids) != len(set(ids)):
                raise ValueError("device_batch")
            gd(request["public_key"])
            with sqlite3.connect(str(self.folder / "synthetic-devices.sqlite")) as db:
                for device in ids:
                    cursor = db.execute(
                        "UPDATE devices SET key_id=?, public_key=? WHERE id=?",
                        (request["key_id"], request["public_key"], device),
                    )
                    if cursor.rowcount != 1:
                        raise ValueError("unknown_synthetic_device")
            return {
                "acknowledged": ids,
                "configuration_digest": digest(
                    {"key_id": request["key_id"], "public_key": request["public_key"]}
                ),
            }
        if command == "DEVICE_STATUS":
            if self.identity != "N" or request["cohort"] != getattr(self, "device_cohort", None):
                raise ValueError("device_cohort")
            with sqlite3.connect(str(self.folder / "synthetic-devices.sqlite")) as db:
                count = db.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
                matching = db.execute(
                    "SELECT COUNT(*) FROM devices WHERE key_id=? AND public_key=?",
                    (request["key_id"], request["public_key"]),
                ).fetchone()[0]
            return {"count": count, "matching_current_key": matching}
        if command == "STATUS":
            usage = node_counters(self.cfg.get("interface"))
            return {
                "node": self.identity,
                "coordination_model": "trusted_coordinator_vss",
                "active": self.public(),
                "active_enabled": bool(self.current and self.current.get("enabled")),
                "session": None if self.session is None else self.session["sid"],
                "received": sorted(self.received),
                "pending": None if self.pending is None else self.pending["public"],
                "peer_application_bytes_sent": self.peer_bytes,
                "peer_messages_sent": self.peer_messages,
                **usage,
                "rejections": self.errors[-30:],
            }
        if command == "PREPARE":
            session = request["session"]
            if len(session["sid"]) > 120 or len(session["members"]) > 20:
                raise ValueError("configuration_bound")
            members, dealers = session["members"], session["dealers"]
            if len(members) != len(set(members)) or not set(members + dealers) <= set(
                self.cfg["peers"]
            ):
                raise ValueError("configuration_members")
            if not 2 <= session["threshold"] <= len(members):
                raise ValueError("threshold_range")
            if session["mode"] not in ("dkg", "reshare"):
                raise ValueError("mode")
            if session["mode"] == "reshare" and self.identity in dealers:
                if self.current is None or not self.current.get("enabled"):
                    raise ValueError("old_state_unavailable")
                if self.public()["state_digest"] != session["parent_digest"]:
                    raise ValueError("parent_state_mismatch")
                if self.public()["epoch"] + 1 != session["epoch"]:
                    raise ValueError("nonconsecutive_epoch")
            if self.session and self.session["sid"] == session["sid"]:
                if self.session != session:
                    raise ValueError("session_redefinition")
                return {"prepared": True, "idempotent": True}
            self.session, self.received, self.pending = session, {}, None
            self.save("session-public.json", session)
            self.save("received-private.json", {})
            self.event("prepared", sid=session["sid"], mode=session["mode"])
            return {"prepared": True}
        if command == "CONTRIBUTE":
            session = self.session
            if (
                session is None
                or request["sid"] != session["sid"]
                or self.identity not in session["dealers"]
            ):
                raise ValueError("contribution_session")
            fault = request.get("fault", "none")
            if isinstance(fault, dict):
                delay = fault.get("delay_s", 0)
                if not isinstance(delay, (int, float)) or not 0 <= delay <= 20:
                    raise ValueError("fault_delay_bound")
                self.event("fault_delay_started", sid=session["sid"], delay_s=delay)
                await asyncio.sleep(delay)
                self.event("fault_delay_finished", sid=session["sid"], delay_s=delay)
                fault = fault.get("kind", "none")
            if fault == "withhold":
                self.event("fault_injected", kind=fault)
                return {"withheld": True}
            secret = fresh_scalar() if session["mode"] == "dkg" else sd(self.current["share"])
            if fault == "wrong_constant":
                secret += ZR(1)
            coeffs = [secret] + [fresh_scalar() for _ in range(session["threshold"] - 1)]
            commitments = [gs(G**c) for c in coeffs]
            messages = []
            for index, node in enumerate(session["members"]):
                value = evaluate(coeffs, index + 1)
                if fault == "bad_share" and index == 0:
                    value += ZR(1)
                if fault == "omit_first" and index == 0:
                    continue
                message = {
                    "command": "DEAL",
                    "sid": session["sid"],
                    "descriptor_digest": digest(session),
                    "dealer": self.identity,
                    "recipient": node,
                    "commitments": commitments,
                    "share": str(int(value)),
                }
                messages.append(self.send(node, message))
            results = await asyncio.gather(*messages, return_exceptions=True)
            # Do not log messages or polynomial coefficients.
            summary = []
            for item in results:
                if isinstance(item, Exception):
                    summary.append({"transport_error": type(item).__name__})
                else:
                    summary.append(
                        {
                            "node": item[0],
                            "accepted": bool(item[1].get("ok")),
                            "reason": item[1].get("error"),
                        }
                    )
            self.event("contributed", sid=session["sid"], fault=fault, delivery=summary)
            return {"contributed": True, "delivery": summary}
        if command == "DEAL":
            session = self.session
            if session is None or request.get("sid") != session["sid"]:
                raise ValueError("stale_or_unknown_session")
            if request.get("descriptor_digest") != digest(session):
                raise ValueError("descriptor_binding")
            if sender != request.get("dealer") or sender not in session["dealers"]:
                raise ValueError("dealer_identity")
            if request.get("recipient") != self.identity or self.identity not in session["members"]:
                raise ValueError("recipient_identity")
            raw_commits = request["commitments"]
            if len(raw_commits) != session["threshold"]:
                raise ValueError("polynomial_degree")
            commits = [gd(c) for c in raw_commits]
            if session["mode"] == "reshare" and gs(commits[0]) != session["old_verifiers"][sender]:
                raise ValueError("constant_commitment_mismatch")
            value = sd(request["share"])
            if G**value != evaluate_commit(commits, session["members"].index(self.identity) + 1):
                raise ValueError("invalid_feldman_share")
            item = {"commitments": raw_commits, "share": request["share"]}
            if sender in self.received and self.received[sender] != item:
                raise ValueError("dealer_equivocation")
            self.received[sender] = item
            self.save("received-private.json", self.received)
            return {"accepted": True}
        if command == "COMBINE":
            session = self.session
            if not session or request["sid"] != session["sid"]:
                raise ValueError("combine_session")
            selected = request["selected"]
            if selected != sorted(set(selected)) or not set(selected) <= set(session["dealers"]):
                raise ValueError("invalid_common_set")
            required = (
                session["old_threshold"]
                if session["mode"] == "reshare"
                else session["minimum_dealers"]
            )
            if len(selected) < required:
                raise ValueError("insufficient_dealers")
            if any(s not in self.received for s in selected):
                raise ValueError("selected_share_not_delivered")
            coefficients = [ZR(1)] * len(selected)
            if session["mode"] == "reshare":
                coefficients = lagrange([session["dealers"].index(n) + 1 for n in selected])
            commits = [G1.identity() for _ in range(session["threshold"])]
            secret = ZR(0)
            for dealer, weight in zip(selected, coefficients):
                item = self.received[dealer]
                secret += sd(item["share"]) * weight
                for i, c in enumerate(item["commitments"]):
                    commits[i] = commits[i] * (gd(c) ** weight)
            if commits[0] == G1.identity():
                raise ValueError("identity_group_key")
            if session["mode"] == "reshare" and gs(commits[0]) != session["public_key"]:
                raise ValueError("group_public_key_changed")
            if G**secret != evaluate_commit(commits, session["members"].index(self.identity) + 1):
                raise ValueError("combined_share_invalid")
            public = {
                k: session[k] for k in ["group", "epoch", "members", "threshold", "parent_digest"]
            }
            public.update(
                {
                    "public_key": gs(commits[0]),
                    "selected": selected,
                    "commitments": [gs(c) for c in commits],
                    "sid": session["sid"],
                    "verifiers": {
                        n: gs(evaluate_commit(commits, i + 1))
                        for i, n in enumerate(session["members"])
                    },
                    "coordination_model": "trusted_coordinator_vss",
                }
            )
            public["state_digest"] = digest(public)
            self.pending = {"public": public, "share": str(int(secret)), "enabled": False}
            self.save("pending-private.json", self.pending)
            return {"public": public}
        if command == "ACTIVATE":
            if (
                self.pending is None
                or self.pending["public"]["state_digest"] != request["state_digest"]
            ):
                raise ValueError("pending_digest_mismatch")
            if self.current and self.current.get("enabled"):
                self.save("retired-public.json", self.public())
            self.current, self.pending = self.pending, None
            self.current["enabled"] = True
            self.save("active-private.json", self.current)
            self.received = {}
            self.save("received-private.json", {})
            self.save("pending-private.json", {})
            self.event(
                "epoch_activated",
                epoch=self.public()["epoch"],
                state_digest=request["state_digest"],
            )
            return {"activated": True}
        if command == "RETIRE":
            if self.current and self.public()["state_digest"] == request["state_digest"]:
                self.current["enabled"] = False
                self.current.pop("share", None)
                self.save("active-private.json", self.current)
            return {"retired": True}
        if command == "PARTIAL":
            if not self.current or not self.current.get("enabled"):
                raise ValueError("inactive_or_retired_node")
            state = self.public()
            if (
                request["epoch"] != state["epoch"]
                or request["state_digest"] != state["state_digest"]
            ):
                raise ValueError("epoch_or_state_binding")
            record = request["record"]
            if record["group"] != state["group"]:
                raise ValueError("group_binding")
            if not isinstance(request["request_id"], str) or len(request["request_id"]) > 100:
                raise ValueError("request_id")
            u = gd(record["U"])
            if u == G1.identity():
                raise ValueError("identity_ephemeral_key")
            record_digest = request.get("record_digest", digest(record))
            if (
                not isinstance(record_digest, str)
                or len(record_digest) != 64
                or any(c not in "0123456789abcdef" for c in record_digest)
            ):
                raise ValueError("record_digest_binding")
            ctx = {
                "group": state["group"],
                "epoch": state["epoch"],
                "state_digest": state["state_digest"],
                "record_digest": record_digest,
                "request_id": request["request_id"],
                "node": self.identity,
            }
            return {
                "node": self.identity,
                "context": ctx,
                "request_id": request["request_id"],
                "proof": prove(sd(self.current["share"]), u, ctx),
            }
        raise ValueError("unknown_command")

    async def connection(self, reader, writer):
        try:
            sender = peer_identity(writer)
            if sender not in self.cfg["peers"]:
                raise ValueError("unknown_certificate_identity")
            request = await asyncio.wait_for(read_frame(reader), timeout=30)
            response = await self.dispatch(sender, request)
            await write_frame(writer, {"ok": True, **response})
        except (ValueError, KeyError, TypeError, asyncio.TimeoutError) as exc:
            reason = str(exc)[:120]
            self.errors.append(reason)
            self.event("request_rejected", reason=reason)
            try:
                await write_frame(writer, {"ok": False, "error": reason})
            except Exception:
                pass
        except Exception as exc:
            self.event("internal_error", exception_type=type(exc).__name__)
            try:
                await write_frame(writer, {"ok": False, "error": "internal_" + type(exc).__name__})
            except Exception:
                pass
        finally:
            writer.close()
            if hasattr(writer, "wait_closed"):
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

    async def run(self):
        host, port = self.cfg["peers"][self.identity]
        server = await asyncio.start_server(
            self.connection, host=host, port=port, ssl=self.server_tls
        )
        self.event("ready", coordination_model="trusted_coordinator_vss")
        async with server:
            await server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    asyncio.run(Node(json.loads(pathlib.Path(args.config).read_text())).run())
