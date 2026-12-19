"""A single role's fixed cancellation actions, over an inherited local socket."""

from __future__ import annotations

import json
import os
import socket
from contextlib import suppress
from http.client import RemoteDisconnected
from pathlib import Path

from simbox.examples.cancellation.backend import ROLES, Session, read
from simbox.examples.cancellation.scenario import Client


def participate(role: str) -> None:
    path = Path("state.json")
    if role not in ROLES or read(path)["account"] != role:
        raise ValueError("wrong participant state")
    with socket.socket(fileno=0) as channel:
        channel.settimeout(30)
        while packet := channel.recv(512):
            action, *credentials = json.loads(packet)
            result = 0
            if action == "ready":
                result = read(path)["cursor"]
            elif action != "stop":
                client = Client(path, Session(*credentials))
                if role == "driver" and action == "disconnect":
                    client.persist_online(False)
                    result = read(path)["cursor"]
                elif role == "customer" and action == "cancel":
                    with suppress(RemoteDisconnected):
                        client.cancel()
                elif role == "customer" and action == "reconcile":
                    result = int(client.reconcile())
                elif role == "driver" and action in ("broken", "fixed"):
                    if read(path)["online"]:
                        raise ValueError("expected offline driver")
                    client.persist_online(True)
                    client.sync(skip_backlog=action == "broken")
                elif role != "driver" and action == "sync":
                    client.sync()
                else:
                    raise ValueError("invalid role action")
            channel.sendall(json.dumps([os.getpid(), result]).encode())
            if action in ("disconnect", "stop"):
                return
