"""Wait for MISP, then add the EICAR event once. Run inside the playbook container."""

import json
import os
import sys
import time
from pathlib import Path
from urllib import error, request

from dfir_soc.clients import MispClient, _tls_context
from dfir_soc.detect import EICAR_SHA256


def main(minutes):
    url, key = os.environ["MISP_URL"].rstrip("/"), os.environ["MISP_API_KEY"]
    client = MispClient(url, key)
    deadline = time.time() + minutes * 60
    while True:
        try:
            status = client.lookup(EICAR_SHA256)["status"]
        except (error.HTTPError, OSError, ValueError) as exc:
            status = f"unavailable ({exc})"
        if status == "hit":
            print("MISP already has the EICAR event.")
            return 0
        if status == "miss":
            break
        if time.time() > deadline:
            print(f"MISP is not ready: {status}")
            return 1
        time.sleep(10)
    event = json.loads((Path(__file__).parents[1] / "misp" / "eicar-event.json").read_text(encoding="utf-8"))
    call = request.Request(
        url + "/events/add",
        data=json.dumps({"Event": event["Event"]}).encode(),
        headers={"Authorization": key, "Content-Type": "application/json", "Accept": "application/json"},
    )
    with request.urlopen(call, timeout=60, context=_tls_context()):
        print("Added the EICAR event to MISP.")
    return 0


if __name__ == "__main__":
    sys.exit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 15))
