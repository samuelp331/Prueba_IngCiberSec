"""V04 remediation: defusedxml forbids DTDs / external entities."""
import os

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = os.path.join(REPO, "secret_internal.txt")

XXE = f"""<?xml version="1.0"?>
<!DOCTYPE data [ <!ENTITY xxe SYSTEM "file://{TARGET}"> ]>
<data>&xxe;</data>"""

CLEAN = "<data>hello fleet</data>"


def test_xxe_payload_is_rejected(client):
    r = client.post("/api/import", data=XXE,
                    headers={"Content-Type": "application/xml"})
    assert r.status_code == 400
    assert "INTERNAL_FILE_DISCLOSED" not in r.get_data(as_text=True)


def test_legitimate_xml_is_parsed(client):
    r = client.post("/api/import", data=CLEAN,
                    headers={"Content-Type": "application/xml"})
    assert r.status_code == 200
    assert r.get_json()["parsed"] == "hello fleet"
