"""engine_api.py: token required for everything, engine UI never served, acting user recorded."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOKEN = "a" * 20 + "b" * 20


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class EngineApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        tok = os.path.join(cls.tmp, "token")
        with open(tok, "w") as fh:
            fh.write(TOKEN + "\n")
        cls.port = free_port()
        cls.proc = subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "engine_api.py"), "--api-token-file", tok,
             "--config", os.path.join(cls.tmp, "n.json"), "--port", str(cls.port), "--no-feeds"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(60):
            try:
                socket.create_connection(("127.0.0.1", cls.port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(5)

    def call(self, path, body=None, token=TOKEN, user=None):
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}",
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        if user:
            req.add_header("X-Netaudit-User", user)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                ct = r.headers.get("Content-Type", "")
                data = r.read()
                return r.status, json.loads(data or b"{}") if "json" in ct else data
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def test_everything_needs_the_token(self):
        for path in ("/", "/login", "/setup", "/api/status", "/app.js"):
            self.assertEqual(self.call(path, token=None)[0], 401, path)
        self.assertEqual(self.call("/api/status", token="x" * 40)[0], 401)
        self.assertEqual(self.call("/api/analyze", {"devices": []}, token=None)[0], 401)

    def test_admin_endpoints_refused(self):
        self.assertIn(self.call("/api/admin/users")[0], (401, 403))

    def test_analyse_report_and_accept(self):
        self.assertEqual(self.call("/api/status")[0], 200)
        with open(os.path.join(HERE, "fixtures", "cisco-access-switch-weak.cfg")) as fh:
            cfg = fh.read()
        st, res = self.call("/api/analyze", {"check_vulns": False, "devices": [{"name": "sw.cfg", "content": cfg}]})
        self.assertEqual(st, 200)
        r = res["results"][0]
        self.assertTrue(r["findings"] and r["checks"] and r["coverage"] and r["compliance"])
        st, pdf = self.call("/api/report.pdf", {"results": [r], "customer": "Acme"})
        self.assertEqual(st, 200)
        self.assertTrue(pdf.startswith(b"%PDF"))
        f = r["findings"][0]
        st, item = self.call("/api/risks/accept", {"hostname": r["hostname"], "check_id": f["check_id"], "title": f["title"],
                                                   "reason": "test", "owner": "NetOps",
                                                   "expires": time.strftime("%Y-%m-%d", time.gmtime(time.time() + 86400 * 30))},
                             user="harihar<script>")
        self.assertEqual(st, 200)
        self.assertEqual(item["created_by"], "hariharscript")      # markup stripped

    def test_instant_on_model_and_release(self):
        cfg = ("config-file-header\nTW00TEST01\nvInstantOn_1930_2.8.0.0 (17) / RHPE2.8_932_244_010\n"
               'SKU Description "Aruba Instant On 1930 8G Class4 PoE 2SFP 124W Switch JL681A"\n@\nhostname IO-TEST\n')
        st, res = self.call("/api/analyze", {"check_vulns": False, "devices": [{"name": "io.cfg", "content": cfg}]})
        self.assertEqual(st, 200)
        r = res["results"][0]
        self.assertEqual((r["vendor"], r["version"]), ("aruba_instant_on", "2.8.0.17"))
        self.assertIn("1930 8G Class4 PoE 2SFP 124W (JL681A)", r["model"])
        self.assertEqual(r["extra"]["sku"], "JL681A")

    def test_refuses_non_local_bind(self):
        out = subprocess.run([sys.executable, os.path.join(ROOT, "engine_api.py"), "--api-token-file", "/dev/null",
                              "--host", "0.0.0.0"], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(out.returncode, 0)


if __name__ == "__main__":
    unittest.main()
