import json,threading,tempfile,unittest
from http.server import BaseHTTPRequestHandler,HTTPServer
from agent import model_planner,govern
from harness import run,verify
class AgentTests(unittest.TestCase):
    def test_explicit_path_approval(self):
        with tempfile.TemporaryDirectory() as d:
            trace=run(d,govern(lambda h:{"tool":"write","path":"not-approved","text":"x"},[],["allowed"]),["write"],2)
            self.assertEqual(trace["stop_reason"],"invalid_planner")
            self.assertTrue(verify(trace))
    def test_local_model_loop(self):
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                payload=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                goal=json.loads(payload["messages"][1]["content"])
                action={"tool":"done"} if goal["history"] else {"tool":"read","path":"sample"}
                body=json.dumps({"choices":[{"message":{"content":json.dumps(action)}}]}).encode()
                self.send_response(200);self.end_headers();self.wfile.write(body)
            def log_message(self,*_):pass
        srv=HTTPServer(("127.0.0.1",0),Handler);thread=threading.Thread(target=srv.serve_forever);thread.start()
        try:
            from pathlib import Path
            with tempfile.TemporaryDirectory() as d:
                (Path(d)/"sample").write_text("evidence")
                p=model_planner(f"http://127.0.0.1:{srv.server_port}/v1/chat/completions","fixture","Read evidence",["sample"],[])
                t=run(d,govern(p,["sample"],[]),["read"],4)
                self.assertTrue(verify(t));self.assertEqual(t["entries"][0]["result"]["value"],"evidence")
                self.assertEqual(t["stop_reason"],"done")
        finally:srv.shutdown();thread.join();srv.server_close()
