"""Real local HTTP canary/blue-green routing and fail-closed rollback.

Only an isolated loopback demo, not a Kubernetes deployment. Each backend
serves a versioned immutable artifact; the proxy never accepts a target URL
from an HTTP client. All servers are shut down after the drill.
"""
import hashlib
import http.client
import json
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Quiet(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def answer(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@contextmanager
def server(handler):
    httpd = ThreadingHTTPServer(("127.0.0.1",0),handler)
    thread=threading.Thread(target=httpd.serve_forever,daemon=True)
    thread.start()
    try:
        yield httpd.server_port
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def backend(artifact):
    digest=hashlib.sha256(artifact).hexdigest()
    body=json.dumps({"artifact":digest}).encode()
    class Backend(Quiet):
        def do_GET(self):
            if self.path!="/health":
                self.answer(404,b"{}")
                return
            self.answer(200,body)
    return Backend,digest


def probe(port):
    conn=http.client.HTTPConnection("127.0.0.1",port,timeout=2)
    started=time.monotonic()
    try:
        conn.request("GET","/health")
        response=conn.getresponse()
        data=response.read(4096)
        return response.status,data,time.monotonic()-started
    finally:
        conn.close()


class Router:
    def __init__(self,stable,candidate):
        self.stable=stable
        self.candidate=candidate
        self.weight=0
        self.counter=0
        self.lock=threading.Lock()

    def set_weight(self,value):
        if type(value) is not int or not 0<=value<=100:
            raise ValueError("Invalid rollout weight")
        with self.lock:
            self.weight=value
            self.counter=0

    def target(self):
        with self.lock:
            n=self.counter
            self.counter+=1
            return self.candidate if n%100<self.weight else self.stable

    def handler(self):
        router=self
        class Proxy(Quiet):
            def do_GET(self):
                if self.path!="/health":
                    self.answer(404,b"{}")
                    return
                try:
                    code,body,_=probe(router.target())
                    self.answer(code,body)
                except (OSError,http.client.HTTPException):
                    self.answer(503,b"{}")
        return Proxy


def samples(port,count):
    if type(count) is not int or not 1<=count<=1000:
        raise ValueError("Invalid sample count")
    seen={}
    failed=0
    elapsed=[]
    for _ in range(count):
        status,body,latency=probe(port)
        elapsed.append(latency)
        if status!=200:
            failed+=1
        else:
            artifact=json.loads(body)["artifact"]
            seen[artifact]=seen.get(artifact,0)+1
    return {"requests":count,"failures":failed,"artifacts":seen,"max_latency_ms":round(max(elapsed)*1000,3)}


def drill():
    old,old_digest=backend(b"forge-local-release-v1")
    new,new_digest=backend(b"forge-local-release-v2")
    with server(old) as stable:
        with server(new) as candidate:
            r=Router(stable,candidate)
            with server(r.handler()) as proxy:
                initial=samples(proxy,20)
                r.set_weight(10)
                canary=samples(proxy,100)
                if canary["failures"] or canary["artifacts"]!={old_digest:90,new_digest:10}:
                    raise RuntimeError("Canary health or routing failed")
                r.set_weight(100)
                promoted=samples(proxy,20)
                if promoted["failures"] or promoted["artifacts"]!={new_digest:20}:
                    raise RuntimeError("Blue-green promotion failed")
                # Bounded fault injection: close candidate listener in this disposable drill.
                # Actual rollback is tested after leaving this context below.
                r.set_weight(0)
                rollback=samples(proxy,20)
                if rollback["failures"] or rollback["artifacts"]!={old_digest:20}:
                    raise RuntimeError("Rollback identity verification failed")
        # Candidate listener is now closed. New proxy tests real failed traffic then rollback.
        r=Router(stable,candidate)
        with server(r.handler()) as proxy:
            r.set_weight(100)
            degraded=samples(proxy,5)
            if degraded["failures"]!=5:
                raise RuntimeError("Fault not observed")
            started=time.monotonic()
            r.set_weight(0)
            recovery=samples(proxy,20)
            seconds=time.monotonic()-started
            if recovery["failures"] or recovery["artifacts"]!={old_digest:20}:
                raise RuntimeError("Post-failure rollback verification failed")
    return {"scope":"disposable loopback HTTP routing; not Docker/Kubernetes acceptance",
            "stable_digest":old_digest,"candidate_digest":new_digest,
            "initial":initial,"canary":canary,"promoted":promoted,"rollback":rollback,
            "failure":degraded,"post_failure_recovery":recovery,"recovery_seconds":round(seconds,4)}


if __name__=="__main__":
    print(json.dumps(drill(),indent=2))
