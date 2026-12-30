"""Query actual Prometheus samples from the disposable FORGE API."""
import json
import time
from urllib.parse import urlencode
from urllib.request import urlopen


def query(expression):
    with urlopen("http://127.0.0.1:19090/api/v1/query?"+urlencode({"query":expression}),timeout=5) as response:
        data=json.load(response)
    if data["status"]!="success" or not data["data"]["result"]:
        raise RuntimeError("Prometheus returned no real samples")
    return [float(row["value"][1]) for row in data["data"]["result"]]


def main():
    # Generate actual HTTP traffic across several scrape windows.
    for _ in range(35):
        with urlopen("http://127.0.0.1:18084/health",timeout=2) as response:
            assert json.load(response)["status"]=="healthy"
        time.sleep(.2)
    values={"up":query('up{job="forge"}'),
            "request_count":query("sum(forge_http_requests_total)"),
            "request_rate_per_second":query("sum(rate(forge_http_requests_total[10s]))"),
            "p95_seconds":query("histogram_quantile(0.95,sum by (le)(rate(forge_http_request_duration_seconds_bucket[10s])))")}
    assert values["up"]==[1.0] and values["request_count"][0]>0 and values["request_rate_per_second"][0]>0 and values["p95_seconds"][0]>=0
    print(json.dumps({"source":"actual local Prometheus query API","observed_at":time.time(),"values":values},indent=2))


if __name__=="__main__":
    main()
