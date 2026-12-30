"""Read provisioned dashboard and actual data via local authenticated Grafana."""
import base64
import json
import os
from urllib.parse import urlencode
from urllib.request import Request,urlopen


def read(path):
    auth=base64.b64encode(("admin:"+os.environ["GF_SECURITY_ADMIN_PASSWORD"]).encode()).decode()
    with urlopen(Request("http://127.0.0.1:13000"+path,headers={"Authorization":"Basic "+auth}),timeout=10) as response:
        return json.load(response)


def main():
    dashboard=read("/api/dashboards/uid/forge-http")["dashboard"]
    assert dashboard["uid"]=="forge-http" and len(dashboard["panels"])==5
    source=read("/api/datasources/uid/forge-prometheus")
    assert source["type"]=="prometheus"
    result=read("/api/datasources/proxy/uid/forge-prometheus/api/v1/query?"+urlencode({"query":"sum(forge_http_requests_total)"}))
    values=[float(x["value"][1]) for x in result["data"]["result"]]
    assert result["status"]=="success" and values and values[0]>0
    print(json.dumps({"dashboard":dashboard["title"],"panel_count":len(dashboard["panels"]),"datasource":source["uid"],"request_count_via_grafana":values,"scope":"actual local Grafana and Prometheus query APIs"},indent=2))


if __name__=="__main__":
    main()
