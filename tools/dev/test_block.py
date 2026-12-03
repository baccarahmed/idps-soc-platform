import json
import traceback
import urllib.request

# Test blocking an IP via the SOC API
data = json.dumps({'ip': '192.168.1.100', 'ttl_seconds': 3600, 'reason': 'test_block'}).encode()
req = urllib.request.Request(
    'http://127.0.0.1:8001/block',
    data=data,
    headers={'Content-Type': 'application/json'}
)
try:
    resp = urllib.request.urlopen(req)
    print(f'Block response: {resp.status} {resp.read().decode()}')
except urllib.error.HTTPError as e:
    print(f'HTTP Error: {e.code}')
    body = e.read().decode()
    print(f'Response body: {body}')
    traceback.print_exc()
