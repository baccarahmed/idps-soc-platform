with open('/soc_platform/api/server.py', 'r') as f:
    content = f.read()
old = 'outcome = await block_fn_obj(fake_alert, None, {"ttl_seconds": ttl, "reason": reason})'
new = 'outcome = await block_fn_obj(ip, ttl, reason)'
if old in content:
    content = content.replace(old, new)
    with open('/soc_platform/api/server.py', 'w') as f:
        f.write(content)
    print('Updated in container')
else:
    print('Old code not found')
    # Debug: show what's at line 678
    lines = content.split('\n')
    for i in range(676, 682):
        print(f'Line {i+1}: {lines[i].rstrip()}')