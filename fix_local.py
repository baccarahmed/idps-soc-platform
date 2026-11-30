with open('C:\\Users\\bacca\\Desktop\\projects\\idps_project_v2\\idps_project_v2\\idps_project\\soc_platform\\api\\server.py', 'r') as f:
    content = f.read()
old_marker = 'outcome = await block_fn_obj(fake_alert, None, {\"ttl_seconds\": ttl, \"reason\": reason})'
new_marker = 'outcome = await block_fn_obj(ip, ttl, reason)'
# Find the line number
lines = content.split('\n')
found = False
for i, line in enumerate(lines):
    if old_marker in line:
        lines[i] = new_marker
        found = True
        print(f'Found and replaced at line {i+1}')
        break
if found:
    with open('C:\\Users\\bacca\\Desktop\\projects\\idps_project_v2\\idps_project_v2\\idps_project\\soc_platform\\api\\server.py', 'w') as f:
        f.write('\\n'.join(lines))
    print('Local file updated successfully')
else:
    print('Old marker not found')
    # Show lines around 678
    for i in range(676, 682):
        if i < len(lines):
            print(f'Line {i+1}: {lines[i][:80]}')