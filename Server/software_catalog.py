"""Read-only software catalog, administrator policy labels and snapshot diffs.
No executable actions. Identity is a normalized name/publisher pair, not a CPE.
"""
import hashlib
import json
from datetime import datetime, timezone

POLICIES = ('unclassified','approved','review','prohibited')

def family_id(name, publisher):
    return hashlib.sha256(json.dumps([name.strip().casefold(),publisher.strip().casefold()],ensure_ascii=False,separators=(',',':')).encode()).hexdigest()

def init(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS software_policies(family_id TEXT PRIMARY KEY, name TEXT NOT NULL, publisher TEXT NOT NULL, policy TEXT NOT NULL, approved_version TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL, updated_at TEXT NOT NULL)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS software_scans(device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, scanned_at TEXT NOT NULL, baseline INTEGER NOT NULL DEFAULT 1)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS software_changes(id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE, name TEXT NOT NULL,publisher TEXT NOT NULL,version TEXT NOT NULL, action TEXT NOT NULL, observed_at TEXT NOT NULL)''')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_software_changes_device ON software_changes(device_id,id DESC)')
    conn.execute('CREATE INDEX IF NOT EXISTS idx_device_software_package ON device_software(software_id)')

def snapshot(conn, device_id):
    return {(r['name'],r['publisher'],r['version']) for r in conn.execute('SELECT s.name,s.publisher,s.version FROM software s JOIN device_software ds ON ds.software_id=s.id WHERE ds.device_id=?',(device_id,))}

def record_scan(conn, device_id, before, now):
    prior=conn.execute('SELECT 1 FROM software_scans WHERE device_id=?',(device_id,)).fetchone()
    after=snapshot(conn,device_id)
    # First successful snapshot establishes the baseline; no speculative installation dates.
    if prior:
        changes=[(device_id,*v,action,now) for action,values in [('observed_added',after-before),('observed_removed',before-after)] for v in sorted(values)]
        conn.executemany('INSERT INTO software_changes(device_id,name,publisher,version,action,observed_at) VALUES(?,?,?,?,?,?)',changes)
        conn.execute('DELETE FROM software_changes WHERE device_id=? AND id NOT IN (SELECT id FROM software_changes WHERE device_id=? ORDER BY id DESC LIMIT 2000)',(device_id,device_id))
    conn.execute('INSERT INTO software_scans(device_id,scanned_at) VALUES(?,?) ON CONFLICT(device_id) DO UPDATE SET scanned_at=excluded.scanned_at',(device_id,now))

def inventory_state(row):
    stamp=row['scanned_at'] or row['legacy_scan']
    if not stamp: return 'never'
    try:
        age=(datetime.now(timezone.utc)-datetime.fromisoformat(stamp)).total_seconds()
        return 'stale' if age>86400 else 'current'
    except (ValueError,TypeError): return 'unknown'

def catalog(conn, source='real', selected=None):
    if source not in ('real','test','all'): raise ValueError('Invalid source')
    # Real collectors and legacy agent records are separated from demo and simulator data.
    condition={'real':"d.source NOT IN ('demo','agent-simulator')",'test':"d.source IN ('demo','agent-simulator')",'all':'1=1'}[source]
    devices={r['id']:dict(r) for r in conn.execute('''SELECT d.id,d.hostname,d.display_name,d.department,d.status,d.source,sc.scanned_at,
      (SELECT MAX(ds.installed_at) FROM device_software ds WHERE ds.device_id=d.id) AS legacy_scan
      FROM devices d LEFT JOIN software_scans sc ON sc.device_id=d.id WHERE '''+condition)}
    policies={r['family_id']:dict(r) for r in conn.execute('SELECT * FROM software_policies')}
    groups={}
    rows=conn.execute('''SELECT s.name,s.publisher,s.version,ds.device_id,ds.install_date,ds.scope,ds.installed_at FROM device_software ds JOIN software s ON s.id=ds.software_id JOIN devices d ON d.id=ds.device_id WHERE '''+condition+' ORDER BY s.name COLLATE NOCASE,s.publisher COLLATE NOCASE,s.version')
    for r in rows:
        fid=family_id(r['name'],r['publisher'])
        if selected and fid!=selected: continue
        p=policies.get(fid,{})
        g=groups.setdefault(fid,{'id':fid,'name':r['name'],'publisher':r['publisher'],'policy':p.get('policy','unclassified'),'approved_version':p.get('approved_version',''),'note':p.get('note',''),'actor':p.get('actor',''),'updated_at':p.get('updated_at',''),'versions':{},'ids':set(),'exceptions':set(),'installations':[]})
        device=devices[r['device_id']]; g['ids'].add(device['id'])
        g['versions'].setdefault(r['version'],set()).add(device['id'])
        mismatch=bool(g['approved_version'] and r['version']!=g['approved_version'])
        exception=g['policy']=='prohibited' or mismatch
        if exception: g['exceptions'].add(device['id'])
        if selected:
            g['installations'].append({'device_id':device['id'],'hostname':device['hostname'],'display_name':device['display_name'],'department':device['department'],'source':device['source'],'version':r['version'],'install_date':r['install_date'],'scope':r['scope'],'observed_at':r['installed_at'],'inventory_state':inventory_state(device),'exception':exception})
    result=[]
    for g in groups.values():
        g['device_count']=len(g.pop('ids'));g['exception_count']=len(g.pop('exceptions'))
        g['versions']=[{'version':v,'devices':len(ids)} for v,ids in g['versions'].items()]
        if not selected: g.pop('installations')
        result.append(g)
    if selected: return result[0] if result else None
    coverage={key:sum(inventory_state(d)==key for d in devices.values()) for key in ('current','stale','never','unknown')}
    return {'items':result,'count':len(result),'device_count':len(devices),'coverage':coverage}

def update_policy(conn, fid, policy, approved_version,note,actor,now):
    if policy not in POLICIES: raise ValueError('Invalid software policy')
    item=catalog(conn,'all',fid)
    if not item: return False
    conn.execute('''INSERT INTO software_policies(family_id,name,publisher,policy,approved_version,note,actor,updated_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(family_id) DO UPDATE SET policy=excluded.policy,approved_version=excluded.approved_version,note=excluded.note,actor=excluded.actor,updated_at=excluded.updated_at''',(fid,item['name'],item['publisher'],policy,approved_version,note,actor,now))
    return True

def history(conn,source='real'):
    if source not in ('real','test','all'): raise ValueError('Invalid source')
    condition={'real':"d.source NOT IN ('demo','agent-simulator')",'test':"d.source IN ('demo','agent-simulator')",'all':'1=1'}[source]
    return [dict(r) for r in conn.execute('''SELECT c.*,d.hostname,d.display_name,d.source FROM software_changes c JOIN devices d ON d.id=c.device_id WHERE '''+condition+' ORDER BY c.id DESC LIMIT 200')]
