"""Read-only Windows posture checks. Unknown never means compliant."""
from datetime import datetime, timezone
import json
import uuid

CONTROLS = {
    'firewall_domain': ('Windows Firewall · Domain', True, 'high'),
    'firewall_private': ('Windows Firewall · Private', True, 'high'),
    'firewall_public': ('Windows Firewall · Public', True, 'high'),
    'defender_realtime': ('Microsoft Defender real-time protection', False, 'high'),
    'bitlocker_system': ('System volume BitLocker protection', False, 'medium'),
    'secure_boot': ('UEFI Secure Boot', False, 'medium'),
}
MAX_AGE = 900


def init(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS security_snapshots(device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE, data_json TEXT NOT NULL, observed_at TEXT NOT NULL)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS security_rules(control TEXT PRIMARY KEY, enabled INTEGER NOT NULL, severity TEXT NOT NULL, actor TEXT NOT NULL, updated_at TEXT NOT NULL)''')
    conn.execute('''CREATE TABLE IF NOT EXISTS security_incidents(device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE, control TEXT NOT NULL, alert_id TEXT NOT NULL REFERENCES alerts(id), PRIMARY KEY(device_id,control))''')


def rules(conn):
    overrides = {r['control']: dict(r) for r in conn.execute('SELECT * FROM security_rules')}
    return [dict(control=k, label=label, enabled=bool(overrides.get(k,{}).get('enabled',enabled)), severity=overrides.get(k,{}).get('severity',severity)) for k,(label,enabled,severity) in CONTROLS.items()]


def validate(data):
    if not isinstance(data,dict) or set(data)!=set(CONTROLS):
        raise ValueError('security snapshot must include exactly the supported controls')
    if any(v is not None and type(v) is not bool for v in data.values()):
        raise ValueError('security control values must be boolean or null')
    return data


def fresh(stamp, now):
    try:
        age=(datetime.fromisoformat(now)-datetime.fromisoformat(stamp)).total_seconds()
        return 0 <= age <= MAX_AGE
    except (ValueError,TypeError): return False


def evaluate(conn, device, data, now):
    for rule in rules(conn):
        key=rule['control']; value=data.get(key)
        incident=conn.execute('SELECT alert_id FROM security_incidents WHERE device_id=? AND control=?',(device['id'],key)).fetchone()
        if not rule['enabled'] or value is True:
            if incident:
                state='Resolved' if rule['enabled'] else 'Policy disabled'
                conn.execute('UPDATE alerts SET state=?,event_time=? WHERE id=?',(state,now,incident['alert_id']))
                conn.execute('DELETE FROM security_incidents WHERE device_id=? AND control=?',(device['id'],key))
        elif value is False:
            if incident:
                conn.execute('UPDATE alerts SET level=? WHERE id=?',(rule['severity'],incident['alert_id']))
            else:
                aid='SEC-'+uuid.uuid4().hex
                conn.execute('''INSERT INTO alerts(id,level,title,device,vendor,event_time,description,state,source,created_at) VALUES(?,?,?,?,?,?,?,'Open','security-policy',?)''',(aid,rule['severity'],rule['label']+' not enabled',device['hostname'],device['vendor'],now,'Endpoint reported a disabled control. Open until a compliant sample or policy disable; stale or unknown observations do not resolve it.',now))
                conn.execute('INSERT INTO security_incidents VALUES(?,?,?)',(device['id'],key,aid))
    # No changes to legacy device threat level: posture is distinct from malware findings.


def ingest(conn, device_id, data, now):
    validate(data)
    device=conn.execute('SELECT * FROM devices WHERE id=?',(device_id,)).fetchone()
    if not device or device['source'] in ('demo','agent-simulator'):
        raise ValueError('security samples require a real endpoint')
    conn.execute('''INSERT INTO security_snapshots VALUES(?,?,?) ON CONFLICT(device_id) DO UPDATE SET data_json=excluded.data_json,observed_at=excluded.observed_at''',(device_id,json.dumps(data),now))
    evaluate(conn,device,data,now)


def update(conn,key,enabled,severity,actor,now):
    if not isinstance(key,str) or key not in CONTROLS or type(enabled) is not bool or severity not in ('low','medium','high','critical'):
        raise ValueError('invalid security policy')
    conn.execute('''INSERT INTO security_rules VALUES(?,?,?,?,?) ON CONFLICT(control) DO UPDATE SET enabled=excluded.enabled,severity=excluded.severity,actor=excluded.actor,updated_at=excluded.updated_at''',(key,int(enabled),severity,actor,now))
    # Re-evaluate only fresh snapshots. Disabling closes outstanding incidents even if offline.
    for row in conn.execute('''SELECT d.*,s.data_json,s.observed_at FROM devices d LEFT JOIN security_snapshots s ON s.device_id=d.id WHERE d.source NOT IN ('demo','agent-simulator')''').fetchall():
        data=json.loads(row['data_json']) if fresh(row['observed_at'],now) else {}
        evaluate(conn,row,data,now)


def overview(conn,now):
    policy=rules(conn); devices=[]
    for row in conn.execute('''SELECT d.id,d.hostname,d.display_name,d.department,s.data_json,s.observed_at FROM devices d LEFT JOIN security_snapshots s ON s.device_id=d.id WHERE d.source NOT IN ('demo','agent-simulator') ORDER BY d.hostname'''):
        current=fresh(row['observed_at'],now); data=json.loads(row['data_json']) if current else {}
        checks={r['control']:('Not required' if not r['enabled'] else 'Pass' if data.get(r['control']) is True else 'Fail' if data.get(r['control']) is False else 'Unknown') for r in policy}
        devices.append({**{k:row[k] for k in ('id','hostname','display_name','department','observed_at')},'freshness':'Current' if current else 'Stale' if row['observed_at'] else 'Never reported','checks':checks,'values':data})
    incidents=[dict(r) for r in conn.execute('''SELECT i.device_id,i.control,a.id,a.level,a.title,a.state,a.created_at FROM security_incidents i JOIN alerts a ON a.id=i.alert_id ORDER BY a.created_at DESC''')]
    return {'rules':policy,'devices':devices,'incidents':incidents,'max_age_seconds':MAX_AGE}
