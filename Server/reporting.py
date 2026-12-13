"""Tenant-local, read-only reports and hourly observed fleet snapshots."""
import csv
import io
from datetime import datetime, timezone, timedelta
from collections import Counter, defaultdict
import security_policy
import software_catalog

RETENTION_DAYS = 30
MAX_EXPORT_ROWS = 10000
REAL = "d.source NOT IN ('demo','agent-simulator')"


def init(conn):
    conn.execute('''CREATE TABLE IF NOT EXISTS fleet_snapshots(
        bucket TEXT PRIMARY KEY, observed_at TEXT NOT NULL, total INTEGER NOT NULL,
        online INTEGER NOT NULL, offline INTEGER NOT NULL, unregistered INTEGER NOT NULL,
        compliant INTEGER NOT NULL, noncompliant INTEGER NOT NULL, unknown INTEGER NOT NULL,
        not_required INTEGER NOT NULL, open_incidents INTEGER NOT NULL)''')


def recent(stamp, now, seconds):
    try:
        age = (datetime.fromisoformat(now)-datetime.fromisoformat(stamp)).total_seconds()
        return 0 <= age <= seconds
    except (ValueError, TypeError):
        return False


def fleet(conn, now):
    posture = security_policy.overview(conn, now)
    checks = {d['id']: d['checks'] for d in posture['devices']}
    rows = conn.execute('''SELECT d.id,d.hostname,d.display_name,d.department,d.os_version,d.source,
        d.last_seen,a.device_id AS registered,r.name AS room,c.name AS chain,
        t.cpu_percent,t.ram_percent,t.collected_at
        FROM devices d LEFT JOIN agents a ON a.device_id=d.id
        LEFT JOIN rooms r ON r.id=d.room_id LEFT JOIN chains c ON c.id=d.chain_id
        LEFT JOIN device_telemetry t ON t.device_id=d.id WHERE '''+REAL+' ORDER BY d.hostname').fetchall()
    result=[]
    for r in rows:
        item=dict(r)
        item['connection']='unregistered' if not item.pop('registered') else 'online' if recent(r['last_seen'],now,120) else 'offline'
        states=set(checks.get(r['id'],{}).values())-{'Not required'}
        item['posture']='noncompliant' if 'Fail' in states else 'unknown' if 'Unknown' in states else 'compliant' if states=={'Pass'} else 'not_required' if not states else 'unknown'
        if item['connection']!='online' or not recent(r['collected_at'],now,120):
            item['cpu_percent']=item['ram_percent']=None
        result.append(item)
    connection=Counter(d['connection'] for d in result)
    security=Counter(d['posture'] for d in result)
    totals={'total':len(result),**{k:connection[k] for k in ('online','offline','unregistered')},**{k:security[k] for k in ('compliant','noncompliant','unknown','not_required')},'open_incidents':len(posture['incidents'])}
    return totals,result,posture


def capture(conn, now):
    # Record one actual observation per UTC hour. No interpolation or historical backfill.
    dt=datetime.fromisoformat(now).astimezone(timezone.utc)
    bucket=dt.replace(minute=0,second=0,microsecond=0).isoformat()
    conn.execute('DELETE FROM fleet_snapshots WHERE observed_at < ?',((dt-timedelta(days=RETENTION_DAYS)).isoformat(),))
    if conn.execute('SELECT 1 FROM fleet_snapshots WHERE bucket=?',(bucket,)).fetchone(): return False
    totals,_,_=fleet(conn,now)
    fields=list(totals)
    conn.execute('INSERT OR IGNORE INTO fleet_snapshots(bucket,observed_at,'+','.join(fields)+') VALUES('+','.join('?' for _ in range(len(fields)+2))+')',(bucket,now,*totals.values()))
    return True


def history(conn,now,days):
    since=(datetime.fromisoformat(now)-timedelta(days=days)).isoformat()
    return [dict(r) for r in conn.execute('SELECT * FROM fleet_snapshots WHERE observed_at>=? AND observed_at<=? ORDER BY observed_at',(since,now))]


def incidents(conn,now,days):
    since=(datetime.fromisoformat(now)-timedelta(days=days)).isoformat()
    return [dict(r) for r in conn.execute('''SELECT id,level,title,device,state,created_at,event_time FROM alerts
        WHERE source='security-policy' AND created_at>=? AND created_at<=? ORDER BY created_at DESC,id''',(since,now))]


def summary(conn,now,days):
    totals,devices,posture=fleet(conn,now)
    departments=defaultdict(Counter)
    for d in devices:
        group=departments[d['department'] or 'Unassigned'];group['total']+=1;group[d['connection']]+=1;group[d['posture']]+=1
    groups=[{'department':name,**{k:c[k] for k in ('total','online','offline','unregistered','compliant','noncompliant','unknown','not_required')}} for name,c in sorted(departments.items())]
    catalog=software_catalog.catalog(conn,'real')
    sw=catalog['items']
    metrics={}
    for field in ('cpu_percent','ram_percent'):
        vals=[d[field] for d in devices if d[field] is not None]
        metrics[field]={'average':round(sum(vals)/len(vals),1) if vals else None,'samples':len(vals)}
    # Count by incident creation, not transitions or repeated telemetry.
    counts=Counter(r['level'] for r in incidents(conn,now,days))
    return {'as_of':now,'days':days,'fleet':totals,'departments':groups,'metrics':metrics,
            'software':{'families':len(sw),'coverage':catalog['coverage'],'prohibited_families':sum(x['policy']=='prohibited' for x in sw),'exception_families':sum(x['exception_count']>0 for x in sw)},
            'new_incidents':dict(counts),'history':history(conn,now,days)}


class ExportTooLarge(ValueError): pass


def csv_cell(value):
    if value is None: return ''
    if isinstance(value,str):
        # Defend spreadsheet formula injection, including leading control/space characters.
        if value.lstrip().startswith(('=','+','-','@')) or value.startswith(('\t','\r','\n')):
            return "'"+value
    return value


def export(conn,now,days,kind):
    if kind=='assets':
        _,rows,_=fleet(conn,now)
        fields=['id','hostname','display_name','department','room','chain','os_version','connection','posture','last_seen','cpu_percent','ram_percent','collected_at']
    elif kind=='security':
        _,_,p=fleet(conn,now)
        fields=['id','hostname','display_name','department','observed_at','freshness',*security_policy.CONTROLS]
        rows=[{**d,**d['checks']} for d in p['devices']]
    elif kind=='incidents':
        fields=['id','level','title','device','state','created_at','event_time'];rows=incidents(conn,now,days)
    elif kind=='history':
        fields=['observed_at','total','online','offline','unregistered','compliant','noncompliant','unknown','not_required','open_incidents'];rows=history(conn,now,days)
    elif kind=='software':
        fields=['name','publisher','policy','approved_version','device_count','exception_count','versions'];rows=software_catalog.catalog(conn,'real')['items']
        for r in rows:r['versions']='; '.join(f"{v['version']} ({v['devices']})" for v in r['versions'])
    else: raise ValueError('invalid report type')
    if len(rows)>MAX_EXPORT_ROWS: raise ExportTooLarge('Report exceeds 10,000 rows; no partial export was generated.')
    out=io.StringIO(newline='');writer=csv.writer(out);writer.writerow(fields)
    for row in rows:writer.writerow([csv_cell(row.get(k)) for k in fields])
    return out.getvalue().encode('utf-8-sig')
