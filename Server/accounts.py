"""Local account registry. Business data remains in separate per-company SQLite files."""
import hashlib, hmac, secrets, sqlite3, time, re
from contextlib import contextmanager
from http.cookies import SimpleCookie
from pathlib import Path

COOKIE = 'bastion_session'
ITERATIONS = 600_000
TTL = 12 * 3600
STAFF_ROLES = ('admin','operator','viewer')
INVITE_TTL = 24 * 3600

def digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()

def password_hash(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), bytes.fromhex(salt), ITERATIONS).hex()

@contextmanager
def registry(base):
    base = Path(base)
    base.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(base.parent / (base.stem + '.accounts.sqlite3'), timeout=15)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    try:
        c.executescript('''CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS companies(id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), name TEXT NOT NULL, legacy INTEGER NOT NULL DEFAULT 0, enrollment_hash TEXT UNIQUE);
        CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id TEXT NOT NULL REFERENCES users(id),company_id TEXT REFERENCES companies(id),expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS login_attempts(name TEXT PRIMARY KEY, n INTEGER NOT NULL, since INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS memberships(company_id TEXT NOT NULL REFERENCES companies(id),user_id TEXT NOT NULL REFERENCES users(id),role TEXT NOT NULL CHECK(role IN ('admin','operator','viewer')),PRIMARY KEY(company_id,user_id));
        CREATE TABLE IF NOT EXISTS invitations(id TEXT PRIMARY KEY,company_id TEXT NOT NULL REFERENCES companies(id),username TEXT NOT NULL,role TEXT NOT NULL,code_hash TEXT UNIQUE NOT NULL,expires INTEGER NOT NULL,state TEXT NOT NULL DEFAULT 'pending',created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS access_audit(id INTEGER PRIMARY KEY AUTOINCREMENT,company_id TEXT NOT NULL REFERENCES companies(id),actor TEXT NOT NULL,action TEXT NOT NULL,target TEXT NOT NULL,created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS agent_enrollment_keys(
            id TEXT PRIMARY KEY,
            company_id TEXT NOT NULL REFERENCES companies(id),
            key_hash TEXT UNIQUE NOT NULL,
            created_by TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            used_at INTEGER,
            device_id TEXT,
            revoked_at INTEGER,
            claim_token TEXT,
            claim_until INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_agent_enrollment_company ON agent_enrollment_keys(company_id,created_at);''')
        yield c
        c.commit()
    except Exception:
        c.rollback(); raise
    finally:
        c.close()

def company_path(base, row):
    base = Path(base)
    return base if row['legacy'] else base.parent / 'companies' / (row['id'] + '.sqlite3')

def username_value(v):
    if not isinstance(v,str) or not re.fullmatch(r'[a-zA-Z0-9_.@-]{3,64}',v.strip()):
        raise ValueError('Username: 3–64 letters, digits, dot, underscore, @ or hyphen.')
    return v.strip().lower()

def password_value(v):
    if not isinstance(v,str) or not 12 <= len(v) <= 128:
        raise ValueError('Password must contain 12–128 characters.')
    return v

def new_session(c, user_id, company_id=None):
    token=secrets.token_urlsafe(32)
    c.execute('DELETE FROM sessions WHERE expires<=?', (int(time.time()),))
    c.execute('INSERT INTO sessions VALUES(?,?,?,?)',(digest(token),user_id,company_id,int(time.time())+TTL))
    return token

def register(base, username, password):
    username=username_value(username); password=password_value(password)
    salt=secrets.token_hex(16); hashed=password_hash(password,salt); uid=secrets.token_hex(16)
    with registry(base) as c:
        try: c.execute('INSERT INTO users VALUES(?,?,?,?)',(uid,username,salt,hashed))
        except sqlite3.IntegrityError: raise ValueError('Username already exists.')
        return new_session(c,uid)

def login(base, username, password):
    username=username_value(username); password=password_value(password)
    now=int(time.time())
    with registry(base) as c:
        c.execute('BEGIN IMMEDIATE')
        a=c.execute('SELECT * FROM login_attempts WHERE name=?',(username,)).fetchone()
        if a and a['n']>=8 and now-a['since']<300: return None
        row=c.execute('SELECT * FROM users WHERE username=?',(username,)).fetchone()
        hashed=password_hash(password,row['salt'] if row else '00'*16)
        if not row or not hmac.compare_digest(hashed,row['password_hash']):
            n=a['n']+1 if a and now-a['since']<300 else 1
            since=a['since'] if a and now-a['since']<300 else now
            c.execute('INSERT INTO login_attempts VALUES(?,?,?) ON CONFLICT(name) DO UPDATE SET n=excluded.n,since=excluded.since',(username,n,since)); return None
        c.execute('DELETE FROM login_attempts WHERE name=?',(username,))
        companies=visible_companies(c,row['id'])
        return new_session(c,row['id'],companies[0]['id'] if companies else None)

def session_token(handler):
    try:
        cookie=SimpleCookie(); cookie.load(handler.headers.get('Cookie','')); item=cookie.get(COOKIE)
        token=item.value if item else ''
        return token if 30<=len(token)<=128 else None
    except Exception: return None

def session(base, handler):
    token=session_token(handler)
    if not token: return None
    with registry(base) as c:
        row=c.execute('SELECT s.*,u.username FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>?',(digest(token),int(time.time()))).fetchone()
        if not row: return None
        result=dict(row)
        result['companies']=visible_companies(c,row['user_id'])
        result['company']=next((r for r in result['companies'] if r['id']==row['company_id']),None)
        return result

def create_company(base, s, name):
    if not isinstance(name,str) or not 1<=len(name.strip())<=100: raise ValueError('Company name is required (max 100 characters).')
    cid=secrets.token_hex(16)
    with registry(base) as c:
        c.execute('BEGIN IMMEDIATE')
        # Only the very first registered account may claim pre-upgrade data.
        first_user=c.execute('SELECT id FROM users ORDER BY rowid LIMIT 1').fetchone()['id']
        legacy=int(s['user_id']==first_user and not c.execute('SELECT 1 FROM companies WHERE legacy=1').fetchone())
        c.execute('INSERT INTO companies(id,owner_id,name,legacy) VALUES(?,?,?,?)',(cid,s['user_id'],name.strip(),legacy))
        c.execute('UPDATE sessions SET company_id=? WHERE token_hash=?',(cid,s['token_hash']))
    return {'id':cid,'name':name.strip(),'legacy':legacy,'role':'owner'}

def select_company(base,s,cid):
    with registry(base) as c:
        if not isinstance(cid,str) or not any(r['id']==cid for r in visible_companies(c,s['user_id'])): return False
        c.execute('UPDATE sessions SET company_id=? WHERE token_hash=?',(cid,s['token_hash'])); return True

def rotate_key(base,s):
    key=secrets.token_urlsafe(32)
    with registry(base) as c:
        c.execute('UPDATE companies SET enrollment_hash=? WHERE id=? AND owner_id=?',(digest(key),s['company_id'],s['user_id']))
    return key

def logout(base,handler):
    token=session_token(handler)
    if token:
        with registry(base) as c: c.execute('DELETE FROM sessions WHERE token_hash=?',(digest(token),))

def company_by_key(base,key):
    if not isinstance(key,str) or not 30<=len(key)<=128: return None
    with registry(base) as c:
        row=c.execute('SELECT id,legacy FROM companies WHERE enrollment_hash=?',(digest(key),)).fetchone()
        return dict(row) if row else None

def company_by_agent(base,token):
    if not token: return None
    with registry(base) as c: companies=[dict(r) for r in c.execute('SELECT id,legacy FROM companies')]
    for company in companies:
        path=company_path(base,company)
        if not path.is_file(): continue
        conn=sqlite3.connect(path,timeout=5)
        try:
            if conn.execute('SELECT 1 FROM agents WHERE token_hash=?',(digest(token),)).fetchone(): return company
        except sqlite3.OperationalError: pass
        finally: conn.close()
    return None


def visible_companies(c, uid):
    return [dict(r) for r in c.execute("""SELECT c.id,c.name,c.legacy,CASE WHEN c.owner_id=? THEN 'owner' ELSE m.role END AS role
        FROM companies c LEFT JOIN memberships m ON m.company_id=c.id AND m.user_id=?
        WHERE c.owner_id=? OR m.user_id IS NOT NULL ORDER BY c.rowid""",(uid,uid,uid))]

def require_owner(c,s):
    if not c.execute('SELECT 1 FROM companies WHERE id=? AND owner_id=?',(s['company_id'],s['user_id'])).fetchone():
        raise PermissionError('Owner access required.')

def audit(c,s,action,target):
    c.execute('INSERT INTO access_audit(company_id,actor,action,target,created) VALUES(?,?,?,?,?)', (s['company_id'],s['username'],action,target,int(time.time())))

AGENT_KEY_TTL = 30 * 60
AGENT_KEY_CLAIM_TTL = 5 * 60
MAX_ACTIVE_AGENT_KEYS = 20


def issue_agent_key(base, s):
    """Issue a one-time enrollment secret for exactly one endpoint, valid for 30 minutes."""
    key = secrets.token_urlsafe(32)
    kid = secrets.token_hex(16)
    now = int(time.time())
    expires = now + AGENT_KEY_TTL
    with registry(base) as c:
        c.execute('BEGIN IMMEDIATE')
        require_owner(c, s)
        c.execute(
            "UPDATE agent_enrollment_keys SET revoked_at=? WHERE company_id=? AND used_at IS NULL AND revoked_at IS NULL AND expires_at<=?",
            (now, s['company_id'], now),
        )
        active = c.execute(
            "SELECT COUNT(*) FROM agent_enrollment_keys WHERE company_id=? AND used_at IS NULL AND revoked_at IS NULL AND expires_at>?",
            (s['company_id'], now),
        ).fetchone()[0]
        if active >= MAX_ACTIVE_AGENT_KEYS:
            raise ValueError(f"At most {MAX_ACTIVE_AGENT_KEYS} active device enrollment keys are allowed.")
        c.execute(
            "INSERT INTO agent_enrollment_keys(id,company_id,key_hash,created_by,created_at,expires_at) VALUES(?,?,?,?,?,?)",
            (kid, s['company_id'], digest(key), s['username'], now, expires),
        )
        audit(c, s, 'One-time device enrollment key created', kid)
    return {'id': kid, 'key': key, 'expires_at': expires, 'uses': 1}


def claim_agent_key(base, key):
    """Atomically reserve a valid one-time key, preventing concurrent double enrollment."""
    if not isinstance(key, str) or not 30 <= len(key.strip()) <= 128:
        return None
    now = int(time.time())
    claim = secrets.token_urlsafe(24)
    with registry(base) as c:
        c.execute('BEGIN IMMEDIATE')
        row = c.execute(
            """SELECT k.id,k.company_id,k.expires_at,x.legacy
               FROM agent_enrollment_keys k JOIN companies x ON x.id=k.company_id
               WHERE k.key_hash=?""",
            (digest(key.strip()),),
        ).fetchone()
        if not row or row['expires_at'] <= now:
            return None
        changed = c.execute(
            """UPDATE agent_enrollment_keys SET claim_token=?,claim_until=?
               WHERE id=? AND used_at IS NULL AND revoked_at IS NULL AND expires_at>?
               AND (claim_token IS NULL OR claim_until<=?)""",
            (claim, now + AGENT_KEY_CLAIM_TTL, row['id'], now, now),
        ).rowcount
        if changed != 1:
            return None
        return {'id': row['id'], 'claim_token': claim,
                'company': {'id': row['company_id'], 'legacy': row['legacy']}}


def consume_agent_key(base, claim, device_id):
    now = int(time.time())
    with registry(base) as c:
        changed = c.execute(
            """UPDATE agent_enrollment_keys
               SET used_at=?,device_id=?,claim_token=NULL,claim_until=NULL
               WHERE id=? AND claim_token=? AND used_at IS NULL AND revoked_at IS NULL AND expires_at>?""",
            (now, device_id, claim['id'], claim['claim_token'], now),
        ).rowcount
        return changed == 1


def release_agent_key(base, claim):
    if not claim:
        return
    with registry(base) as c:
        c.execute(
            "UPDATE agent_enrollment_keys SET claim_token=NULL,claim_until=NULL WHERE id=? AND claim_token=? AND used_at IS NULL",
            (claim['id'], claim['claim_token']),
        )


def list_agent_keys(base,s):
    now=int(time.time())
    with registry(base) as c:
        require_owner(c,s)
        rows=c.execute("""SELECT id,created_by,created_at,expires_at,used_at,device_id,revoked_at,
              CASE WHEN used_at IS NOT NULL THEN 'used' WHEN revoked_at IS NOT NULL AND revoked_at<expires_at THEN 'revoked' WHEN expires_at<=? THEN 'expired'
              WHEN revoked_at IS NOT NULL THEN 'revoked' WHEN claim_until>? THEN 'claimed'
              ELSE 'pending' END AS state FROM agent_enrollment_keys WHERE company_id=?
              ORDER BY CASE WHEN used_at IS NULL AND revoked_at IS NULL AND expires_at>? THEN 0 ELSE 1 END,created_at DESC,id DESC LIMIT 200""",(now,now,s['company_id'],now)).fetchall()
        legacy=c.execute('SELECT enrollment_hash IS NOT NULL FROM companies WHERE id=?',(s['company_id'],)).fetchone()[0]
        return {'items':[dict(r) for r in rows],'legacy_enabled':bool(legacy),'limit':200}


def revoke_agent_key(base,s,kid):
    if not isinstance(kid,str) or not re.fullmatch(r'[0-9a-f]{32}',kid): raise ValueError('Invalid key identifier.')
    now=int(time.time())
    with registry(base) as c:
        c.execute('BEGIN IMMEDIATE');require_owner(c,s)
        changed=c.execute("UPDATE agent_enrollment_keys SET revoked_at=?,claim_token=NULL,claim_until=NULL WHERE id=? AND company_id=? AND used_at IS NULL AND revoked_at IS NULL AND expires_at>? AND (claim_until IS NULL OR claim_until<=?)",(now,kid,s['company_id'],now,now)).rowcount
        if changed: audit(c,s,'One-time device enrollment key revoked',kid)
        return bool(changed)


def disable_legacy_key(base,s):
    with registry(base) as c:
        c.execute('BEGIN IMMEDIATE');require_owner(c,s)
        changed=c.execute('UPDATE companies SET enrollment_hash=NULL WHERE id=? AND enrollment_hash IS NOT NULL',(s['company_id'],)).rowcount
        if changed: audit(c,s,'Legacy enrollment key disabled','Company')


def role_value(role):
    if role not in STAFF_ROLES: raise ValueError('Invalid staff role.')
    return role

def team(base,s):
    with registry(base) as c:
        require_owner(c,s)
        cid=s['company_id']; now=int(time.time())
        members=[dict(r) for r in c.execute("""SELECT u.id,u.username,'owner' AS role FROM companies x JOIN users u ON u.id=x.owner_id WHERE x.id=?
          UNION ALL SELECT u.id,u.username,m.role FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.company_id=? ORDER BY role,username""",(cid,cid))]
        invitations=[dict(r) for r in c.execute("SELECT id,username,role,expires,created,CASE WHEN state='pending' AND expires<=? THEN 'expired' ELSE state END AS state FROM invitations WHERE company_id=? ORDER BY created DESC LIMIT 200",(now,cid))]
        events=[dict(r) for r in c.execute('SELECT actor,action,target,created FROM access_audit WHERE company_id=? ORDER BY id DESC LIMIT 100',(cid,))]
        return {'members':members,'invitations':invitations,'audit':events}

def invite(base,s,username,role):
    username=username_value(username);role=role_value(role);code=secrets.token_urlsafe(32);iid=secrets.token_hex(16);now=int(time.time())
    with registry(base) as c:
        c.execute('BEGIN IMMEDIATE');require_owner(c,s);cid=s['company_id']
        if c.execute("SELECT 1 FROM users u JOIN companies x ON x.id=? LEFT JOIN memberships m ON m.user_id=u.id AND m.company_id=x.id WHERE u.username=? AND (x.owner_id=u.id OR m.user_id IS NOT NULL)",(cid,username)).fetchone(): raise ValueError('This user is already a member.')
        c.execute("UPDATE invitations SET state='revoked' WHERE company_id=? AND username=? AND state='pending'",(cid,username))
        c.execute('INSERT INTO invitations VALUES(?,?,?,?,?,?,?,?)',(iid,cid,username,role,digest(code),now+INVITE_TTL,'pending',now))
        audit(c,s,'Invitation created',username+' · '+role)
    return {'id':iid,'code':code,'expires':now+INVITE_TTL}

def join_company(base,s,code):
    if not isinstance(code,str) or not 30<=len(code.strip())<=128: raise ValueError('Invalid or expired invitation.')
    with registry(base) as c:
        c.execute('BEGIN IMMEDIATE')
        r=c.execute("SELECT * FROM invitations WHERE code_hash=? AND state='pending' AND expires>? AND username=?",(digest(code.strip()),int(time.time()),s['username'])).fetchone()
        if not r: raise ValueError('Invalid or expired invitation for this username.')
        cid=r['company_id'];uid=s['user_id']
        if any(x['id']==cid for x in visible_companies(c,uid)): raise ValueError('Already a member.')
        c.execute('INSERT INTO memberships VALUES(?,?,?)',(cid,uid,r['role']))
        c.execute("UPDATE invitations SET state='used' WHERE id=?",(r['id'],))
        c.execute('UPDATE sessions SET company_id=? WHERE token_hash=?',(cid,s['token_hash']))
        audit(c,{**s,'company_id':cid},'Invitation accepted',s['username']+' · '+r['role'])
    return {'company_id':cid}

def change_member(base,s,uid,role=None):
    if not isinstance(uid,str) or len(uid)>128: raise ValueError('Invalid user identifier.')
    if role is not None: role=role_value(role)
    with registry(base) as c:
        c.execute('BEGIN IMMEDIATE');require_owner(c,s);cid=s['company_id']
        member=c.execute('SELECT u.username FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.company_id=? AND m.user_id=?',(cid,uid)).fetchone()
        if not member: raise ValueError('Staff member not found. The owner cannot be changed here.')
        if role is None:
            c.execute('DELETE FROM memberships WHERE company_id=? AND user_id=?',(cid,uid))
            c.execute('UPDATE sessions SET company_id=NULL WHERE company_id=? AND user_id=?',(cid,uid))
            audit(c,s,'Member removed',member['username'])
        else:
            c.execute('UPDATE memberships SET role=? WHERE company_id=? AND user_id=?',(role,cid,uid))
            audit(c,s,'Role changed',member['username']+' · '+role)

def revoke_invite(base,s,iid):
    if not isinstance(iid,str) or len(iid)>128: raise ValueError('Invalid invitation identifier.')
    with registry(base) as c:
        c.execute('BEGIN IMMEDIATE');require_owner(c,s)
        r=c.execute("SELECT username FROM invitations WHERE id=? AND company_id=? AND state='pending'",(iid,s['company_id'])).fetchone()
        if not r: raise ValueError('Pending invitation not found.')
        c.execute("UPDATE invitations SET state='revoked' WHERE id=?",(iid,));audit(c,s,'Invitation revoked',r['username'])
