"""Explicit, verified agent transport. Never forwards credentials via redirects or proxies."""
import hashlib
import ipaddress
import json
import ssl
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

PRIVATE = tuple(ipaddress.ip_network(n) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
AGENT_GET = frozenset(('/api/v1/health','/api/v1/test-agent/messages'))
AGENT_POST = frozenset('/api/v1/test-agent/'+x for x in ('enroll','heartbeat','inventory','hardware','telemetry','security','finding','messages/ack'))

def private_ipv4(value):
    ip=ipaddress.IPv4Address(value)
    if not any(ip in net for net in PRIVATE):
        raise ValueError('Enter an RFC1918 private IPv4 address (10.x, 172.16–31.x or 192.168.x).')
    return str(ip)

def canonical_url(value, *, lan=False):
    u=urlsplit(value)
    if u.username or u.password or u.path not in ('','/') or u.query or u.fragment or not u.hostname:
        raise ValueError('Use a base URL without credentials, path or query.')
    if lan:
        if u.scheme!='https': raise ValueError('LAN agents require HTTPS.')
        host=private_ipv4(u.hostname)
    else:
        if u.scheme!='http' or u.hostname not in ('localhost','127.0.0.1'):
            raise ValueError('Local mode permits HTTP loopback only. Use --lan for a verified HTTPS connection.')
        host=u.hostname
    port=u.port or (443 if lan else 80)
    if not 1<=port<=65535: raise ValueError('Invalid port.')
    return f'{u.scheme}://{host}:{port}'

def fingerprint(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def tls_context(ca_file):
    # Only the explicitly provisioned CA is trusted; no system roots or insecure fallback.
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=str(ca_file))
    return context

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def opener(ca_file=None):
    handlers=[urllib.request.ProxyHandler({}),NoRedirect()]
    if ca_file is not None: handlers.append(urllib.request.HTTPSHandler(context=ca_file if isinstance(ca_file,ssl.SSLContext) else tls_context(ca_file)))
    return urllib.request.build_opener(*handlers)

def read_agent_config(root):
    # A Windows service keeps its public connection config in ProgramData;
    # interactive 0.11-compatible collectors continue to use ROOT/data.
    data_dir = Path(__import__('os').environ.get('BASTION_DATA_DIR', str(Path(root) / 'data')))
    path = data_dir / 'agent-network.json'
    data = json.loads(path.read_text(encoding='utf-8'))
    url = canonical_url(data['url'], lan=True)
    ca = data_dir / 'agent-ca.pem'
    if fingerprint(ca) != data['ca_sha256']:
        raise ValueError('Trusted CA changed. Reconfigure the connection with an authenticated copy.')
    return url, ca, data['ca_sha256']
