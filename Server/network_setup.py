"""Manual, local provisioning. Never transfers private keys or modifies the firewall."""
import argparse
import ipaddress
import json
import os
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from network_transport import private_ipv4, canonical_url, fingerprint, opener
ROOT=Path(__file__).resolve().parent

def create_certificates(directory, ip):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
    directory=Path(directory); directory.mkdir(parents=True,exist_ok=True)
    files=[directory/n for n in ('agent-ca.pem','server.pem','server-key.pem')]
    if any(p.exists() for p in files): raise ValueError('Certificates already exist. Do not overwrite them; see README renewal procedure.')
    now=datetime.now(timezone.utc)
    rootkey=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    rootname=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'BASTION LAN private CA')])
    root=(x509.CertificateBuilder().subject_name(rootname).issuer_name(rootname).public_key(rootkey.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False,content_commitment=False,key_encipherment=False,data_encipherment=False,key_agreement=False,key_cert_sign=True,crl_sign=True,encipher_only=None,decipher_only=None),critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(rootkey.public_key()),critical=False).sign(rootkey,hashes.SHA256()))
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    leaf=(x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,ip)]))
        .issuer_name(rootname).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address(ip))]),critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
        .add_extension(x509.KeyUsage(digital_signature=True,content_commitment=False,key_encipherment=True,data_encipherment=False,key_agreement=False,key_cert_sign=False,crl_sign=False,encipher_only=None,decipher_only=None),critical=True)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(rootkey.public_key()),critical=False).sign(rootkey,hashes.SHA256()))
    files[0].write_bytes(root.public_bytes(serialization.Encoding.PEM)); files[1].write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    fd=os.open(files[2],os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f: f.write(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    # Root signing key is never written to disk.
    return files[0]

def setup_server():
    ip=private_ipv4(input('Server private IPv4 (see ipconfig): ').strip())
    port=8443
    directory=ROOT/'data'/'tls'; ca=create_certificates(directory,ip)
    (ROOT/'data'/'lan-server.json').write_text(json.dumps({'ip':ip,'port':port},indent=2),encoding='utf-8')
    print(f'Agent URL: https://{ip}:{port}')
    print(f'Copy ONLY this public certificate to authorized endpoints: {ca}')
    print(f'Public CA file SHA256: {fingerprint(ca)}')
    print('Keep server-key.pem private. Run START-LAN.bat. Allow TCP 8443 only from trusted private clients in Windows Firewall if needed.')

def setup_agent():
    url=canonical_url(input('Server HTTPS URL (https://192.168.x.x:8443): ').strip(),lan=True)
    source=Path(input('Path to trusted agent-ca.pem [agent-ca.pem]: ').strip().strip('"') or 'agent-ca.pem').resolve()
    digest=fingerprint(source)
    print('CA file SHA256:',digest)
    expected=input('Enter SHA256 provided by your administrator through a trusted channel: ').strip().lower().replace(' ','')
    if digest!=expected: raise ValueError('Fingerprint mismatch. No credentials sent.')
    with opener(source).open(url+'/api/v1/health',timeout=8) as r:
        health=json.loads(r.read(65536))
    if health.get('product')!='BASTION' or health.get('mode')!='lan-agent-tls': raise ValueError('Not a BASTION LAN agent listener.')
    data=ROOT/'data'; data.mkdir(exist_ok=True)
    destination=data/'agent-ca.pem'
    if source!=destination.resolve(): shutil.copyfile(source,destination)
    (data/'agent-network.json').write_text(json.dumps({'url':url,'ca_sha256':digest},indent=2),encoding='utf-8')
    print('TLS verified. For manual mode run COLLECT-LAN-PC.bat and enter a one-time device key; for background mode run INSTALL-BASTION-SERVICE.bat as Administrator.')

def main():
    parser=argparse.ArgumentParser();parser.add_argument('mode',choices=('server','agent'));args=parser.parse_args()
    try: (setup_server if args.mode=='server' else setup_agent)();return 0
    except (OSError,ValueError,ImportError) as e: print('Setup failed:',e);return 1
if __name__=='__main__': raise SystemExit(main())
