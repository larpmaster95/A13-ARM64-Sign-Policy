"""Offline signing only; no device trust changes. Requires trusted/authorized key pair and avbtool."""
import argparse, hashlib, json, pathlib, shutil, subprocess, sys
P=pathlib.Path
ap=argparse.ArgumentParser(description=__doc__)
ap.add_argument('--avbtool',required=True,type=P)
ap.add_argument('--private-key',required=True,type=P)
ap.add_argument('--public-key',required=True,type=P)
ap.add_argument('--bits',choices=['2048','4096','8192'],default='2048')
ap.add_argument('--reference',required=True,type=P)
ap.add_argument('--integration',required=True,type=P)
ap.add_argument('--out',required=True,type=P)
a=ap.parse_args()
root=P(__file__).resolve().parent
expected=json.loads((root/'expected-images.json').read_text())['images']
files={n:(a.integration/'vendor.arm64.integration.reference.img' if n=='vendor' else a.reference/(n+'.reference.img')) for n in expected}
def sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''):h.update(b)
    return h.hexdigest()
for p in (a.avbtool,a.private_key,a.public_key):
    if not p.is_file(): ap.error('Missing file: '+str(p))
for n,p in files.items():
    if not p.is_file() or p.stat().st_size!=expected[n]['bytes'] or sha(p)!=expected[n]['sha256']: ap.error('Image does not match original verified build: '+n)
if a.out.exists(): ap.error('Choose a new output directory')
a.out.mkdir(parents=True)
report={'device_trust_verified':False,'installation_ready':False,'images':{}}
base=[sys.executable,str(a.avbtool.resolve())]
try:
    for n,p in files.items():
        dest=a.out/(n+'.img'); shutil.copyfile(p,dest)
        subprocess.run(base+['add_hashtree_footer','--image',str(dest),'--partition_name',n,'--algorithm','SHA256_RSA'+a.bits,'--key',str(a.private_key.resolve())],check=True)
        subprocess.run(base+['verify_image','--image',str(dest),'--key',str(a.public_key.resolve())],check=True)
        report['images'][n]={'sha256':sha(dest),'bytes':dest.stat().st_size,'local_signature_verified':True}
finally:
    (a.out/'signing-report.json').write_text(json.dumps(report,indent=2))
print('Signed copies verified locally. NOT device-trust verified; do not install based on this report.')
