import json, pathlib, subprocess, sys, tempfile, zipfile
root=pathlib.Path(__file__).resolve().parent
mode=sys.argv[1]
assert mode in ('stock','hybrid')
out=root/'results'; out.mkdir(exist_ok=True)
files=json.loads((root/'inputs.json').read_text())
with tempfile.TemporaryDirectory() as td:
    d=pathlib.Path(td)
    with zipfile.ZipFile(root/(mode+'.zip')) as z:
        for name in files:
            p=d/name; p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(z.read(name))
    cmd=['secilc','-m','-M','true','-G','-c','31','-o',str(d/'policy.bin'),'-f',str(d/'file_contexts')]+[str(d/n) for n in files]
    with (out/(mode+'.log')).open('wb') as log:
        try: status=subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,timeout=600).returncode
        except subprocess.TimeoutExpired: status=124
    log=(out/(mode+'.log')).read_text(errors='replace')
    (out/(mode+'.json')).write_text(json.dumps({'mode':mode,'exit_code':status,'reported_conflicts':log.count('neverallow check failed'),'strict_pass':status==0,'complete':status!=124,'scope':'eight collected CIL inputs; not full device validation'},indent=2))
    print((out/(mode+'.json')).read_text())
