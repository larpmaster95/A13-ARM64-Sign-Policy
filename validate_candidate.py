import json, pathlib, subprocess, sys, tempfile, zipfile,re
root=pathlib.Path(__file__).resolve().parent
out=root/'reconcile-results';out.mkdir(exist_ok=True)
source=out/'candidate.zip'
subprocess.run([sys.executable,str(root/'reconcile.py'),str(root/'hybrid.zip'),'--out',str(source)],check=True)
expected=json.loads((root/'input-hashes.json').read_text())
with tempfile.TemporaryDirectory() as td:
 d=pathlib.Path(td)
 with zipfile.ZipFile(source) as z:
  for n in expected:
   p=d/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(z.read(n))
 cmd=['secilc','-m','-M','true','-G','-c','31','-o',str(d/'policy.bin'),'-f',str(d/'file_contexts')]+[str(d/n) for n in expected]
 with (out/'candidate.log').open('wb') as f:
  try: code=subprocess.run(cmd,stdout=f,stderr=subprocess.STDOUT,timeout=600).returncode
  except subprocess.TimeoutExpired: code=124
 log=(out/'candidate.log').read_text(errors='replace')
 targets=[15833,15843,20375,21091,25526]
 remaining=[n for n in targets if re.search(r'neverallow(?:x)? check failed at [^\n]*plat_sepolicy\.cil:'+str(n)+r'\b',log)]
 result={'exit_code':code,'strict_pass':code==0,'complete':code!=124,'neverallow':log.count('neverallow check failed'),'neverallowx':log.count('neverallowx check failed'),'target_lines_still_reported':remaining,'scope':'eight input files only; not device validation'}
 (out/'validation.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
source.unlink() # Do not distribute a compiled policy or candidate policy archive in CI.
