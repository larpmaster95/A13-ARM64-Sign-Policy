#!/usr/bin/env python3
"""Offline least-privilege experiment; never installs policy or modifies images."""
import argparse, hashlib, json, re, zipfile
from pathlib import Path
PUB='vendor/etc/selinux/plat_pub_versioned.cil'
VEN='vendor/etc/selinux/vendor_sepolicy.cil'
RULE=re.compile(r'^\(allow (\S+) (\S+) \((\S+) \(([^()]*)\)\)\)$')
SPECS={PUB:[(7759,'dumpstate_31_0','debugfs_31_0','file','ioctl read lock open watch watch_reads',None),
(9756,'init_31_0','fs_type','filesystem','mount remount relabelfrom',('a13_arm64_fs_mount_allowed','base_typeattr_707')),
(9787,'init_31_0','debugfs_31_0','file','relabelfrom',None),
(9811,'init_31_0','base_typeattr_463_31_0','file','read setattr open',('a13_arm64_init_nondebugfs','debugfs'))],
VEN:[(7302,'hal_sensors_default','system_prop_31_0','file','read open',None),
(11311,'hal_face_default','audio_prop_31_0','file','read open',None),
(16190,'system_server_31_0','stats_data_file_31_0','file','*',None),
(16191,'system_server_31_0','stats_data_file_31_0','dir','*',None)]}
def restrict(raw,spec):
    lines=raw.decode().splitlines(keepends=True); changes=[]
    for num,src,target,cls,forbidden,exclude in spec:
        old=lines[num-1].rstrip('\r\n'); m=RULE.fullmatch(old)
        if not m or m.groups()[:3]!=(src,target,cls): raise ValueError(f'Unexpected original allow at line {num}')
        perms=m.group(4).split(); remove=set(perms if forbidden=='*' else forbidden.split())
        if not remove.issubset(perms): raise ValueError(f'Unexpected permissions at line {num}')
        keep=[p for p in perms if p not in remove]; selected=[p for p in perms if p in remove]
        def allow(t,p):return f'(allow {src} {t} ({cls} ({" ".join(p)})))'
        new=[]
        if keep:new.append(allow(target,keep))
        if exclude:
            attr,excluded=exclude
            new += [f'(typeattribute {attr})',f'(typeattributeset {attr} (and ({target}) (not ({excluded}))))',allow(attr,selected)]
        if not new:new=['; A13 offline experiment: conflicting allow removed']
        lines[num-1]='\n'.join(new)+'\n'
        changes.append({'line':num,'original':old,'replacement':new,'restricted_permissions':selected,'excluded_target':exclude[1] if exclude else target})
    return ''.join(lines).encode(),changes

def main():
    p=argparse.ArgumentParser();p.add_argument('input',type=Path);p.add_argument('--out',type=Path,default=Path('candidate.zip'));a=p.parse_args()
    if a.out.exists():raise SystemExit('Output exists; choose a new path.')
    report={'scope':'Offline policy reduction experiment, not a bootable policy','files':{}}
    with zipfile.ZipFile(a.input) as z:
        if len(z.namelist())!=8 or not set(SPECS)<=set(z.namelist()):raise SystemExit('Use hybrid.zip from the previous policy-and-signing kit')
        data={n:z.read(n) for n in z.namelist()}
    expected=json.loads(Path(__file__).with_name("input-hashes.json").read_text())
    if {n:hashlib.sha256(b).hexdigest() for n,b in data.items()} != expected: raise SystemExit("Input policy hashes differ; stopping.")
    for n,s in SPECS.items():
        old=data[n];new,changes=restrict(old,s)
        assert [l for l in old.splitlines() if l.lstrip().startswith((b'(neverallow ',b'(neverallowx '))]==[l for l in new.splitlines() if l.lstrip().startswith((b'(neverallow ',b'(neverallowx '))]
        data[n]=new;report['files'][n]={'before_sha256':hashlib.sha256(old).hexdigest(),'after_sha256':hashlib.sha256(new).hexdigest(),'changes':changes}
    with zipfile.ZipFile(a.out,'x',compression=zipfile.ZIP_DEFLATED) as z:
        for n,b in data.items():z.writestr(n,b)
    a.out.with_suffix('.json').write_text(json.dumps(report,indent=2));print('Prepared 8 restrictive rule edits; no images modified.')
if __name__=='__main__':main()
