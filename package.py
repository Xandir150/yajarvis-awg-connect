#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
from pathlib import Path
import gzip, hashlib, json, stat, tarfile, zipfile
root=Path(__file__).resolve().parent
out=root/'dist';out.mkdir(exist_ok=True)
manifest=json.loads((root/'plugin.json').read_text(encoding='utf-8'));assert manifest['id']=='awg-connect'
lic=['LICENSE','LICENSE-0.1.0-MIT','THIRD_PARTY.md','THIRD_PARTY_LICENSES.txt','GO-LICENSE']
common=['README.md','CHANGELOG.md']+lic
archives=[]
def info(name,mode=0o644):
 i=zipfile.ZipInfo(name,(1980,1,1,0,0,0));i.create_system=3;i.external_attr=(stat.S_IFREG|mode)<<16;return i
for arch,cls,machine in [('arm64',2,183),('armv7',1,40)]:
 binary=out/('awg-connect-'+arch);h=binary.read_bytes()[:64];assert h[:4]==b'\x7fELF' and h[4]==cls and h[5]==1 and int.from_bytes(h[18:20],'little')==machine
 m=manifest.copy();m['arch']=arch;name='jarvis-plugin-'+arch+'.zip';p=out/name
 with zipfile.ZipFile(p,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
  z.writestr(info('plugin.json'),json.dumps(m,ensure_ascii=False),compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
  z.writestr(info(m['main'],0o700),binary.read_bytes(),compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
  for file in common:z.writestr(info(file),(root/file).read_bytes(),compress_type=zipfile.ZIP_DEFLATED,compresslevel=9)
 with zipfile.ZipFile(p) as z:assert z.testzip() is None;assert json.loads(z.read('plugin.json'))['arch']==arch
 assert p.stat().st_size<24*1024*1024;archives.append(p)
files=['main.go','main_test.go','connect.go','connect_test.go','browser_smoke_test.go','plugin.json','go.mod','go.sum','build.sh','package.py','RELEASE-QA.md','.gitignore']+common
assert (root/'vendor/modules.txt').is_file()
files += [p.relative_to(root).as_posix() for p in (root/'vendor').rglob('*') if p.is_file()]
source=out/'corresponding-source.tar.gz'
with source.open('wb') as raw:
 with gzip.GzipFile(filename='',fileobj=raw,mode='wb',mtime=0,compresslevel=9) as gz:
  with tarfile.open(fileobj=gz,mode='w|',format=tarfile.PAX_FORMAT) as t:
   for rel in sorted(files):
    p=root/rel;assert p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(root)
    i=tarfile.TarInfo('awg-connect-'+manifest['version']+'/'+rel);i.size=p.stat().st_size;i.mtime=0;i.mode=0o755 if rel=='build.sh' else 0o644
    with p.open('rb') as f:t.addfile(i,f)
archives.append(source)
with (out/'SHA256SUMS').open('w',encoding='ascii') as f:
 for p in archives:
  with p.open('rb') as fp: digest=hashlib.file_digest(fp,'sha256').hexdigest()
  f.write(digest+'  '+p.name+'\n');print(p.name,p.stat().st_size,'bytes',digest)
