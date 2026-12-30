"""Source-only native CLI proof. Never opens any translation, image, or game data."""
import argparse,base64,hashlib,itertools,json,os,re,shutil,stat,subprocess,sys,tarfile,tempfile
from pathlib import Path,PurePosixPath
def need(v,m):
 if not v:raise ValueError(m)
def sh(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
LIB='d59b679360d6e048fb81a4d39cc34a5543a4bc01b1b291f0fea81a55cc0c1be3'
MAIN='2e83b533ded88e155167b6f48a5ffa1ac04523ae7c9e02432055c8c3ecbe172b'
BASEPKG='25ce1cc5400e9ad858fb83442f5e8a7e4eefb2873177b8d1c5b84a8a82b3b5ba'
WIN28='blood 0.0.28 (#905363dd, store vintage #b6a0044a)'
LIN28='blood 0.0.28 (#de7e0ab5, store vintage #b6a0044a)'
LIN={'0.0.28':('6722f48ec0407017595c0539682077132385607710f1657e3766884a6483365b','988ce52183d0709b86602a9cc49d8a83282b25a636c196c384806868568cba10',149681457),'0.0.23':('22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a','94a976eface5c6d2aa6e47ecc67791e0efbd041c6cc01b56c430428855e3d654',134322005)}
def tuples():
 # This oracle mirrors the tagged count-based CLI, including its intentional/legacy exits and short punctuation exceptions.
 def expected(text):
  o,c=text.count('¿'),text.count('?');e,f=text.count('¡'),text.count('!')
  out=[]
  if c>0 and o==0:out.append("missing opening '¿' for '?'")
  if o>c:out.append("unclosed '¿' without '?'")
  if f>0 and e==0 and text.strip() not in ('!','?!','!?'):out.append("missing opening '¡' for '!'")
  if e>f:out.append("unclosed '¡' without '!'")
  return (('\n'.join(out) if out else 'OK')+'\n').encode('utf8')
 strings=['','plain','áéíóú','暖色','café 🎨','   !   ','¿colección?','¡música!','¿?¿?','!¿!','¿? ?','¡! !','?¿','!¡','\t?!\t','\u00f1\u0300']
 strings+=[''.join(t) for n in (1,2,3) for t in itertools.product('¿?¡!',repeat=n)]
 rows=[(['check',s],expected(s),b'') for s in dict.fromkeys(strings)]
 rows+=[(['check','¿Qué?','ignored'],b'OK\n',b''),([],b'',b'usage: hxh_text check <text>\n'),(['help'],b'',b'usage: hxh_text check <text>\n'),(['check'],b'',b'usage: hxh_text check <text>\n'),(['bad','x'],b'',b'usage: hxh_text check <text>\n')]
 return rows
def call(args,w,env):
 p=subprocess.run(list(map(str,args)),cwd=w,env=env,capture_output=True,timeout=240)
 if p.returncode:raise RuntimeError('command failed rc=%d: '%p.returncode+(p.stdout+p.stderr).decode('utf8','replace').replace(str(w),'<source>')[-900:])
 return (p.stdout+p.stderr).decode('utf8','strict')
def linux_stage(a,t,ver):
 outer,inner,size=LIN[ver];need(a.stat().st_size==size and sh(a)==outer,'Linux compiler archive mismatch');t.mkdir()
 with tarfile.open(a,'r:gz') as tar:
  seen=set();total=0
  for m in tar.getmembers():
   p=PurePosixPath(m.name);k=p.as_posix();need(p.parts and not p.is_absolute() and '..' not in p.parts and '\\' not in m.name and k not in seen and (m.isdir() or m.isfile()),'nonordinary archive');seen.add(k);total+=m.size;need(len(seen)<4096 and total<1024**3,'archive bounds')
  tar.extractall(t,filter='data')
 tool=t/'blood';need(sh(tool)==inner,'wrong Linux ELF');return tool
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--project',type=Path,required=True);ap.add_argument('--archive',type=Path,required=True);ap.add_argument('--version',choices=['0.0.23','0.0.28'],required=True);ap.add_argument('--receipt',type=Path,required=True);ap.add_argument('--vm-only',action='store_true');ap.add_argument('--release-candidate',type=Path);args=ap.parse_args()
 need(not args.receipt.exists(),'receipt exists');proj=args.project.resolve();need(sh(proj/'main.blood')==MAIN and sh(proj/'lib.blood')==LIB,'wrong tagged sources')
 old=b'Package {\n    name: "hxh_text"\n    version: "0.1.0"\n    entry: "hxh_text.main"\n}\n';need(hashlib.sha256(old).hexdigest()==BASEPKG,'wrong old descriptor');want=old.replace(b'    version:',b'    toolchain: "0.0.28"\n    version:');need((proj/'package.blood').read_bytes()==want,'wrong .28 manifest')
 win=os.name=='nt';ver=args.version
 if not win:
  import platform
  need(platform.system()=='Linux' and platform.machine()=='x86_64','this gate is native x64 only')
 with tempfile.TemporaryDirectory(prefix='punctuation-gate-') as td:
  w=Path(td);src=w/'src';src.mkdir();toolroot=w/'tool';archive=args.archive.resolve()
  for n in ('main.blood','lib.blood'):shutil.copyfile(proj/n,src/n)
  (src/'package.blood').write_bytes(old if ver=='0.0.23' else want)
  if win:
   from windows_sdk import native_x64,msvc_environment
   from stage_archive import stage
   from win_observe import run_observed
   from pe_probe import X64
   native_x64();stage(archive,toolroot,ver);tool=toolroot/'bin/blood.exe';std=toolroot/'share/blood/std-store';env,_=msvc_environment(w)
  else:
   tool=linux_stage(archive,toolroot,ver);std=toolroot/'std-store';env={'PATH':os.defpath}
   if not args.vm_only:
    cc=shutil.which('clang',path=os.defpath);need(cc,'Clang unavailable');env['BLOOD_CC']=cc
  for sub in ('tmp','home','cache','app'):(w/sub).mkdir()
  env.update({'HOME':str(w/'home'),'USERPROFILE':str(w/'home'),'APPDATA':str(w/'app'),'LOCALAPPDATA':str(w/'app'),'TMPDIR':str(w/'tmp'),'TEMP':str(w/'tmp'),'TMP':str(w/'tmp'),'BLOOD_CACHE_DIR':str(w/'cache'),'BLOOD_HOME':str(w/'home'),'BLOOD_STD_STORE':str(std),'BLOOD_OFFLINE':'1','BLOOD_NO_VERDICT_CACHE':'1','LANG':'C.UTF-8','LC_ALL':'C.UTF-8'})
  if win:
   ev,o,e=run_observed(tool,['--version'],src,env,X64,X64,30);need(ev['rc']==0 and ev['actual_image_matches'] and not e and ev['architecture']['route']=='windows-x64-native-host','actual compiler process');banner=o.decode('utf8').strip()
  else:banner=call([tool,'--version'],src,env).strip()
  need(banner==(WIN28 if win else LIN28) if ver=='0.0.28' else re.fullmatch(r'blood 0\.0\.23 \((?:#[0-9a-f]+, )?store vintage #[0-9a-f]{8,64}\)',banner),'wrong actual version')
  call([tool,'check'],src,env);call([tool,'--frozen','check'],src,env)
  vm=call([tool,'--frozen','test','--engine','vm'],src,env);need(re.findall(r'executed=(\d+) passed=(\d+) failed=(\d+) skipped=(\d+) refused=(\d+)',vm)==[('7','7','0','0','0')],'original seven suites did not pass')
  cases=tuples();out={'version':ver,'banner':banner,'compiler_sha256':sh(tool),'archive_sha256':sh(archive),'source_pins':[MAIN,LIB],'host':'Windows x64' if win else 'Linux x64','vm_suites_passed':7,'native_process_tuples':0,'game_data_read':False}
  if not args.vm_only:
   exe=w/('hxh_text.exe' if win else 'hxh_text');call([tool,'--frozen','build','--release','--emit','exe','-o',exe],src,env)
   raw=[];canon=[];ncrlf=0
   for i,(av,eo,ee) in enumerate(cases):
    if win:
     proof,so,se=run_observed(exe,av,src,env,X64,X64,30);rc=proof['rc'];need(proof['actual_image_matches'] and proof['process_executed'] and proof['architecture']['route']=='windows-x64-native-host','actual CLI process not native')
    else:
     p=subprocess.run([exe,*av],cwd=src,env=env,capture_output=True,timeout=20);rc,so,se=p.returncode,p.stdout,p.stderr
    no,ne=so.replace(b'\r\n',b'\n'),se.replace(b'\r\n',b'\n')
    if (rc,no,ne)!=(0,eo,ee):raise ValueError('wrong CLI tuple at synthetic index %s; rc=%s stdout=%r stderr=%r'%(i,rc,so[:200],se[:200]))
    raw.append([rc,so.hex(),se.hex()]);canon.append([rc,no.hex(),ne.hex()]);ncrlf+=int((so,se)!=(no,ne))
   dig=lambda obj:hashlib.sha256(json.dumps(obj,separators=(',',':')).encode()).hexdigest()
   out.update({'native_process_tuples':len(cases),'raw_tuple_sha256':dig(raw),'normalized_lf_tuple_sha256':dig(canon),'crlf_differing_tuples':ncrlf,'exe_sha256':sh(exe)})
  if args.release_candidate is not None:
   need(win and ver=='0.0.28' and not args.vm_only,'candidate publication requires actual .28 Windows x64 proof')
   from pack_candidate import package
   package(exe,out,toolroot,proj,env,args.release_candidate,run_observed)
  with args.receipt.open('x',encoding='utf8') as f:json.dump(out,f,indent=2)
  print(json.dumps(out))
if __name__=='__main__':main()
