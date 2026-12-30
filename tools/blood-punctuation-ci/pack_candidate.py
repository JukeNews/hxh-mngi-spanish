"""Package only the original punctuation CLI after the existing full native synthetic gate."""
import hashlib,json,os,re,subprocess,tempfile,zipfile
from pathlib import Path
from pe_probe import inspect,X64
EXPECTED='9ea72d19f72a7dc25f3ce2420988ebc1c038a3ab907544ced4a9529e03d9cf98'
N={'LICENSE':'b1fe69afe2f6fe0884efc8936dab69bbdf3a319b3828a965ee1304fbd6a60021','THIRD-PARTY-NOTICES.md':'64e61d840d0c7d7ed629eccf392f2845a9e1ab32f03d3ea94bc3eb0575fc179d','UNICODE-LICENSE.txt':'e7a93b009565cfce55919a381437ac4db883e9da2126fa28b91d12732bc53d96'}
def need(v,m):
 if not v:raise ValueError(m)
def h(b):return hashlib.sha256(b).hexdigest()
def pin(p,wanted):
 need(p.is_file() and not p.is_symlink(),'expected ordinary input missing')
 b=p.read_bytes();need(h(b)==wanted,'input SHA does not match admitted bytes');return b
def serialize(o):return (json.dumps(o,sort_keys=True,ensure_ascii=True,indent=2)+'\n').encode()
def package(exe,receipt,toolroot,project,env,dest,run_observed):
 need(os.name=='nt' and receipt['version']=='0.0.28' and receipt['host']=='Windows x64','actual .28 native Windows x64 needed')
 need(receipt['banner']=='blood 0.0.28 (#905363dd, store vintage #b6a0044a)' and receipt['compiler_sha256']=='e2a1d678905cff4d0b4b49f8431a51142958643cea372db82a0faef96617b911','wrong toolchain')
 need(receipt['archive_sha256']=='096ab95093b94792736121437f43f5eed7a240d14030196c126db79dd1f6aa0b','wrong compiler archive')
 need(receipt['vm_suites_passed']==7 and receipt['native_process_tuples']==102 and receipt['crlf_differing_tuples']==0 and receipt['raw_tuple_sha256']==receipt['normalized_lf_tuple_sha256']=='c44acedb6073daf59885a6df3233d192759409073219323c763411b51a51cb01' and receipt['game_data_read'] is False,'wrong full synthetic parity result')
 need(receipt['exe_sha256']==EXPECTED,'new EXE differs from previous green Windows image')
 product=pin(exe,EXPECTED);pe=inspect(exe);need(pe['machine']==X64 and pe['dll'] is False and pe['format']=='PE32+','wrong product image')
 root=project.parents[1];commit=os.environ['GITHUB_SHA'];run=os.environ['GITHUB_RUN_ID']
 need(re.fullmatch('[0-9a-f]{40}',commit) and re.fullmatch('[0-9]+',run),'unbound CI identity')
 need(subprocess.check_output(['git','-C',str(root),'rev-parse','HEAD']).strip().decode()==commit,'actual commit differs')
 receipt=dict(receipt,source_commit=commit,run='https://github.com/JukeNews/hxh-mngi-spanish/actions/runs/'+run,scope='Experimental offline Spanish punctuation count checker, no game/patch/translation payload. Not an installer or full validator.')
 files={'hxh_text-windows-x64.exe':product,'LICENSE':pin(root/'LICENSE','78fefd8c43863fbf2f9e37f40c163fe71b9c03beea7d7868e9b54700f6e1a3e4'),'VERIFICATION.json':serialize(receipt)}
 for n,p in N.items():files['blood-notices/'+n]=pin(toolroot/n,p)
 files['README.txt']=('''Spanish punctuation checker · Blood 0.0.28 experimental Windows x64
Standalone synthetic text utility only. No game, translation payload, patch, disc image, compiler or installer.
Extract to a new folder. Run from PowerShell:

  .\\hxh_text-windows-x64.exe check "¿Hola?"
  .\\hxh_text-windows-x64.exe check "Hola?"

The first example prints OK. The second reports a missing opening question mark.
This original utility compares punctuation counts and recognizes certain short exclamations; it is not a grammar or translation validator. It prints findings and help, but historical exit status is zero even for a punctuation finding. Read the output; don't use its status code alone as a correctness gate.
Native Windows x64 only; ARM64 and full app compatibility are not established. Experimental pre-alpha compiler.
Verify SHA256SUMS.txt before use. The original LICENSE and upstream notices are included.
Source: https://github.com/JukeNews/hxh-mngi-spanish/tree/'''+commit+'/blood/hxh_text\nCI: '+receipt['run']+'\n').encode('utf-8')
 files['SHA256SUMS.txt']=''.join(h(b)+'  '+n+'\n' for n,b in sorted(files.items())).encode()
 dest.mkdir()
 archive=dest/'hxh-punctuation-Blood-0.0.28-Windows-x64-RC.zip'
 with zipfile.ZipFile(archive,'x') as z:
  for n,b in sorted(files.items()):
   i=zipfile.ZipInfo(n,(1980,1,1,0,0,0));i.create_system=3;i.external_attr=0o100644<<16;i.compress_type=zipfile.ZIP_DEFLATED;z.writestr(i,b)
 with tempfile.TemporaryDirectory(dir=dest) as td,zipfile.ZipFile(archive) as z:
  need(z.testzip() is None and set(z.namelist())==set(files) and len(z.infolist())==len(files),'final member mismatch')
  work=Path(td)/'example Ñ 車';work.mkdir()
  for n,b in files.items():
   data=z.read(n);need(data==b,'final archive byte mismatch')
   p=work/n;p.parent.mkdir(parents=True,exist_ok=True)
   with p.open('xb') as f:f.write(data)
  testexe=work/'hxh_text-windows-x64.exe';pin(testexe,EXPECTED)
  final_cases=[]
  for args,want in [(['check','¿Hola?'],b'OK\n'),(['check','Hola?'],"missing opening '¿' for '?'\n".encode()),(['check','¡Qué bien!'],b'OK\n')]:
   evidence,so,se=run_observed(testexe,args,work,env,X64,X64,30)
   need(evidence['actual_image_matches'] is True and evidence['process_executed'] is True and evidence['architecture']['route']=='windows-x64-native-host' and evidence['rc']==0 and so==want and not se,'final extracted CLI smoke failed')
   final_cases.append({'rc':evidence['rc'],'stdout_sha256':h(so),'stderr_sha256':h(se)})
  pin(testexe,EXPECTED)
 result={'archive':archive.name,'sha256':h(archive.read_bytes()),'bytes':archive.stat().st_size,'source_commit':commit,'ci_run':run,'binary_sha256':EXPECTED,'binary_bytes':len(product),'native_x64_final_cases':final_cases,'member_sha256':{n:h(b) for n,b in files.items()},'actual_final_extraction_verified':True,'game_data_read':False}
 (dest/'PACKAGED-RECEIPT.json').write_bytes(serialize(result))
 print('HXH_PUNCTUATION_RELEASE_CANDIDATE '+json.dumps(result,sort_keys=True,separators=(',',':')),flush=True)
