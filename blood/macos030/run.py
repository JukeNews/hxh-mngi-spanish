"""HxH .30 native macOS ARM64 synthetic punctuation CLI only."""
import hashlib,json,os,platform,re,shutil,struct,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
HERE=Path(__file__).resolve().parent
PARENT="53bfcd6f96e641113cc127c43aaacb5f6b946910"
FIXTURE_REF="361b723cec38e8f44bf201607fff2cff439bb9e3"
RAW_EXPECTED="c44acedb6073daf59885a6df3233d192759409073219323c763411b51a51cb01"
FULL_EXPECTED="cfe32341d6762141fe208e9255c5074e9ace8aa6b7cb3e503a1a7f5b04c58f45"
PINS={
"blood/hxh_text/lib.blood":"d59b679360d6e048fb81a4d39cc34a5543a4bc01b1b291f0fea81a55cc0c1be3",
"blood/hxh_text/main.blood":"2e83b533ded88e155167b6f48a5ffa1ac04523ae7c9e02432055c8c3ecbe172b",
"blood/hxh_text/package.blood":"41e011cfb14fa81a9e9ad210ba64736a9410d5210f792bd1f3e90eb384564070",
"tools/blood-punctuation-ci/gate.py":"0140406b9f33ceb4104fc69736ae0a120535146b4e4b23a9eb3d42781485ac71",
"blood/macos030/census_arm.py":"60fb933453a9d5e0dddef6c6349734ef1daa0e4cd1d1b2b02d1ecc499ffe72b6",
"blood/macos030/mac-profile.json":"a25e76cded1ee90cf50364f675d44f30746fefb97f9e50693d2198a811db0fad"}
def need(ok,why):
 if not ok:raise RuntimeError(why)
def sha(p):
 with Path(p).open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def digest(obj):
 return hashlib.sha256(json.dumps(obj,ensure_ascii=True,separators=(",",":")).encode("ascii")).hexdigest()
def check_pins():
 for n,h in PINS.items():
  p=ROOT/n;need(p.is_file() and not p.is_symlink() and sha(p)==h,"source drift: "+n)
def run(argv,env,cwd,timeout=300):
 r=subprocess.run([str(x) for x in argv],env=env,cwd=cwd,capture_output=True,timeout=timeout)
 t=(r.stdout+r.stderr).decode("utf-8","strict");print(t,end="",flush=True);need(r.returncode==0,"command failed")
 return t
def arm(p,kind=2):
 p=Path(p)
 with p.open("rb") as f:b=f.read(32)
 need(len(b)==32 and b[:4]==bytes.fromhex("cffaedfe") and struct.unpack_from("<I",b,4)[0]==0x0100000c and struct.unpack_from("<I",b,12)[0]==kind,"not expected thin ARM64 Mach-O")
 need(run(["/usr/bin/lipo","-archs",p],os.environ.copy(),p.parent).strip()=="arm64","not thin ARM64")
def validate_case(rc,out,err,wout,werr):
 normalized=(out.replace(b"\r\n",b"\n"),err.replace(b"\r\n",b"\n"))
 need(type(rc) is int and rc==0 and normalized==(wout,werr),"unexpected synthetic CLI tuple")
 return normalized
def main():
 need(platform.system()=="Darwin" and platform.machine()=="arm64" and os.environ.get("RUNNER_ARCH")=="ARM64","need native macOS ARM64 runner")
 trans=subprocess.run(["/usr/sbin/sysctl","-in","sysctl.proc_translated"],capture_output=True,text=True)
 need(trans.returncode==0 and trans.stdout.strip() in ("","0"),"Rosetta or unknown translation state")
 archive,work=map(lambda x:Path(x).resolve(),sys.argv[1:3])
 need(work.is_dir() and not work.is_relative_to(ROOT),"scratch overlaps checkout")
 check_pins()
 from census_arm import census
 sys.path.insert(0,str(ROOT/"tools/blood-punctuation-ci"))
 import gate
 cases=gate.tuples()
 need(len(cases)==len({tuple(a) for a,_,_ in cases})==102,"unexpected synthetic fixture count")
 need(digest([[0,o.hex(),e.hex()] for a,o,e in cases])==RAW_EXPECTED and digest([[a,0,o.hex(),e.hex()] for a,o,e in cases])==FULL_EXPECTED,"sealed fixture digest differs")
 for rc,out,err in [(1,cases[0][1],cases[0][2]),(False,cases[0][1],cases[0][2]),(0,cases[0][1]+b"X",cases[0][2]),(0,cases[0][1],cases[0][2]+b"X")]:
  try:validate_case(rc,out,err,cases[0][1],cases[0][2])
  except RuntimeError:pass
  else:raise RuntimeError("negative receipt control was accepted")
 profile=json.loads((HERE/"mac-profile.json").read_text())
 tc=work/"toolchain";census(archive,"macos-arm64",tc,profile)
 for n in ("blood","blood-dev"):
  p=tc/n;arm(p,2);run(["/usr/bin/codesign","--verify","--strict",p],os.environ.copy(),work)
 src=work/"source";src.mkdir()
 files=("main.blood","lib.blood","package.blood")
 for n in files:shutil.copyfile(ROOT/"blood/hxh_text"/n,src/n)
 for n in ("home","tmp","cache"):(work/n).mkdir()
 cc=Path(os.environ["BLOOD_CC"]);sdk=Path(os.environ["SDKROOT"]);developer=Path(os.environ["DEVELOPER_DIR"])
 need(cc.is_absolute() and cc.is_file() and sdk.is_absolute() and sdk.is_dir() and developer.is_absolute() and developer.is_dir(),"absolute stock Xcode tools required")
 env={"HOME":str(work/"home"),"TMPDIR":str(work/"tmp"),"PATH":str(cc.parent)+":/usr/bin:/bin:/usr/sbin","SDKROOT":str(sdk),"DEVELOPER_DIR":str(developer),"BLOOD_TOOLCHAIN":"local","BLOOD_STD_STORE":str(tc/"std-store"),"BLOOD_CC":str(cc),"BLOOD_PKG_CACHE":str(work/"cache"),"BLOOD_OFFLINE":"1","BLOOD_NO_VERDICT_CACHE":"1","SOURCE_DATE_EPOCH":"0","LANG":"en_US.UTF-8","LC_ALL":"en_US.UTF-8"}
 clang=run([cc,"--version"],env,src)
 need(re.search(r"Apple clang version (1[789]|[2-9][0-9])\.",clang) is not None,"Apple Clang 17+ required")
 need(run([cc,"-dumpmachine"],env,src).strip().startswith(("arm64-","aarch64-")),"wrong clang target")
 compiler=tc/"blood";compiler_sha=sha(compiler);arm(compiler,2)
 need(compiler_sha==profile["members"]["blood"]["sha256"] and run([compiler,"--version"],env,src).strip()==profile["banner"],"compiler identity differs")
 for args in (["check","--offline"],["--frozen","check","--offline"]):
  need(run([compiler,*args],env,src).strip()=="ok: check","check gate differs")
 for engine,mode in (("vm","--dev"),("native","--dev"),("native","--release")):
  t=run([compiler,"--frozen","test","--engine",engine,mode,"--offline"],env,src)
  need(re.findall(r"picked=(\d+) executed=(\d+) passed=(\d+) failed=(\d+) skipped=(\d+) refused=(\d+)",t)==[("7","7","7","0","0","0")],"incomplete seven-suite gate")
 exe=src/"hxh_text";run([compiler,"--frozen","build","--emit","exe","--release","--offline","-o",exe],env,src);arm(exe,2)
 exe_sha=sha(exe);raw=[];canon=[];trace=[];crlf=0;counts={"OK":0,"punctuation":0,"usage":0}
 for i,(argv,wout,werr) in enumerate(cases):
  need(sha(exe)==exe_sha,"product changed before launch")
  r=subprocess.run([str(exe),*argv],cwd=src,env=env,capture_output=True,timeout=20)
  need(sha(exe)==exe_sha,"product changed after launch")
  try:no,ne=validate_case(r.returncode,r.stdout,r.stderr,wout,werr)
  except RuntimeError:raise RuntimeError("synthetic CLI mismatch at fixture "+str(i)) from None
  raw.append([r.returncode,r.stdout.hex(),r.stderr.hex()]);canon.append([r.returncode,no.hex(),ne.hex()])
  crlf+=int((r.stdout,r.stderr)!=(no,ne));counts["usage" if ne else "OK" if no==b"OK\n" else "punctuation"]+=1
  trace.append({"index":i,"rc":r.returncode,"image_sha256":exe_sha,"stdout_sha256":hashlib.sha256(r.stdout).hexdigest(),"stderr_sha256":hashlib.sha256(r.stderr).hexdigest()})
 need(len(raw)==102 and counts=={"OK":24,"punctuation":74,"usage":4} and digest(canon)==RAW_EXPECTED and digest([[a,*v] for (a,_,_),v in zip(cases,canon)])==FULL_EXPECTED,"native corpus or argv/results differ")
 arm(exe,2);need(sha(exe)==exe_sha and sha(compiler)==compiler_sha,"product/compiler changed")
 for name,h in profile["members"].items():
  if not name.startswith("std-store/") or h["type"]!="file":continue
  p=tc/name;need(p.stat().st_size==h["bytes"] and p.stat().st_mtime_ns==int(h["mtime_ns"]) and sha(p)==h["sha256"],"standard store changed")
 for n in files:need(sha(src/n)==PINS["blood/hxh_text/"+n],"staged source changed")
 check_pins()
 receipt={"scope":"generic synthetic punctuation CLI; no game or translation files opened","fixture_ref":FIXTURE_REF,"green_windows_parent":PARENT,"checkout_commit":os.environ.get("GITHUB_SHA"),"source_sha256":PINS,
  "archive_sha256":profile["archive_sha256"],"store_sha256":profile["store_sha256"],"store_files":profile["store_files"],"store_bytes":profile["store_bytes"],"compiler":profile["banner"],"compiler_sha256":compiler_sha,
  "translated":False,"host":platform.machine(),"product_mach_o_cpu":0x0100000c,"product_sha256":exe_sha,"suite_runs":3,"suite_each":7,"native_processes":102,"actual_native_macos_arm64_execution_verified_for_component":True,
  "raw_tuple_sha256":digest(raw),"normalized_lf_tuple_sha256":digest(canon),"fixture_corpus_sha256":FULL_EXPECTED,"crlf_differing_tuples":crlf,"outcomes":counts,"receipt_negative_controls_passed":4,"native_process_rows":trace,
  "game_data_read":False,"patch_built":False,"package_built":False,"release":False}
 with (work/"hxh-macos-punctuation-proof.json").open("x",encoding="utf8") as f:json.dump(receipt,f,indent=2,sort_keys=True);f.write("\n")
 print(json.dumps({k:v for k,v in receipt.items() if k!="native_process_rows"},sort_keys=True))
if __name__=="__main__":main()
