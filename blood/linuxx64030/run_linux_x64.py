"""Native Linux x86_64 qualification of unchanged generic synthetic punctuation CLI."""
import hashlib,json,os,platform,re,shutil,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
PARENT="bfb197c1283d86ee9603de8825cb39878882c0ee"
PINS={"blood/macos030/run.py":"bb1998354aa3395e16b64f887a8c57d87ce30c9ed7269eba0f51402d0b6c1a40",
      "blood/linuxx64030/linux-profile.json":"5ea738d537bf912708c16ca3cb4d9a34e9c552765e3290456a646b22e790e5c9",
      "blood/linuxx64030/census_x64.py":"eac18d0f371f056b3527a50dbaa3baa5c2970d721563c855baf8035536e7480c"}
def need(ok,why):
 if not ok:raise RuntimeError(why)
def helpers():
 sys.path.insert(0,str(ROOT/"blood/macos030"))
 import run as mac
 for n,h in PINS.items():
  p=ROOT/n;need(p.is_file() and not p.is_symlink() and mac.sha(p)==h,"source changed: "+n)
 mac.check_pins()
 from census_x64 import census,native_header
 sys.path.insert(0,str(ROOT/"tools/blood-punctuation-ci"))
 import gate
 return mac,census,native_header,gate
def main():
 m,census,native_header,gate=helpers()
 need(platform.system()=="Linux" and platform.machine()=="x86_64" and os.uname().machine=="x86_64" and os.environ.get("RUNNER_ARCH")=="X64","native Linux x86_64 required")
 def elf(p):
  with Path(p).open("rb") as f:h=native_header(f.read(64),"linux-x64")
  need(h["machine"]==62,"wrong native ELF")
 caller=Path("/proc/self/exe");elf(caller);caller_sha=m.sha(caller)
 archive,work=map(lambda p:Path(p).resolve(),sys.argv[1:3])
 need(work.is_dir() and not work.is_relative_to(ROOT),"scratch overlaps checkout")
 cases=gate.tuples()
 need(len(cases)==len({tuple(a) for a,_,_ in cases})==102,"fixture census")
 need(m.digest([[0,o.hex(),e.hex()] for a,o,e in cases])==m.RAW_EXPECTED and m.digest([[a,0,o.hex(),e.hex()] for a,o,e in cases])==m.FULL_EXPECTED,"sealed oracle fixture differs")
 for rc,out,err in [(1,cases[0][1],cases[0][2]),(False,cases[0][1],cases[0][2]),(0,cases[0][1]+b"X",cases[0][2]),(0,cases[0][1],cases[0][2]+b"X")]:
  try:m.validate_case(rc,out,err,cases[0][1],cases[0][2])
  except RuntimeError:pass
  else:raise RuntimeError("negative receipt accepted")
 profile=json.loads((HERE/"linux-profile.json").read_text());tc=work/"toolchain";census(archive,"linux-x64",tc,profile)
 for n in ("blood","blood-dev"):elf(tc/n)
 src=work/"source";src.mkdir();files=("main.blood","lib.blood","package.blood")
 for n in files:shutil.copyfile(ROOT/"blood/hxh_text"/n,src/n)
 for n in ("home","tmp","cache"):(work/n).mkdir()
 cc=Path(os.environ["BLOOD_CC"]);need(cc.is_absolute() and cc.is_file(),"absolute stock compiler required")
 env={"HOME":str(work/"home"),"TMPDIR":str(work/"tmp"),"PATH":str(cc.parent)+":/usr/bin:/bin","BLOOD_TOOLCHAIN":"local","BLOOD_STD_STORE":str(tc/"std-store"),"BLOOD_CC":str(cc),"BLOOD_PKG_CACHE":str(work/"cache"),"BLOOD_OFFLINE":"1","BLOOD_NO_VERDICT_CACHE":"1","SOURCE_DATE_EPOCH":"0","LANG":"C.UTF-8","LC_ALL":"C.UTF-8"}
 need(re.search(r"clang version 18\.",m.run([cc,"--version"],env,src)) is not None and m.run([cc,"-dumpmachine"],env,src).strip().startswith("x86_64"),"stock x86_64 Clang18 required")
 b=tc/"blood";compiler_sha=m.sha(b);need(compiler_sha==profile["members"]["blood"]["sha256"] and m.run([b,"--version"],env,src).strip()==profile["banner"],"compiler identity")
 for args in (["check","--offline"],["--frozen","check","--offline"]):need(m.run([b,*args],env,src).strip()=="ok: check","check gate failed")
 for eng,mode in (("vm","--dev"),("native","--dev"),("native","--release")):
  t=m.run([b,"--frozen","test","--engine",eng,mode,"--offline"],env,src)
  need(re.findall(r"picked=(\d+) executed=(\d+) passed=(\d+) failed=(\d+) skipped=(\d+) refused=(\d+)",t)==[("7","7","7","0","0","0")],"incomplete suite")
 exe=src/"hxh_text";m.run([b,"--frozen","build","--emit","exe","--release","--offline","-o",exe],env,src);elf(exe)
 product_sha=m.sha(exe);raw=[];canon=[];crlf=0;counts={"OK":0,"punctuation":0,"usage":0}
 for i,(argv,wout,werr) in enumerate(cases):
  need(m.sha(exe)==product_sha,"product changed before launch")
  r=subprocess.run([str(exe),*argv],cwd=src,env=env,capture_output=True,timeout=20)
  need(m.sha(exe)==product_sha,"product changed after launch")
  try:no,ne=m.validate_case(r.returncode,r.stdout,r.stderr,wout,werr)
  except RuntimeError:raise RuntimeError("synthetic CLI mismatch at fixture "+str(i)) from None
  raw.append([r.returncode,r.stdout.hex(),r.stderr.hex()]);canon.append([r.returncode,no.hex(),ne.hex()])
  crlf+=int((r.stdout,r.stderr)!=(no,ne));counts["usage" if ne else "OK" if no==b"OK\n" else "punctuation"]+=1
 need(len(raw)==102 and counts=={"OK":24,"punctuation":74,"usage":4} and m.digest(raw)==m.RAW_EXPECTED and m.digest(canon)==m.RAW_EXPECTED and m.digest([[a,*v] for (a,_,_),v in zip(cases,canon)])==m.FULL_EXPECTED and crlf==0,"native fixture differs")
 elf(exe);need(m.sha(exe)==product_sha and m.sha(b)==compiler_sha and m.sha(caller)==caller_sha,"product/compiler/caller changed")
 for name,h in profile["members"].items():
  if not name.startswith("std-store/") or h["type"]!="file":continue
  p=tc/name;need(p.stat().st_size==h["bytes"] and p.stat().st_mtime_ns==int(h["mtime_ns"]) and m.sha(p)==h["sha256"],"store changed")
 for n in files:need(m.sha(src/n)==m.PINS["blood/hxh_text/"+n],"staged source changed")
 helpers()
 print(json.dumps({"scope":"unchanged generic synthetic punctuation CLI only; no game/translation data read","fixture_ref":m.FIXTURE_REF,"green_linux_arm64_parent":PARENT,"checkout_commit":os.environ.get("GITHUB_SHA"),"compiler":profile["banner"],"compiler_sha256":compiler_sha,"archive":profile["archive_sha256"],"store":profile["store_sha256"],"store_files":profile["store_files"],"store_bytes":profile["store_bytes"],"host":platform.machine(),"actual_native_linux_x64":True,"caller_sha256":caller_sha,"suite_runs":3,"suite_each":7,"actual_native_processes":102,"product_sha256":product_sha,"raw_tuple_sha256":m.digest(raw),"normalized_lf_tuple_sha256":m.digest(canon),"fixture_corpus_sha256":m.FULL_EXPECTED,"crlf_differing_tuples":crlf,"outcomes":counts,"receipt_negative_controls_passed":4,"game_data_read":False,"patch_built":False,"package_built":False,"release":False},sort_keys=True))
if __name__=="__main__":main()
