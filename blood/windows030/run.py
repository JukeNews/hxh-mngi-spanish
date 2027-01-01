"""HxH optional synthetic punctuation CLI only; no game, translation or patch data."""
import hashlib,json,os,re,shutil,sys
from pathlib import Path
from stage030 import stage,sha,need,run
ROOT=Path(__file__).resolve().parents[2];OLD=ROOT/"tools/blood-punctuation-ci"
RAW="c44acedb6073daf59885a6df3233d192759409073219323c763411b51a51cb01";FULL="cfe32341d6762141fe208e9255c5074e9ace8aa6b7cb3e503a1a7f5b04c58f45"
PINS={"blood/hxh_text/lib.blood":"d59b679360d6e048fb81a4d39cc34a5543a4bc01b1b291f0fea81a55cc0c1be3","blood/hxh_text/main.blood":"2e83b533ded88e155167b6f48a5ffa1ac04523ae7c9e02432055c8c3ecbe172b","blood/hxh_text/package.blood":"41e011cfb14fa81a9e9ad210ba64736a9410d5210f792bd1f3e90eb384564070","tools/blood-punctuation-ci/gate.py":"0140406b9f33ceb4104fc69736ae0a120535146b4e4b23a9eb3d42781485ac71","tools/blood-punctuation-ci/windows_sdk.py":"ca3a1edcf28a1f7d9845401f50cb64f3382133011f0d47da2735c4042e928db6","tools/blood-punctuation-ci/pe_probe.py":"d7be789fff9b3d47cc5b3a2ec03e93c7d070e69f0137e1fa888ee918247dd953","tools/blood-punctuation-ci/win_observe.py":"6fae5cfa6be645d4a861e4e8e0f5facfab04aa3e162d0222633b0d3d3ce28bbc","tools/blood-punctuation-ci/stage_archive.py":"c75ba1f6cd11c2289af0c4dcf1ba6ad1ebe89a56c54ee340159e3ee6c7c69533","tools/blood-punctuation-ci/pins-windows.json":"c629221215a4a6ee58d69f4dd83d84552115aa9cff2aaa08bf7ef385376502d3"}
def digest(o):return hashlib.sha256(json.dumps(o,ensure_ascii=True,separators=(",",":")).encode("ascii")).hexdigest()
def check():
 for n,h in PINS.items():need((ROOT/n).is_file() and not (ROOT/n).is_symlink() and sha(ROOT/n)==h,"exact source differs: "+n)
def validate(rc,out,err,eo,ee):
 no,ne=out.replace(b"\r\n",b"\n"),err.replace(b"\r\n",b"\n");need(type(rc) is int and rc==0 and (no,ne)==(eo,ee),"unexpected synthetic CLI tuple");return no,ne
def main():
 check();sys.path.insert(0,str(OLD));import gate,windows_sdk,pe_probe,win_observe
 host=windows_sdk.native_x64();archive,tc,scratch=map(lambda p:Path(p).resolve(),sys.argv[1:4]);need(scratch.is_dir() and not scratch.is_relative_to(ROOT),"scratch overlaps checkout")
 cases=gate.tuples();need(len(cases)==len({tuple(a) for a,_,_ in cases})==102 and digest([[0,o.hex(),e.hex()] for a,o,e in cases])==RAW and digest([[a,0,o.hex(),e.hex()] for a,o,e in cases])==FULL,"sealed fixtures differ")
 for rc,out,err in ((1,cases[0][1],cases[0][2]),(False,cases[0][1],cases[0][2]),(0,cases[0][1]+b"X",cases[0][2]),(0,cases[0][1],b"X")):
  try:validate(rc,out,err,cases[0][1],cases[0][2])
  except RuntimeError:pass
  else:raise RuntimeError("negative receipt accepted")
 pin=json.loads(Path(__file__).with_name("full-census.json").read_text());stage(archive,tc,pin)
 for n in pin["profile"]["exe"]:
  sign=scratch/"verify-signature.ps1";sign.write_text("param([string]$p) $s=Get-AuthenticodeSignature -LiteralPath $p; if ($s.Status -ne 'Valid' -or !$s.TimeStamperCertificate -or $s.SignerCertificate.Subject -notmatch 'Anomaly Innovations') { exit 1 }; Write-Output 'Official signed compiler trust PASS'",encoding="utf-8");run(["pwsh","-NoProfile","-File",sign,tc/n],os.environ.copy(),scratch)
 src=scratch/"source";src.mkdir();files=("main.blood","lib.blood","package.blood")
 for n in files:shutil.copyfile(ROOT/"blood/hxh_text"/n,src/n)
 env=windows_sdk.isolated_sdk_env(os.environ);need(env.get("VSCMD_ARG_TGT_ARCH","").lower()=="x64","actual x64 SDK")
 for n in ("home","tmp","cache","app"):(scratch/n).mkdir()
 env.update(HOME=str(scratch/"home"),USERPROFILE=str(scratch/"home"),LOCALAPPDATA=str(scratch/"app"),APPDATA=str(scratch/"app"),TEMP=str(scratch/"tmp"),TMP=str(scratch/"tmp"),TMPDIR=str(scratch/"tmp"),BLOOD_PKG_CACHE=str(scratch/"cache"),BLOOD_TOOLCHAIN="local",BLOOD_STD_STORE=str(tc/"share/blood/std-store"),BLOOD_CC=os.environ["BLOOD_CC"],BLOOD_OFFLINE="1",BLOOD_NO_VERDICT_CACHE="1",SOURCE_DATE_EPOCH="0",LANG="C.UTF-8",LC_ALL="C.UTF-8")
 b=tc/"bin/blood.exe";compiler_sha=sha(b)
 def observed(exe,args):
  proof,out,err=win_observe.run_observed(exe,args,src,env,0x8664,0x8664,timeout=30);need(proof["actual_image_matches"] is True and proof["process_executed"] is True and proof["architecture"]["route"]=="windows-x64-native-host" and proof["image"]["sha256"]==sha(exe),"unverified native process");return proof["rc"],out,err
 rc,out,err=observed(b,["--version"]);need(rc==0 and not err and out.decode("utf8","strict").strip()==pin["expected_upstream_banner"],"compiler banner")
 for args in (["check","--offline"],["--frozen","check","--offline"]):need(run([b,*args],env,src).strip()=="ok: check","check differs")
 for engine,mode in (("vm","--dev"),("native","--dev"),("native","--release")):
  t=run([b,"--frozen","test","--engine",engine,mode,"--offline"],env,src);need("picked=7 executed=7 passed=7 failed=0 skipped=0 refused=0" in t,"suite census")
 exe=src/"hxh_text.exe";run([b,"--frozen","build","--target","windows-x64","--release","--emit","exe","--offline","-o",exe],env,src);product=pe_probe.inspect(exe);pe_probe.classify(host["host_machine"],host["process_machine"],product,expected_machine=0x8664,expected_role="exe");product_sha=sha(exe);need(product["sha256"]==product_sha,"exe identity")
 raw,canon=[],[];crlf=0;counts={"OK":0,"punctuation":0,"usage":0}
 for i,(argv,eo,ee) in enumerate(cases):
  rc,out,err=observed(exe,argv);no,ne=validate(rc,out,err,eo,ee);raw.append([rc,out.hex(),err.hex()]);canon.append([rc,no.hex(),ne.hex()]);crlf+=int((out,err)!=(no,ne));counts["usage" if ne else "OK" if no==b"OK\n" else "punctuation"]+=1
 need(len(raw)==102 and counts=={"OK":24,"punctuation":74,"usage":4} and digest(canon)==RAW and digest([[a,*v] for (a,_,_),v in zip(cases,canon)])==FULL,"native corpus differs")
 need(sha(exe)==product_sha and sha(b)==compiler_sha,"product/compiler changed")
 for n in files:need(sha(src/n)==PINS["blood/hxh_text/"+n],"source changed")
 check();print(json.dumps(dict(scope="synthetic punctuation CLI only; no game or translation files opened",fixture_ref="361b723cec38e8f44bf201607fff2cff439bb9e3",compiler=pin["expected_upstream_banner"],store=pin["store"],suite_runs=3,suite_each=7,actual_native_processes=102,actual_native_x64_execution_verified=True,product_sha256=product_sha,raw_tuple_sha256=digest(raw),normalized_lf_tuple_sha256=digest(canon),fixture_corpus_sha256=FULL,crlf_differing_tuples=crlf,outcomes=counts,receipt_negative_controls_passed=4,game_data_read=False,patch_built=False,package_built=False,release=False),sort_keys=True))
if __name__=="__main__":main()
