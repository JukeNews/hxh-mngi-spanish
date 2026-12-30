"""Private review candidate: isolated Blood 0.0.28 Windows ARM64 punctuation CLI package proof.
No downloads by this script, no game/translation payload, never a native compiler claim.
Future workflow execution requires separate authorization; this source is not proof.
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, shutil, stat, struct, subprocess, sys, tempfile, types, zipfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
BASE="841911929e016c5c428b958aee2d35f7c88756cf"
BASE_TREE="4167fec1c8ab93ec11729a5eb1649296f875e300"
COMPONENT_BASE="361b723cec38e8f44bf201607fff2cff439bb9e3"
COMPONENT_TREE="b9bc5458665c39360a1be4235cc216596e2fe188"
BRANCH="verify/hxh-native-arm64-028-package-r2"
PREVIOUS_NATIVE_RUN="52833145219"
EXPECTED_EXE_SHA="3bde2f051007b4965ac315c37402072a2c9b9b4fecc736da55abc49c8b0a3c97"
EXPECTED_EXE_BYTES=131584
PRODUCT="hxh_text-windows-arm64.exe"
PACKAGE="hxh-punctuation-Blood-0.0.28-Windows-native-ARM64-RC.zip"
PREVIOUS_PROOF_BLOBS={
 "tools/blood-punctuation-ci/native_arm64_proof.py":"1031e5805155977d81d7b46dbf88d05e76d856ad",
 ".github/workflows/blood-native-arm64-proof.yml":"fedf3b4b692b12fd49d88d699bca41706dbfd84a"}
SCRIPT="tools/blood-punctuation-ci/native_arm64_proof.py"
WORKFLOW=".github/workflows/blood-native-arm64-proof.yml"
TARGET="aarch64-pc-windows-msvc"
ARM=0xAA64
X64=0x8664
ARCHIVE_SHA="096ab95093b94792736121437f43f5eed7a240d14030196c126db79dd1f6aa0b"
ARCHIVE_SIZE=129425723
COMPILER_SHA="e2a1d678905cff4d0b4b49f8431a51142958643cea372db82a0faef96617b911"
COMPILER_BANNER="blood 0.0.28 (#905363dd, store vintage #b6a0044a)"
SOURCE_DIR="blood/hxh_text"
RAW_AGGREGATE="c44acedb6073daf59885a6df3233d192759409073219323c763411b51a51cb01"
FIXTURE_AGGREGATE="cfe32341d6762141fe208e9255c5074e9ace8aa6b7cb3e503a1a7f5b04c58f45"
LICENSE_SHA="78fefd8c43863fbf2f9e37f40c163fe71b9c03beea7d7868e9b54700f6e1a3e4"
STORE_EXPECTED={"files":31,"bytes":173197749,"proof_times":22,"manifest_sha256":"15e3784c1d7cfc9f69f74c7c8b9c4c44d11491e0fe038a0eea5667a346c59698"}
SRC={
"main.blood":"2e83b533ded88e155167b6f48a5ffa1ac04523ae7c9e02432055c8c3ecbe172b",
"lib.blood":"d59b679360d6e048fb81a4d39cc34a5543a4bc01b1b291f0fea81a55cc0c1be3",
"package.blood":"41e011cfb14fa81a9e9ad210ba64736a9410d5210f792bd1f3e90eb384564070"}
HELPERS={
"gate.py":"0140406b9f33ceb4104fc69736ae0a120535146b4e4b23a9eb3d42781485ac71",
"pe_probe.py":"d7be789fff9b3d47cc5b3a2ec03e93c7d070e69f0137e1fa888ee918247dd953",
"pins-windows.json":"c629221215a4a6ee58d69f4dd83d84552115aa9cff2aaa08bf7ef385376502d3",
"stage_archive.py":"c75ba1f6cd11c2289af0c4dcf1ba6ad1ebe89a56c54ee340159e3ee6c7c69533",
"win_observe.py":"6fae5cfa6be645d4a861e4e8e0f5facfab04aa3e162d0222633b0d3d3ce28bbc",
"windows_sdk.py":"ca3a1edcf28a1f7d9845401f50cb64f3382133011f0d47da2735c4042e928db6",
"pack_candidate.py":"7a0a6927ede57a303d34605411e502b196c1d1166e3bd193175826c6d94ccbae"}
NOTICES={
"LICENSE":"b1fe69afe2f6fe0884efc8936dab69bbdf3a319b3828a965ee1304fbd6a60021",
"THIRD-PARTY-NOTICES.md":"64e61d840d0c7d7ed629eccf392f2845a9e1ab32f03d3ea94bc3eb0575fc179d",
"UNICODE-LICENSE.txt":"e7a93b009565cfce55919a381437ac4db883e9da2126fa28b91d12732bc53d96"}
PURE={"load-config-absent","load-config-older-than-CHPE-field","no-CHPE-pointer-in-declared-load-config"}
RUNTIME={"kernel32.dll","ntdll.dll","vcruntime140.dll","vcruntime140_1.dll","ucrtbase.dll",
"api-ms-win-core-synch-l1-2-0.dll","api-ms-win-crt-environment-l1-1-0.dll","api-ms-win-crt-heap-l1-1-0.dll",
"api-ms-win-crt-locale-l1-1-0.dll","api-ms-win-crt-math-l1-1-0.dll","api-ms-win-crt-runtime-l1-1-0.dll",
"api-ms-win-crt-stdio-l1-1-0.dll","api-ms-win-crt-string-l1-1-0.dll","api-ms-win-crt-convert-l1-1-0.dll"}
ALLOWED={"PATH","PATHEXT","SystemRoot","WINDIR","SystemDrive","ComSpec","ProgramFiles","ProgramFiles(x86)","ProgramW6432","INCLUDE","LIB","LIBPATH","VSINSTALLDIR","VCINSTALLDIR","VCToolsInstallDir","WindowsSdkDir","WindowsSDKVersion","UniversalCRTSdkDir","UCRTVersion","VSCMD_ARG_TGT_ARCH","VSCMD_ARG_HOST_ARCH"}
def need(ok,msg):
    if not ok:raise RuntimeError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def hashfile(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def canonical(obj):return (json.dumps(obj,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+"\n").encode("ascii")
def native_int(v,n):return type(v) is int and v==n
def pure(im,digest):
    need(native_int(im["machine"],ARM) and im["format"]=="PE32+" and im["dll"] is False,"not an ARM64 EXE")
    need(im["hybrid_evidence"] in PURE and im["dynamic_reloc_table_present"] is False,"hybrid or dynamic relocation evidence")
    need(im["sha256"]==digest,"PE digest mismatch")
def observed_record(res,digest,out,err):
    im=res["image"];a=res["architecture"];pure(im,digest)
    need(res["actual_image_matches"] is True and res["process_executed"] is True,"actual child not executed/pinned")
    need(native_int(a["artifact_machine"],ARM) and native_int(a["host_machine"],ARM) and native_int(a["reported_process_machine"],0),"actual child/host not native ARM64")
    need(a["route"]=="windows-arm64-abi-observation-held" and a["native_arm64_qualified"] is False and a["execution_verified"] is False,"unexpected base observer scope")
    rc=res["rc"];need(type(rc) is int and 0<=rc<=0xffffffff,"invalid child status")
    return {"rc":rc,"stdout_sha256":sha(out),"stderr_sha256":sha(err),"image_sha256":digest,
            "artifact_machine":im["machine"],"host_machine":a["host_machine"],"process_machine":a["reported_process_machine"],"actual_image_matches":True,"process_executed":True}
def direct_imports(path):
    b=path.read_bytes()
    def u(o,n):
        need(0<=o and o+n<=len(b),"truncated PE field");return int.from_bytes(b[o:o+n],"little")
    pe=u(0x3c,4);need(b[pe:pe+4]==b"PE\0\0","invalid PE")
    n=u(pe+6,2);sz=u(pe+20,2);o=pe+24
    need(u(o,2)==0x20b and sz>=112,"not PE32+")
    dirs=u(o+108,4);need(dirs*8<=sz-112,"PE directories out of range")
    t=o+sz;sec=[(u(t+40*i+12,4),u(t+40*i+20,4),u(t+40*i+16,4)) for i in range(n)]
    def at(rva,size):
        matches=[raw+rva-va for va,raw,count in sec if va<=rva and rva-va+size<=count]
        need(len(matches)==1,"unmapped/ambiguous PE RVA");x=matches[0];u(x,size) if size<=8 else need(x+size<=len(b),"truncated PE extent")
        return x
    def directory(i):return (u(o+112+8*i,4),u(o+116+8*i,4)) if i<dirs else (0,0)
    need(directory(4)==directory(13)==directory(14)==(0,0),"signature, delay imports, or CLR metadata outside native unsigned gate")
    rva,size=directory(1);need(rva>0 and size>=20 and size<=65536,"unexpected import directory")
    pos=at(rva,size);names=[];ended=False
    for off in range(pos,pos+size-19,20):
        if b[off:off+20]==b"\0"*20:ended=True;break
        name_rva=u(off+12,4);name_pos=at(name_rva,1);end=b.find(b"\0",name_pos,name_pos+256)
        need(end>name_pos,"bad PE import DLL name")
        name=b[name_pos:end].decode("ascii").lower();need(re.fullmatch(r"[a-z0-9_.-]+\.dll",name) is not None,"invalid DLL name")
        need(at(name_rva,end-name_pos+1)==name_pos,"unbacked import name")
        names.append(name)
    need(ended and names and len(set(names))==len(names),"unterminated or duplicate import entries")
    unexpected=[n for n in names if n not in RUNTIME and re.fullmatch(r"api-ms-win-crt-[a-z0-9-]+\.dll",n) is None]
    need(not unexpected and "kernel32.dll" in names,"unexpected direct DLL imports: "+repr(unexpected))
    return sorted(names)

def llvm_printed_tokens(line):
    """LLVM22 Command::Print / sys::printArg: quoted args escape backslash, quote and dollar."""
    tokens=[];i=0
    while i<len(line):
        if line[i].isspace():i+=1;continue
        if line[i]=='"':
            i+=1;buf=[]
            while i<len(line) and line[i]!='"':
                if line[i]=='\\':
                    i+=1;need(i<len(line) and line[i] in ('"','\\','$'),"unexpected LLVM quoted escape")
                buf.append(line[i]);i+=1
            need(i<len(line) and line[i]=='"',"unterminated LLVM argument");i+=1
            need(i==len(line) or line[i].isspace(),"ambiguous LLVM token boundary")
            tokens.append("".join(buf));continue
        j=i
        while i<len(line) and not line[i].isspace(): i+=1
        tokens.append(line[j:i])
    return tokens
def dry_plan(raw,clang,lld):
    """Check actual executable and target switches, not incidental arm64 path spellings."""
    import ntpath
    need(len(raw)<=64*1024,"unexpectedly large Clang dry plan")
    def path(s):return ntpath.normcase(ntpath.normpath(str(s)))
    commands=[llvm_printed_tokens(line.strip()) for line in raw.decode("utf-8","strict").splitlines() if line.lstrip().startswith('"')]
    need(len(commands)==2 and all(commands),"expected exactly one cc1 and one link command")
    cc,link=commands
    need(ntpath.isabs(cc[0]) and path(cc[0])==path(clang) and cc.count("-cc1")==1,"wrong Clang cc1 executable")
    need(cc.count("-triple")==1 and cc.index("-triple")+1<len(cc),"missing/duplicate cc1 target")
    triple=cc[cc.index("-triple")+1]
    need(re.fullmatch(r"aarch64-pc-windows-msvc(?:[0-9]+(?:\.[0-9]+)*)?",triple,re.I) is not None,"cc1 target is not plain Windows AArch64 MSVC")
    # LLVM22 on Windows actually prints the absolute sibling without ".exe".
    # Admit exactly that spelling, never a PATH lookup or another executable.
    shown=link[0];want=str(lld)
    need(ntpath.isabs(shown) and ntpath.isabs(want) and ntpath.basename(want).lower()=="lld-link.exe","wrong lld-link absolute path")
    suffix=ntpath.splitext(shown)[1].lower()
    need(suffix in ("",".exe"),"wrong lld-link executable suffix")
    candidate=shown+".exe" if not suffix else shown
    need(path(candidate)==path(want),"wrong lld-link executable")
    if sys.platform=="win32":
        # The extensionless spelling is only accepted if it cannot denote a
        # different existing file. Check the actual known sibling on disk.
        need(bool(suffix) or not Path(shown).exists(),"ambiguous extensionless linker file")
        expected=Path(want).resolve(strict=True);resolved=Path(candidate).resolve(strict=True)
        need(expected.is_file() and resolved.is_file() and resolved.samefile(expected),"wrong resolved pinned linker file")
    machines=[s.lower() for s in link[1:] if re.match(r"^[-/]machine:",s,re.I)]
    need(len(machines)==1 and machines[0] in ("/machine:arm64","-machine:arm64"),"missing/ambiguous/non-native linker machine switch")
    return {"cc1_triple":triple,"linker_machine":"ARM64","linker_printed_token":shown,"resolved_lld_candidate":candidate,"actual_dry_plan_sha256":sha(raw),"commands":len(commands)}

def run(args,cwd,env,timeout=180):
    return subprocess.run([str(x) for x in args],cwd=cwd,env=env,capture_output=True,timeout=timeout)
def checked(args,cwd,env,label,timeout=180):
    r=run(args,cwd,env,timeout)
    if r.returncode!=0:
        print("FAIL",label,"exit",r.returncode,(r.stdout+r.stderr)[-12000:].decode("utf-8","replace"),flush=True)
        raise RuntimeError(label+" exit "+str(r.returncode))
    return r
def git(*args):
    r=subprocess.run(["git","-C",str(ROOT),*args],capture_output=True,check=True)
    return r.stdout.decode("ascii").strip()
def fresh_env(tmp):
    allowed={s.upper() for s in ALLOWED}
    env={k:v for k,v in os.environ.items() if k.upper() in allowed}
    home=tmp/"home";cache=tmp/"cache";scratch=tmp/"tmp"
    for p in (home,home/"local",home/"roaming",cache,scratch):p.mkdir()
    env.update(HOME=str(home),USERPROFILE=str(home),BLOOD_HOME=str(home),LOCALAPPDATA=str(home/"local"),APPDATA=str(home/"roaming"),TEMP=str(scratch),TMP=str(scratch),TMPDIR=str(scratch),BLOOD_CACHE_DIR=str(cache),BLOOD_OFFLINE="1",BLOOD_NO_VERDICT_CACHE="1",BLOOD_CPU="generic",BLOOD_JOBS="2",LANG="C.UTF-8",LC_ALL="C.UTF-8")
    return env
def env_value(env,name,default=""):
    matches=[v for k,v in env.items() if k.upper()==name.upper()]
    need(len(matches)<=1,"duplicate case-insensitive environment key")
    return matches[0] if matches else default
def product_env(env):
    allowed={s.upper() for s in ("SystemRoot","WINDIR","SystemDrive","ComSpec","ProgramFiles","ProgramFiles(x86)","ProgramW6432","PATHEXT","TEMP","TMP")}
    e={k:v for k,v in env.items() if k.upper() in allowed}
    root=env_value(env,"SystemRoot");need(bool(root),"SystemRoot unavailable")
    e["PATH"]=str(Path(root)/"System32")+os.pathsep+root
    return e
def identity():
    for n,h in HELPERS.items():
        p=ROOT/"tools/blood-punctuation-ci"/n
        need(p.is_file() and not p.is_symlink() and hashfile(p)==h,"exact reference helper changed: "+n)
    for n,h in SRC.items():
        p=ROOT/SOURCE_DIR/n
        need(p.is_file() and not p.is_symlink() and hashfile(p)==h,"source pin mismatch: "+n)
    p=ROOT/"LICENSE";need(p.is_file() and not p.is_symlink() and hashfile(p)==LICENSE_SHA,"project LICENSE changed")
    need(git("rev-parse","HEAD^")==BASE and git("show","-s","--format=%T","HEAD^")==BASE_TREE,"candidate commit/tree mismatch")
    head=git("rev-parse","HEAD")
    need(head==os.environ["GITHUB_SHA"] and git("rev-list","--parents","-n","1","HEAD")==head+" "+BASE,"proof must have exactly one parent")
    paths={WORKFLOW,SCRIPT}
    need(set(git("diff","--name-only",BASE,"HEAD").splitlines())==paths and set(git("diff","--diff-filter=M","--name-only",BASE,"HEAD").splitlines())==paths,"package proof branch contains unexpected or non-modification changes")
    changes=git("diff","--raw","--no-abbrev","--no-renames",BASE,"HEAD").splitlines()
    need(len(changes)==len(paths),"unexpected package proof raw diff census")
    seen=set()
    for line in changes:
        header,path=line.split("	",1);oldmode,newmode,oldblob,newblob,kind=header[1:].split(" ")
        need(header.startswith(":") and oldmode==newmode=="100644" and kind=="M" and path in paths and path not in seen and oldblob==PREVIOUS_PROOF_BLOBS[path],"nonordinary, duplicate or unexpected prior proof path")
        b=(ROOT/path).read_bytes()
        need(hashlib.sha1(b"blob "+str(len(b)).encode("ascii")+b"\0"+b).hexdigest()==newblob,"proof file bytes differ from Git object")
        seen.add(path)
    need(seen==paths,"missing proof file change")
    need(git("rev-parse","HEAD:.github/workflows/blood-punctuation-parity.yml")=="545e7e9f9643cb59ecb88019fe575c5950e00e92","existing x64 workflow changed")

def sealed_helpers():
    """Load only re-pinned original helper bytes; never import ambient bytecode."""
    loaded={}
    for name in ("pe_probe","win_observe","stage_archive","gate"):
        need(name not in sys.modules,"unexpected already imported helper: "+name)
        p=ROOT/"tools/blood-punctuation-ci"/(name+".py");raw=p.read_bytes()
        need(sha(raw)==HELPERS[name+".py"],"sealed helper changed: "+name)
        mod=types.ModuleType(name);mod.__file__=str(p);sys.modules[name]=mod
        exec(compile(raw,str(p),"exec"),mod.__dict__);loaded[name]=mod
    return loaded

def store_snapshot(root):
    rows=[]
    need(root.is_dir() and not root.is_symlink(),"missing ordinary store")
    for p in sorted(root.rglob("*"),key=lambda x:x.relative_to(root).as_posix()):
        before=p.lstat()
        need(not p.is_symlink() and not (getattr(before,"st_file_attributes",0)&0x400),"nonordinary store path")
        if stat.S_ISDIR(before.st_mode):continue
        need(stat.S_ISREG(before.st_mode),"nonordinary store member")
        rel=p.relative_to(root).as_posix()
        proof=bool(re.match(r"^k2-std/[0-9a-fA-F]+/proofs/",rel))
        digest=hashfile(p);after=p.lstat()
        need((before.st_size,before.st_mtime_ns,before.st_ino)==(after.st_size,after.st_mtime_ns,after.st_ino),"store member changed during hash")
        rows.append([rel,before.st_size,digest,str(before.st_mtime_ns) if proof else None])
    got={"files":len(rows),"bytes":sum(r[1] for r in rows),"proof_times":sum(r[3] is not None for r in rows),"manifest_sha256":sha(canonical(rows))}
    need(got==STORE_EXPECTED,"exact store snapshot mismatch: "+repr(got))
    return got

def fixture_identity(cases):
    need(len(cases)==len({tuple(x[0]) for x in cases})==102,"fixture count or argv uniqueness differs")
    rows=[[av,0,so.hex(),se.hex()] for av,so,se in cases]
    full=sha(json.dumps(rows,separators=(",",":"),ensure_ascii=True).encode("ascii"))
    raw=sha(json.dumps([x[1:] for x in rows],separators=(",",":")).encode("ascii"))
    need(full==FIXTURE_AGGREGATE and raw==RAW_AGGREGATE,"exact fixture corpus/expected bytes differ")
    return full

def accept_case(result,exe_sha,out,err,wantout,wanterr):
    row=observed_record(result,exe_sha,out,err)
    need(native_int(row["rc"],0) and out==wantout and err==wanterr,"actual raw rc/stdout/stderr oracle mismatch")
    return row

def fixture_run(exe,expected_sha,cases,cwd,env,observe,inspect):
    fixture_identity(cases)
    pure(inspect(exe),expected_sha)
    rows=[];outputs=[]
    for i,(argv,expected_out,expected_err) in enumerate(cases):
        try:
            proof,out,err=observe(exe,argv,cwd,env,ARM,ARM,timeout=20)
            row=accept_case(proof,expected_sha,out,err,expected_out,expected_err)
        except Exception as e:
            raise RuntimeError("fixture index "+str(i)+" failed: "+str(e)) from None
        row.update(index=i,argv_sha256=sha(json.dumps(argv,separators=(",",":"),ensure_ascii=True).encode("ascii")),stdout_hex=out.hex(),stderr_hex=err.hex())
        rows.append(row);outputs.append([proof["rc"],out.hex(),err.hex()])
    need(hashfile(exe)==expected_sha,"executable changed after fixture execution")
    raw=sha(json.dumps(outputs,separators=(",",":")).encode("ascii"))
    need(raw==RAW_AGGREGATE,"raw native process output aggregate mismatch")
    return {"count":len(rows),"raw_tuple_sha256":raw,"normalized_lf_tuple_sha256":raw,"crlf_differing_tuples":0,"rows":rows}

def admit_seed(result,out,err,digest):
    a=result["architecture"];im=result["image"]
    need(result["actual_image_matches"] is True and result["process_executed"] is True and im["sha256"]==digest==COMPILER_SHA,"actual compiler image not exact")
    need(native_int(im["machine"],X64) and native_int(a["artifact_machine"],X64) and native_int(a["host_machine"],ARM) and type(a["reported_process_machine"]) is int and a["reported_process_machine"] in (0,X64),"wrong seed architecture")
    need(a["route"]=="windows-x64-on-arm64-compatibility" and native_int(result["rc"],0) and not err and out.decode("utf-8").strip()==COMPILER_BANNER,"actual compiler is not pinned x64-on-ARM route")
    return a

def sys_preflight():
    need(sys.platform=="win32" and struct.calcsize("P")==8 and sys.version_info>=(3,12) and not sys.flags.optimize and sys.flags.isolated,"64-bit isolated unoptimized Python 3.12+ required")
    need(os.environ.get("GITHUB_REPOSITORY")=="JukeNews/hxh-mngi-spanish" and os.environ.get("GITHUB_REF")=="refs/heads/"+BRANCH and os.environ.get("RUNNER_OS")=="Windows" and os.environ.get("RUNNER_ARCH")=="ARM64","wrong branch/Windows ARM host")
    need(re.fullmatch(r"[0-9]+",os.environ.get("GITHUB_RUN_ID","")) is not None,"unbound run identity")
    need(os.environ.get("VSCMD_ARG_TGT_ARCH","").lower()=="arm64" and os.environ.get("VSCMD_ARG_HOST_ARCH","").lower()=="arm64","ARM64 developer environment unavailable")
    tmp=Path(os.environ["RUNNER_TEMP"])
    need(shutil.disk_usage(tmp).free>=2*1024**3,"insufficient free storage")
    return tmp

def sdk_tools():
    libs=("msvcrt.lib","ucrt.lib","vcruntime.lib","legacy_stdio_definitions.lib","kernel32.lib","synchronization.lib","bcrypt.lib","ws2_32.lib")
    vc=env_value(os.environ,"VCToolsInstallDir");sdk=env_value(os.environ,"WindowsSdkDir")
    need(bool(vc and sdk and env_value(os.environ,"WindowsSDKVersion")),"ARM64 SDK metadata missing")
    vr=Path(vc).resolve(strict=True);sr=Path(sdk).resolve(strict=True)
    libdirs=[Path(x.strip('"')).resolve() for x in os.environ.get("LIB","").split(os.pathsep) if x.strip('"')]
    for n in libs:
        need(any(p.name.lower()=="arm64" and (p.is_relative_to(vr) or p.is_relative_to(sr)) and (p/n).is_file() for p in libdirs),"missing ARM64 SDK/CRT library: "+n)
    c=shutil.which("clang.exe");need(bool(c),"preinstalled Clang unavailable")
    clang=Path(c).resolve(strict=True);lld=clang.with_name("lld-link.exe")
    need(lld.is_file(),"matching lld-link unavailable")
    return clang,lld


MEMBERS={PRODUCT,"LICENSE","blood-notices/LICENSE","blood-notices/THIRD-PARTY-NOTICES.md","blood-notices/UNICODE-LICENSE.txt","README.txt","VERIFICATION.json","SHA256SUMS.txt"}
def ordinary(p,kind):
    info=p.lstat()
    need(not p.is_symlink() and not (getattr(info,"st_file_attributes",0)&0x400),"nonordinary package path")
    need((stat.S_ISREG(info.st_mode) if kind=="file" else stat.S_ISDIR(info.st_mode)) and p.resolve(strict=True)==p.absolute(),"nonordinary or resolved-away package path")
    return info
def read_pinned(p,digest,size=None):
    info=ordinary(p,"file")
    if size is not None:need(info.st_size==size,"pinned file size differs")
    need(info.st_size<=512*1024,"pinned component member exceeds bound")
    b=p.read_bytes();after=ordinary(p,"file")
    need((info.st_size,info.st_mtime_ns,info.st_ino)==(after.st_size,after.st_mtime_ns,after.st_ino) and len(b)==info.st_size and sha(b)==digest,"pinned file bytes changed")
    return b
def pin_product(p):
    return read_pinned(p,EXPECTED_EXE_SHA,EXPECTED_EXE_BYTES)
def proof_identity(proof,expected_sha,cases):
    """Independent admission of complete original/replayed records; not a static execution claim."""
    fixture_identity(cases)
    need(type(proof) is dict and set(proof)=={"count","raw_tuple_sha256","normalized_lf_tuple_sha256","crlf_differing_tuples","rows"} and native_int(proof["count"],102) and native_int(proof["crlf_differing_tuples"],0) and proof["raw_tuple_sha256"]==proof["normalized_lf_tuple_sha256"]==RAW_AGGREGATE,"incomplete or mismatched full process proof")
    need(type(proof["rows"]) is list and len(proof["rows"])==102,"missing actual per-case process records")
    aggregate=[];ok=warn=usage=0
    for i,(row,(argv,out,err)) in enumerate(zip(proof["rows"],cases,strict=True)):
        need(type(row) is dict and set(row)=={"rc","stdout_sha256","stderr_sha256","image_sha256","artifact_machine","host_machine","process_machine","actual_image_matches","process_executed","index","argv_sha256","stdout_hex","stderr_hex"},"wrong per-case record membership")
        need(native_int(row["index"],i) and native_int(row["rc"],0) and row["image_sha256"]==expected_sha and native_int(row["artifact_machine"],ARM) and native_int(row["host_machine"],ARM) and native_int(row["process_machine"],0) and row["actual_image_matches"] is True and row["process_executed"] is True,"inexact actual native ARM64 record")
        need(row["argv_sha256"]==sha(json.dumps(argv,separators=(",",":"),ensure_ascii=True).encode("ascii")) and row["stdout_sha256"]==sha(out) and row["stderr_sha256"]==sha(err) and row["stdout_hex"]==out.hex() and row["stderr_hex"]==err.hex(),"native case raw input/output identity differs")
        aggregate.append([row["rc"],row["stdout_hex"],row["stderr_hex"]])
        ok+=int(out==b"OK\n" and not err);warn+=int(bool(out) and out!=b"OK\n" and not err);usage+=int(not out and bool(err))
    need((ok,warn,usage)==(24,74,4) and sha(json.dumps(aggregate,separators=(",",":")).encode("ascii"))==RAW_AGGREGATE,"actual legacy status/output census differs")
    return (ok,warn,usage)
def require_replay(first,second,expected_sha,cases):
    need(proof_identity(first,expected_sha,cases)==proof_identity(second,expected_sha,cases)==(24,74,4),"complete first/extracted proof disagree")
    need(first==second,"exact original/extracted per-process identities/outputs differ")
def manifest_lines(files):
    return "".join(sha(b)+"  "+n+"\n" for n,b in sorted(files.items()) if n!="SHA256SUMS.txt").encode("ascii")
def package_members(product,receipt,license_path,runtime):
    need(type(product) is bytes and len(product)==EXPECTED_EXE_BYTES and sha(product)==EXPECTED_EXE_SHA,"new product does not reproduce previous actual native PE")
    need(receipt["product_pe"]["sha256"]==EXPECTED_EXE_SHA and receipt["product_pe"]["bytes"]==EXPECTED_EXE_BYTES and receipt.get("actual_native_arm64_execution_verified_for_component") is True and native_int(receipt["vm_suites_passed"],7) and receipt["native_process_proof"]["count"]==102 and receipt["native_process_proof"]["raw_tuple_sha256"]==RAW_AGGREGATE and receipt["package_built"] is True and receipt["extracted_replay_receipt_separate"] is True and receipt["native_compiler"] is receipt["full_app"] is receipt["game_data_read"] is False,"first complete native proof missing")
    pure(receipt["product_pe"],EXPECTED_EXE_SHA)
    need(re.fullmatch(r"[0-9a-f]{40}",receipt["head"]) is not None and receipt["base"]==BASE and re.fullmatch(r"[0-9]+",receipt["run_id"]) is not None,"unbound source/run")
    files={PRODUCT:product,"LICENSE":read_pinned(license_path,LICENSE_SHA,5180),"VERIFICATION.json":canonical(receipt)}
    for n,h in NOTICES.items():files["blood-notices/"+n]=read_pinned(runtime/n,h)
    files["README.txt"]=("Spanish punctuation checker | Blood 0.0.28 experimental native Windows ARM64\n"
      "This standalone CLI is not a game, translation, patch, disc image, grammar validator, compiler or installer. No game or translation content is included.\n"
      'Extract to a new folder. Run from PowerShell: .\\'+PRODUCT+' check "¿Hola?"\n'
      'Example with a finding: .\\'+PRODUCT+' check "Hola?"\n'
      "The original utility checks punctuation counts. Findings and usage intentionally return the historical exit code 0; inspect stdout/stderr. This is not a translation accuracy or grammar test.\n"
      "Native Windows ARM64 CLI only, not x64 compatibility, ARM64EC or native Blood compiler distribution. The official compiler seed is x64 on ARM64 compatibility. Unsigned; compatible Microsoft VC++ v14 ARM64 runtime and Windows UCRT may be required if absent. No installer or compiler/SDK included. No clean-machine or full app qualification. Verify SHA256SUMS.txt; preserve project license and original upstream notices. Do not bypass Windows security warnings.\n"
      "Source: https://github.com/JukeNews/hxh-mngi-spanish/tree/"+COMPONENT_BASE+"/blood/hxh_text\n"
      "Proof: https://github.com/JukeNews/hxh-mngi-spanish/commit/"+receipt["head"]+"\n"
      "CI: https://github.com/JukeNews/hxh-mngi-spanish/actions/runs/"+receipt["run_id"]+"\n").encode("utf-8")
    files["SHA256SUMS.txt"]=manifest_lines(files)
    return files
def membership(files):
    need(type(files) is dict and set(files)==MEMBERS and len(files)==8 and all(type(b) is bytes and 0<len(b)<=512*1024 for b in files.values()),"unsafe or unexpected package membership")
    need(files["SHA256SUMS.txt"]==manifest_lines(files),"missing or mismatched full checksum manifest")
def write_package(archive,files):
    membership(files)
    with zipfile.ZipFile(archive,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for n,b in sorted(files.items()):
            i=zipfile.ZipInfo(n,(1980,1,1,0,0,0));i.create_system=3;i.external_attr=0o100644<<16;i.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(i,b)
    verify_package(archive,files)
def verify_package(archive,files):
    membership(files)
    info=ordinary(archive,"file");need(0<info.st_size<=2*1024*1024,"archive size outside bounded component")
    with zipfile.ZipFile(archive) as z:
        entries=z.infolist()
        need(len(entries)==len(files) and set(z.namelist())==MEMBERS and len({i.filename.casefold() for i in entries})==len(entries),"unsafe, duplicate, extra or missing archive member")
        for i in entries:
            need(not i.is_dir() and i.filename in MEMBERS and i.create_system==3 and i.external_attr==(0o100644<<16) and i.date_time==(1980,1,1,0,0,0) and i.compress_type==zipfile.ZIP_DEFLATED and i.flag_bits&1==0 and i.file_size==len(files[i.filename]),"archive member path/mode/time/type/size differs")
        need(z.testzip() is None,"archive CRC differs")
        for n,b in files.items():need(z.read(n)==b,"archive member bytes differ: "+n)
    after=ordinary(archive,"file")
    need((info.st_size,info.st_mtime_ns,info.st_ino)==(after.st_size,after.st_mtime_ns,after.st_ino),"archive changed during verification")
def extract_package(archive,dest,files):
    verify_package(archive,files);original=hashfile(archive)
    ordinary(dest,"dir");need(not any(dest.iterdir()),"extraction destination must be empty")
    # Only fixed ordinary allowlist paths, no extractall, no data beyond the exact manifest.
    with zipfile.ZipFile(archive) as z:
        for n,b in sorted(files.items()):
            q=dest/n;q.parent.mkdir(parents=True,exist_ok=True);ordinary(q.parent,"dir")
            need(q.resolve().is_relative_to(dest) and not q.exists(),"unsafe or existing extraction member")
            data=z.read(n);need(data==b,"archive changed during extraction")
            with q.open("xb") as f:f.write(data)
    need(hashfile(archive)==original,"archive identity changed during extraction")
    verify_extracted(dest,files)
    return dest/PRODUCT
def verify_extracted(dest,files):
    membership(files);ordinary(dest,"dir")
    seen=set();dirs=set()
    for p in dest.rglob("*"):
        n=p.relative_to(dest).as_posix()
        if p.is_dir():ordinary(p,"dir");dirs.add(n);continue
        info=ordinary(p,"file");need(n in MEMBERS and n not in seen and info.st_size==len(files[n]),"unexpected extracted path or size")
        b=p.read_bytes();after=ordinary(p,"file")
        need((info.st_size,info.st_mtime_ns,info.st_ino)==(after.st_size,after.st_mtime_ns,after.st_ino) and b==files[n],"extracted package member bytes changed")
        seen.add(n)
    need(seen==MEMBERS and dirs=={"blood-notices"},"extracted package membership differs")

def actual_main(archive):
    temp=sys_preflight();identity()
    h=sealed_helpers();inspect=h["pe_probe"].inspect;query_process=h["pe_probe"].query_process
    run_observed=h["win_observe"].run_observed;stage=h["stage_archive"].stage;tuples=h["gate"].tuples
    pre=query_process();need(native_int(pre["host_machine"],ARM),"actual controller host is not ARM64")
    case_list=tuples();fixture_identity(case_list)
    clang,lld=sdk_tools()
    need(archive.is_file() and not archive.is_symlink() and archive.stat().st_size==ARCHIVE_SIZE and hashfile(archive)==ARCHIVE_SHA,"missing exact official compiler archive")
    final=temp/"native-arm64-hxh-package-qualified";need(not final.exists(),"output already exists")
    with tempfile.TemporaryDirectory(prefix="hxh arm native ",dir=temp) as td:
        tmp=Path(td);env=fresh_env(tmp)
        env["PATH"]=str(clang.parent)+os.pathsep+env["PATH"];env["BLOOD_CC"]=str(clang)
        cver=checked([clang,"--version"],tmp,env,"Clang version");lver=checked([lld,"--version"],tmp,env,"LLD version")
        cb=(cver.stdout+cver.stderr).decode("utf-8","strict").strip();lb=(lver.stdout+lver.stderr).decode("utf-8","strict").strip()
        need(re.search(r"clang version (?:1[6-9]|[2-9][0-9])\.",cb) is not None,"Clang below 16")
        tools={"clang_sha256":hashfile(clang),"clang_version":cb,"lld_sha256":hashfile(lld),"lld_version":lb,"sdk_version":env_value(env,"WindowsSDKVersion"),"msvc_version":Path(env_value(env,"VCToolsInstallDir")).name}
        STATUS["stage"]="native-c-preflight";save_status()
        cs=tmp/"preflight.c";cs.write_bytes(b"int main(void){return 0;}\n");ce=tmp/"preflight.exe"
        flags=[clang,"--target="+TARGET,"-fuse-ld=lld","-fms-runtime-lib=dll","-Wl,/machine:ARM64","-Wl,/NODEFAULTLIB:libcmt",cs,"-o",ce]
        dry=checked([*flags,"-###"],tmp,env,"Clang native target plan");raw=dry.stdout+dry.stderr;plan=dry_plan(raw,clang,lld)
        print("CLANG_DRY_PLAN",raw.decode("utf-8","strict").replace(str(tmp),"<isolated>"),flush=True)
        need(hashfile(lld)==tools["lld_sha256"],"lld-link changed during dry preflight")
        checked(flags,tmp,env,"C ARM64 compile/link")
        pe=product_env(env);ch=hashfile(ce);pure(inspect(ce),ch);imports=direct_imports(ce)
        cr,co,cer=run_observed(ce,[],tmp,pe,ARM,ARM,timeout=10)
        cproof=accept_case(cr,ch,co,cer,b"",b"")
        tools["dry_plan"]={k:plan[k] for k in ("cc1_triple","linker_machine","actual_dry_plan_sha256","commands")}
        STATUS["stage"]="official-x64-seed";save_status()
        rt=tmp/"official";stage_info=stage(archive,rt,"0.0.28")
        need(stage_info["archive_sha256"]==ARCHIVE_SHA and stage_info["proof_files_restored"]==22,"wrong staged archive proof count")
        std=rt/"share/blood/std-store";env["BLOOD_STD_STORE"]=str(std);store_snapshot(std)
        seed=rt/"bin/blood.exe";need(hashfile(seed)==COMPILER_SHA and inspect(seed)["machine"]==X64,"wrong seed bytes")
        sr,so,se=run_observed(seed,["--version"],tmp,env,ARM,X64,timeout=10);seed_arch=admit_seed(sr,so,se,COMPILER_SHA)
        STATUS["stage"]="vm-gates";save_status()
        pkg=tmp/"source";pkg.mkdir()
        for n,h in SRC.items():
            b=(ROOT/SOURCE_DIR/n).read_bytes();need(sha(b)==h,"source changed during staging");(pkg/n).write_bytes(b)
        need({p.name for p in pkg.iterdir()}==set(SRC) and all(p.is_file() and not p.is_symlink() for p in pkg.iterdir()),"staged source membership differs")
        gates=[]
        for argv in (["check","--offline"],["--frozen","check","--offline"],["--frozen","test","--engine","vm","--offline"]):
            p=checked([seed,*argv],pkg,env," ".join(argv),timeout=240)
            summary=(p.stdout+p.stderr).decode("utf-8","strict").strip()
            print("COMPILER_GATE_OBSERVED",summary.replace(str(tmp),"<isolated>")[:4000],flush=True)
            if "test" in argv:
                need(summary=="ok listed=0 picked=7 executed=7 passed=7 failed=0 skipped=0 refused=0","unexpected complete VM summary")
            else:need(summary=="ok: check","unexpected check summary")
            gates.append({"args":argv,"summary":summary,"summary_sha256":sha(summary.encode("utf-8")),"exit_code":p.returncode})
        STATUS["stage"]="arm64-link";save_status()
        exe=tmp/PRODUCT
        checked([seed,"--frozen","build","--release","--target",TARGET,"--emit","exe","--offline","-o",exe],pkg,env,"native target build",timeout=300)
        product=pin_product(exe);eh=sha(product);image=inspect(exe);pure(image,eh);deps=direct_imports(exe)
        STATUS["stage"]="native-102-cases";save_status()
        observed=fixture_run(exe,eh,case_list,tmp,pe,run_observed,inspect)
        proof_identity(observed,eh,case_list)
        for n,h in SRC.items():need(hashfile(pkg/n)==h,"staged source was modified")
        identity();store_snapshot(std)
        need(archive.stat().st_size==ARCHIVE_SIZE and hashfile(archive)==ARCHIVE_SHA,"archive changed during proof")
        need(hashfile(seed)==COMPILER_SHA and hashfile(clang)==tools["clang_sha256"] and hashfile(lld)==tools["lld_sha256"],"tool bytes changed")
        for n,h in NOTICES.items():need(hashfile(rt/n)==h,"compiler notice changed")
        receipt={"scope":"standalone original punctuation CLI only; x64 emulated compiler seed; no game, payload, installer, native compiler or full-app claim",
                 "head":git("rev-parse","HEAD"),"base":BASE,"base_tree":BASE_TREE,"component_base":COMPONENT_BASE,"component_tree":COMPONENT_TREE,"previous_native_proof_run":PREVIOUS_NATIVE_RUN,"run_id":os.environ["GITHUB_RUN_ID"],"target":TARGET,
                 "source_sha256":SRC,"helpers_sha256":HELPERS,"project_license_sha256":LICENSE_SHA,"toolchain":tools,
                 "controller":{"actual_host_machine":pre["host_machine"],"actual_process_machine":pre["reported_process_machine"],"image_sha256":inspect(pre["image_path"])["sha256"]},
                 "official_archive_sha256":ARCHIVE_SHA,"seed_sha256":COMPILER_SHA,"seed_banner":COMPILER_BANNER,"seed_architecture":seed_arch,
                 "store":STORE_EXPECTED,"vm_suites_passed":7,"compiler_gates":gates,
                 "native_C_canary":cproof,"native_C_imports":imports,"product_pe":image,"product_imports":deps,
                 "fixture_corpus_sha256":FIXTURE_AGGREGATE,"native_process_proof":observed,"actual_native_arm64_execution_verified_for_component":True,
                 "package_built":True,"extracted_replay_receipt_separate":True,"native_compiler":False,"full_app":False,"game_data_read":False}
        STATUS["stage"]="package-original-102-and-extracted-replay";save_status()
        packet=tmp/PACKAGE
        members=package_members(product,receipt,ROOT/"LICENSE",rt)
        write_package(packet,members)
        extracted=tmp/"extracted package Ñ 車";extracted.mkdir()
        replay=extract_package(packet,extracted,members)
        need(pin_product(replay)==product,"extracted product differs from previous exact native image")
        im2=inspect(replay);pure(im2,eh);need(im2==image and direct_imports(replay)==deps,"extracted product architecture/imports differ")
        second=fixture_run(replay,eh,case_list,extracted,pe,run_observed,inspect)
        require_replay(observed,second,eh,case_list)
        # Re-read full archive after all actual processes; original and extracted product
        # must still be the exact prior green native product, including every notice.
        verify_package(packet,members);verify_extracted(extracted,members)
        need(pin_product(exe)==pin_product(replay)==product,"original/extracted product bytes changed")
        for n,h in SRC.items():need(hashfile(pkg/n)==h,"staged source changed after extracted replay")
        identity();store_snapshot(std)
        need(archive.stat().st_size==ARCHIVE_SIZE and hashfile(archive)==ARCHIVE_SHA and hashfile(seed)==COMPILER_SHA and hashfile(clang)==tools["clang_sha256"] and hashfile(lld)==tools["lld_sha256"],"pinned archive/tool bytes changed after replay")
        need(hashfile(ROOT/"LICENSE")==LICENSE_SHA and all(hashfile(rt/n)==h for n,h in NOTICES.items()),"project license or official notices changed after replay")
        result={"scope":receipt["scope"],"head":receipt["head"],"base":BASE,"base_tree":BASE_TREE,"component_base":COMPONENT_BASE,"component_tree":COMPONENT_TREE,"run_id":receipt["run_id"],"target":TARGET,
                "archive":packet.name,"archive_bytes":packet.stat().st_size,"archive_sha256":hashfile(packet),"product_bytes":len(product),"product_sha256":eh,"product_pe":im2,"product_imports":deps,
                "member_sha256":{n:sha(b) for n,b in sorted(members.items())},"first_proof_sha256":sha(members["VERIFICATION.json"]),"actual_native_processes_before":102,"actual_native_processes_after_extract":102,"native_process_proof_extracted":second,
                "vm_suites_passed":7,"source_sha256":SRC,"project_license_sha256":LICENSE_SHA,"official_archive_sha256":ARCHIVE_SHA,"seed_sha256":COMPILER_SHA,"seed_architecture":seed_arch,"store":STORE_EXPECTED,
                "previous_native_proof_run":PREVIOUS_NATIVE_RUN,"actual_final_extraction_verified":True,"native_arm64_execution_verified_for_component":True,"native_compiler":False,"full_app":False,"game_data_read":False}
        pending=tmp/"finished-package";pending.mkdir();shutil.copy2(packet,pending/PACKAGE)
        with (pending/"PACKAGED-RECEIPT.json").open("xb") as f:f.write(canonical(result))
        need(hashfile(pending/PACKAGE)==result["archive_sha256"],"staged deliverable archive bytes changed")
        verify_package(pending/PACKAGE,members)
        os.replace(pending,final)
        STATUS.update(stage="complete",native_arm64_execution_verified_for_component=True,actual_processes=204,actual_final_extraction_verified=True,product_sha256=eh,archive_sha256=result["archive_sha256"],raw_output_aggregate=RAW_AGGREGATE);save_status()
        print("QUALIFIED_NATIVE_ARM64_HXH_PACKAGE",json.dumps({k:STATUS[k] for k in ("actual_processes","product_sha256","archive_sha256","raw_output_aggregate","actual_final_extraction_verified")},sort_keys=True),flush=True)

STATUS={"stage":"entry","native_arm64_execution_verified_for_component":False}
def save_status():
    if sys.platform=="win32" and "RUNNER_TEMP" in os.environ:
        (Path(os.environ["RUNNER_TEMP"])/"native-arm64-hxh-package-diagnostic.json").write_bytes(canonical(STATUS))
def main():
    p=argparse.ArgumentParser();p.add_argument("--archive",required=True,type=Path);a=p.parse_args()
    try:actual_main(a.archive.resolve(strict=True))
    except Exception as e:
        msg=str(e)
        for k in ("RUNNER_TEMP","GITHUB_WORKSPACE","USERPROFILE"):
            if os.environ.get(k):msg=msg.replace(os.environ[k],"<isolated>")
        STATUS.update(native_arm64_execution_verified_for_component=False,actual_final_extraction_verified=False,error_type=type(e).__name__,error=msg[:1600])
        save_status();raise
if __name__=="__main__":main()
