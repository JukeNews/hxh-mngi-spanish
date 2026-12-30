"""Private review candidate: isolated Blood 0.0.28 Windows ARM64 punctuation CLI proof.
No downloads by this script, no game/translation payload, never a native compiler claim.
Future workflow execution requires separate authorization; this source is not proof.
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, shutil, stat, struct, subprocess, sys, tempfile, types
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
BASE="361b723cec38e8f44bf201607fff2cff439bb9e3"
BASE_TREE="b9bc5458665c39360a1be4235cc216596e2fe188"
BRANCH="verify/hxh-native-arm64-028-r2"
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
    need(set(git("diff","--name-only",BASE,"HEAD").splitlines())==paths and set(git("diff","--diff-filter=A","--name-only",BASE,"HEAD").splitlines())==paths,"proof branch contains unexpected or non-addition changes")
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

def actual_main(archive):
    temp=sys_preflight();identity()
    h=sealed_helpers();inspect=h["pe_probe"].inspect;query_process=h["pe_probe"].query_process
    run_observed=h["win_observe"].run_observed;stage=h["stage_archive"].stage;tuples=h["gate"].tuples
    pre=query_process();need(native_int(pre["host_machine"],ARM),"actual controller host is not ARM64")
    case_list=tuples();fixture_identity(case_list)
    clang,lld=sdk_tools()
    need(archive.is_file() and not archive.is_symlink() and archive.stat().st_size==ARCHIVE_SIZE and hashfile(archive)==ARCHIVE_SHA,"missing exact official compiler archive")
    final=temp/"native-arm64-hxh-qualified";need(not final.exists(),"output already exists")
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
        exe=tmp/"hxh_text-windows-arm64.exe"
        checked([seed,"--frozen","build","--release","--target",TARGET,"--emit","exe","--offline","-o",exe],pkg,env,"native target build",timeout=300)
        eh=hashfile(exe);image=inspect(exe);pure(image,eh);deps=direct_imports(exe)
        STATUS["stage"]="native-102-cases";save_status()
        observed=fixture_run(exe,eh,case_list,tmp,pe,run_observed,inspect)
        for n,h in SRC.items():need(hashfile(pkg/n)==h,"staged source was modified")
        identity();store_snapshot(std)
        need(archive.stat().st_size==ARCHIVE_SIZE and hashfile(archive)==ARCHIVE_SHA,"archive changed during proof")
        need(hashfile(seed)==COMPILER_SHA and hashfile(clang)==tools["clang_sha256"] and hashfile(lld)==tools["lld_sha256"],"tool bytes changed")
        for n,h in NOTICES.items():need(hashfile(rt/n)==h,"compiler notice changed")
        receipt={"scope":"standalone original punctuation CLI only; x64 emulated compiler seed; no game, payload, installer, native compiler or full-app claim",
                 "head":git("rev-parse","HEAD"),"base":BASE,"base_tree":BASE_TREE,"run_id":os.environ["GITHUB_RUN_ID"],"target":TARGET,
                 "source_sha256":SRC,"helpers_sha256":HELPERS,"project_license_sha256":LICENSE_SHA,"toolchain":tools,
                 "controller":{"actual_host_machine":pre["host_machine"],"actual_process_machine":pre["reported_process_machine"],"image_sha256":inspect(pre["image_path"])["sha256"]},
                 "official_archive_sha256":ARCHIVE_SHA,"seed_sha256":COMPILER_SHA,"seed_banner":COMPILER_BANNER,"seed_architecture":seed_arch,
                 "store":STORE_EXPECTED,"vm_suites_passed":7,"compiler_gates":gates,
                 "native_C_canary":cproof,"native_C_imports":imports,"product_pe":image,"product_imports":deps,
                 "fixture_corpus_sha256":FIXTURE_AGGREGATE,"native_process_proof":observed,"actual_native_arm64_execution_verified_for_component":True,
                 "package_built":False,"native_compiler":False,"full_app":False,"game_data_read":False}
        final.mkdir();(final/"proof-receipt.json").write_bytes(canonical(receipt))
        STATUS.update(stage="complete",native_arm64_execution_verified_for_component=True,actual_processes=102,product_sha256=eh,raw_output_aggregate=RAW_AGGREGATE);save_status()
        print("QUALIFIED_NATIVE_ARM64_HXH_CLI",json.dumps({k:STATUS[k] for k in ("actual_processes","product_sha256","raw_output_aggregate")},sort_keys=True),flush=True)

STATUS={"stage":"entry","native_arm64_execution_verified_for_component":False}
def save_status():
    if sys.platform=="win32" and "RUNNER_TEMP" in os.environ:
        (Path(os.environ["RUNNER_TEMP"])/"native-arm64-hxh-diagnostic.json").write_bytes(canonical(STATUS))
def main():
    p=argparse.ArgumentParser();p.add_argument("--archive",required=True,type=Path);a=p.parse_args()
    try:actual_main(a.archive.resolve(strict=True))
    except Exception as e:
        msg=str(e)
        for k in ("RUNNER_TEMP","GITHUB_WORKSPACE","USERPROFILE"):
            if os.environ.get(k):msg=msg.replace(os.environ[k],"<isolated>")
        STATUS.update(native_arm64_execution_verified_for_component=False,error_type=type(e).__name__,error=msg[:1600])
        save_status();raise
if __name__=="__main__":main()
