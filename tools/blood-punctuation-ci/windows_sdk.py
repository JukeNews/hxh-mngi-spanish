import os,subprocess,re,sys,struct,shutil
from pathlib import Path
from pe_probe import query_process,X64,inspect,classify
from win_observe import run_observed
LIBS=("kernel32.lib","synchronization.lib","bcrypt.lib","ws2_32.lib","legacy_stdio_definitions.lib","msvcrt.lib","ucrt.lib","vcruntime.lib")

def need(value,message):
 if not value:raise RuntimeError(message)
def native_x64():
 need(os.name=="nt" and struct.calcsize("P")==8,"actual native Windows x64 runner required; no emulation")
 p=query_process()
 need(p["host_machine"]==X64 and p["reported_process_machine"]==0,"real Windows native x64 process required")
 caller=inspect(p["image_path"])
 classify(p["host_machine"],p["reported_process_machine"],caller,expected_machine=X64,expected_role="exe")
 return {"host_machine":p["host_machine"],"process_machine":p["reported_process_machine"],"caller":caller}
def run(args,work,env,timeout=180):
 p=subprocess.run([str(x) for x in args],cwd=work,env=env,capture_output=True,text=True,errors="replace",timeout=timeout)
 if p.returncode:
  msg=(p.stdout+p.stderr).replace(str(work),"<source>")
  for key in ("TEMP","TMP","LOCALAPPDATA","USERPROFILE","BLOOD_STD_STORE"):
   if env.get(key):msg=msg.replace(env[key],"<isolated>")
  lines=[s for s in msg.splitlines() if re.search(r"(error:|failed|refused|missing|not supported)",s,re.I)]
  raise RuntimeError("isolated command failed (exit %d): %s"%(p.returncode," | ".join(lines[-5:])[:1600]))
 return p.stdout+p.stderr
def observed(exe,args,work,env,timeout=180):
 proof,out,err=run_observed(exe,args,work,env,X64,X64,timeout)
 need(proof["rc"]==0 and proof["actual_image_matches"] and proof["process_executed"] and proof["architecture"]["route"]=="windows-x64-native-host","observed actual child execution failed or was not native x64")
 need(not err,"unexpected native child stderr")
 decoded=out.decode("utf-8",errors="strict")
 normalized=decoded.removesuffix("\r\n") if decoded.endswith("\r\n") else decoded.removesuffix("\n")
 return normalized,proof
def isolated_sdk_env(env):
 # Only Windows toolchain environment names; discard runner credentials and
 # unrelated app, proxy, network, package-manager and CI variables.
 names={"PATH","LIB","LIBPATH","INCLUDE","COMSPEC","SYSTEMROOT","WINDIR","SYSTEMDRIVE","PATHEXT",
        "PROGRAMFILES","PROGRAMFILES(X86)","PROGRAMW6432","PROCESSOR_ARCHITECTURE","NUMBER_OF_PROCESSORS",
        "OS","LOCALE","USERPROFILE","HOMEDRIVE","HOMEPATH","HOME","APPDATA","LOCALAPPDATA","TEMP","TMP",
        "WINDOWSLIBPATH","PLATFORM","PREFERREDTOOLARCHITECTURE"}
 prefixes=("WINDOWSSDK","UCRT","UNIVERSALCRT","VCTOOLS","VCINSTALL","VSCMD_","VSINSTALL","VISUALSTUDIO",
           "EXTENSIONSDK","NETFXSDK","FRAMEWORK")
 return {k.upper():v for k,v in env.items() if k.upper() in names or k.upper().startswith(prefixes)}
def msvc_environment(work):
 # The actual Windows runner, not an assumed environment variable, selects
 # installed x64 MSVC desktop workload and SDK. No install or global PATH edit.
 vswhere=Path(os.environ.get("ProgramFiles(x86)",r"C:\Program Files (x86)"))/"Microsoft Visual Studio/Installer/vswhere.exe"
 need(vswhere.is_file(),"Visual Studio Installer vswhere unavailable")
 p=subprocess.run([str(vswhere),"-latest","-products","*","-requires","Microsoft.VisualStudio.Component.VC.Tools.x86.x64","-property","installationPath"],capture_output=True,text=True,check=True,timeout=20)
 root=p.stdout.strip()
 need(bool(root) and "\n" not in root,"x64 C++ workload not uniquely found")
 dev=Path(root)/"Common7/Tools/VsDevCmd.bat"
 need(dev.is_file(),"VsDevCmd not found")
 cmd=Path(os.environ.get("SystemRoot",r"C:\Windows"))/"System32/cmd.exe"
 need(cmd.is_file(),"Windows command interpreter missing")
 # Pass a literal Windows command line, not C-runtime argv quoting: cmd parses
 # the contents after /c itself, including the quoted space-bearing batch path.
 command=f'"{cmd}" /d /u /c call "{dev}" -arch=x64 -host_arch=x64 >nul && set'
 p=subprocess.run(command,executable=str(cmd),cwd=work,capture_output=True,timeout=60,check=True)
 env={}
 for line in p.stdout.decode("utf-16-le").splitlines():
  k,sep,v=line.partition("=")
  if sep and k:env[k.upper()]=v
 env=isolated_sdk_env(env)
 need(env.get("VSCMD_ARG_TGT_ARCH","").lower()=="x64","MSVC target is not x64")
 path=env.get("PATH","")
 cc=shutil.which("clang.exe",path=path)
 lld=shutil.which("lld-link.exe",path=path)
 need(cc and lld,"Clang and lld-link required (official Windows guide)")
 version=run([cc,"--version"],work,env).splitlines()[0]
 major=re.search(r"clang version\s+(\d+)",version,re.I)
 need(major and int(major[1])>=16,"Clang 16+ required")
 dirs=[Path(x) for x in env.get("LIB","").split(os.pathsep) if x]
 missing=[name for name in LIBS if not any((d/name).is_file() for d in dirs)]
 need(not missing,"missing Windows SDK/UCRT link libraries: "+", ".join(missing))
 env["BLOOD_CC"]=cc
 return env,version
