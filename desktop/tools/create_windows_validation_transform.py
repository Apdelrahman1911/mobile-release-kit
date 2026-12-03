"""Verify compiled Windows MSI properties and LaunchCondition table (#31).
Read-only verification against the bound package metadata; never mutates the MSI
or generates a validation transform.
"""
import argparse
import ctypes as c
from ctypes import wintypes as w
import hashlib
import json
import os
from pathlib import Path
import shutil

import prepare_windows_msi as prep


def verify_product_properties(properties, binding):
    ids = prep.identity(binding)
    expected = {
        "ProductName": "Mobile Release Kit",
        "Manufacturer": "Mobile Release Kit",
        "ProductVersion": prep.version(binding["version"]),
        "UpgradeCode": "{" + ids["upgradeCode"] + "}",
        "ProductCode": "{" + ids["productCode"] + "}",
        "ALLUSERS": "1",
    }
    for key, value in expected.items():
        prep.need(properties.get(key) == value, "compiled MSI property differs: " + key)


def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--msi',type=Path,required=True);p.add_argument('--verify-only',action='store_true',default=True);a=p.parse_args()
 if os.name!='nt' or os.environ.get('GITHUB_ACTIONS')!='true':raise RuntimeError('disposable Windows CI only')
 original=a.msi.resolve()
 digest=lambda path:hashlib.sha256(path.read_bytes()).hexdigest()
 before=digest(original)
 m=c.WinDLL('msi',use_last_error=True)
 signatures={'MsiOpenDatabaseW':([w.LPCWSTR,c.c_void_p,c.POINTER(w.UINT)],w.UINT),
 'MsiRecordGetStringW':([w.UINT,w.UINT,w.LPWSTR,c.POINTER(w.DWORD)],w.UINT),'MsiCloseHandle':([w.UINT],w.UINT),'MsiDatabaseOpenViewW':([w.UINT,w.LPCWSTR,c.POINTER(w.UINT)],w.UINT),
 'MsiViewClose':([w.UINT],w.UINT),'MsiViewExecute':([w.UINT,w.UINT],w.UINT),'MsiViewFetch':([w.UINT,c.POINTER(w.UINT)],w.UINT)}
 for name,(args,result) in signatures.items():getattr(m,name).argtypes=args;getattr(m,name).restype=result
 handles=[]
 def check(code):
  if code:raise RuntimeError('Windows Installer API refused: '+str(code))
 def database(path,mode):
  h=w.UINT();check(m.MsiOpenDatabaseW(str(path),c.c_void_p(mode),c.byref(h)));handles.append(h.value);return h.value
 def view(db,sql):
  h=w.UINT();check(m.MsiDatabaseOpenViewW(db,sql,c.byref(h)));handles.append(h.value);check(m.MsiViewExecute(h,0));return h.value
 try:
  reference=database(original,0)
  binding = prep.decode(prep.read(original.parent / "binding.json", 256 * 1024))
  props = view(reference, "SELECT `Property`, `Value` FROM `Property`")
  properties = {}
  while True:
   row = w.UINT()
   status = m.MsiViewFetch(props, c.byref(row))
   if status == 259: break
   check(status)
   try:
    fields = []
    for index in (1, 2):
     buffer = c.create_unicode_buffer(65536)
     length = w.DWORD(len(buffer))
     check(m.MsiRecordGetStringW(row, index, buffer, c.byref(length)))
     fields.append(buffer.value)
    properties[fields[0]] = fields[1]
   finally:
    m.MsiCloseHandle(row)
  check(m.MsiViewClose(props))
  verify_product_properties(properties, binding)
  v=view(reference,"SELECT `Condition`, `Description` FROM `LaunchCondition`")
  launch_conditions=[]
  while True:
   row=w.UINT()
   status=m.MsiViewFetch(v,c.byref(row))
   if status==259: break
   check(status)
   try:
    fields=[]
    for index in (1,2):
     buffer=c.create_unicode_buffer(4096);length=w.DWORD(len(buffer))
     check(m.MsiRecordGetStringW(row,index,buffer,c.byref(length)))
     fields.append(buffer.value)
    launch_conditions.append({'condition':fields[0],'description':fields[1]})
   finally:
    m.MsiCloseHandle(row)
  check(m.MsiViewClose(v))
  prep.need(all(item['condition']!='0' and not item['description'].startswith('NONSHIPPING:') for item in launch_conditions),'blocking NONSHIPPING LaunchCondition remains in MSI')
  prep.need(any(item['condition']=='VersionNT64' for item in launch_conditions),'expected VersionNT64 prerequisite missing from MSI')
 finally:
  for h in reversed(handles):m.MsiCloseHandle(h)
 if digest(original)!=before:raise RuntimeError('original MSI changed')
 original.with_suffix('.properties.json').write_text(json.dumps({'schema':1,'msiFilename':original.name,'msiSha256':before,
   'launchConditions':launch_conditions,'launchCondition0Removed':True,'transformRequired':False,'signatureVerified':False},indent=2)+'\n')
if __name__=='__main__':main()
