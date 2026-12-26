"""Read-only CI candidate and duplicate-run admission; original API pages retained.

Admitted triggers (github-hosted runners only, first attempt only):
  * push to refs/heads/main;
  * workflow_dispatch on refs/heads/main;
  * pull_request from a branch of this repository (never a fork), on its merge ref.
Every run of this workflow for a candidate is a one-shot: a second run of the same
workflow on the same candidate is refused, so a new result needs a reviewed successor
commit.

Other workflows on the same commit: a completed run never blocks (unchanged). An ACTIVE
run blocks unless it is one of CO_TRIGGERED, started by the same push or pull_request
event as this run. Those workflows fire on every push to main and every PR into main, so
they are always active beside this one there. None of them can reach this workflow's
inputs: every job here runs on a fresh GitHub-hosted VM; no job uses actions/cache or any
other cache; artifacts are read only from this run (download-artifact without run-id),
named with this run's id and attempt, and another run cannot upload into this run; the
pinned inputs are fetched and hash-checked by prepare_ubuntu_execution.py. Any other
active run (an unknown workflow, a dispatch, a dynamic workflow) is still refused, and
every other run seen is recorded in request.json with its path, event and status.
"""
import json, os, re, subprocess, urllib.request
from pathlib import Path

REPO='Apdelrahman1911/mobile-release-kit'
MAIN='refs/heads/main'
WORKFLOW='.github/workflows/desktop-linux-installer-candidate.yml'
SOURCE=Path(__file__).resolve().parents[2]
# Workflows whose own push/pull_request triggers also fire for main and PRs into main.
CO_TRIGGERED=frozenset('.github/workflows/'+name for name in (
 'ci.yml','desktop-ci.yml','desktop-github-connection-tls.yml','desktop-macos-native-compatibility.yml','github-device-flow-tests.yml',
 'linux-multi-distro-qualification.yml','macos-compat-15-intel.yml','macos-installed-acceptance.yml',
 'microsoft-store-msix-check.yml','perf-benchmark.yml','release-attestation-verify.yml',
 'rust-security-audit.yml','windows-production-qualification.yml','windows-security-and-ui-checks.yml'))

def source_identity(commit,tree):
 for expression,expected in [('HEAD',commit),('HEAD^{tree}',tree)]:
  actual=subprocess.check_output(['/usr/bin/git','--git-dir='+str(SOURCE/'.git'),'--work-tree='+str(SOURCE),'rev-parse',expression],timeout=30).decode().strip()
  assert actual==expected,'Checked out source differs from the exact run'

def trigger(commit,event_name,ref,event):
 """Return the head SHA the Actions API lists this run under, or refuse the trigger."""
 if event_name=='push':
  assert ref==MAIN,'push admission is limited to main'
  assert event['after']==commit and event['ref']==ref and not event['deleted'] and not event['forced']
  return commit
 if event_name=='workflow_dispatch':
  assert ref==MAIN,'workflow_dispatch admission is limited to main'
  assert event['ref']==ref
  return commit
 if event_name=='pull_request':
  pr=event['pull_request']
  assert re.fullmatch(r'refs/pull/[1-9][0-9]{0,8}/merge',ref) and ref==f'refs/pull/{pr["number"]}/merge'
  assert pr['head']['repo']['full_name']==REPO and pr['base']['repo']['full_name']==REPO,'fork pull requests are refused'
  assert pr['base']['ref']=='main'
  head=pr['head']['sha'];assert re.fullmatch('[0-9a-f]{40}',head)
  return head
 raise AssertionError('Unadmitted trigger: '+event_name)

def check(output,commit,tree):
 assert re.fullmatch('[0-9a-f]{40}',commit) and re.fullmatch('[0-9a-f]{40}',tree)
 event_name,ref=os.environ['GITHUB_EVENT_NAME'],os.environ['GITHUB_REF']
 assert os.environ['GITHUB_REPOSITORY']==REPO and os.environ['RUNNER_ENVIRONMENT']=='github-hosted'
 assert os.environ['GITHUB_WORKFLOW_REF']==REPO+'/'+WORKFLOW+'@'+ref
 assert os.environ['GITHUB_SHA']==commit and os.environ['GITHUB_RUN_ATTEMPT']=='1'
 assert os.environ['GITHUB_WORKFLOW_SHA']==commit
 event=json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes())
 listed=trigger(commit,event_name,ref,event)
 source_identity(commit,tree)
 output.mkdir(mode=0o700)
 current=int(os.environ['GITHUB_RUN_ID']);seen=set();others=[]
 for page in range(1,11):
  url=f'https://api.github.com/repos/{REPO}/actions/runs?head_sha={listed}&per_page=100&page={page}'
  req=urllib.request.Request(url,headers={'Authorization':'Bearer '+os.environ['GH_TOKEN'],'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'})
  with urllib.request.urlopen(req,timeout=30) as f:raw=f.read((8<<20)+1)
  assert len(raw)<=8<<20,'API response limit'
  (output/f'runs-{page}.json').write_bytes(raw);data=json.loads(raw)
  assert data['total_count']<=1000,'Run pagination cannot prove completeness'
  for run in data['workflow_runs']:
   assert run['head_sha']==listed and run['id'] not in seen
   seen.add(run['id'])
   if run['id']==current:
    assert run['path']==WORKFLOW and run['event']==event_name and run['run_attempt']==1
   elif run['path']==WORKFLOW:
    raise AssertionError('Candidate already executed; allocate a reviewed successor commit')
   else:
    others.append(dict(id=run['id'],path=run['path'],event=run['event'],status=run['status']))
    if run['status']!='completed':
     assert event_name in ('push','pull_request') and run['event']==event_name and run['path'] in CO_TRIGGERED,\
      'Another active run binds this candidate: '+run['path']+' ('+run['event']+')'
  if len(data['workflow_runs'])<100:break
 else:raise RuntimeError('Run pagination limit')
 assert current in seen,'Original current run not observed'
 (output/'request.json').write_text(json.dumps(dict(commit=commit,tree=tree,listedHeadSha=listed,run=current,attempt=1,
                                                   event=event_name,ref=ref,otherWorkflowRuns=others,publication=False),indent=2))
if __name__=='__main__':
 import sys
 check(Path(sys.argv[1]),sys.argv[2],sys.argv[3])
