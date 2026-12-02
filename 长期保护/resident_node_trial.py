"""Run an unregistered login-user resolver for one independently reversible trial."""
from contextlib import closing
import importlib.util
import os
from pathlib import Path
import re
import secrets
import select
import signal
import subprocess
import sys
import time


HERE=Path(__file__).resolve().parent
def launch(token, port):
    spec=importlib.util.spec_from_file_location('resident_node_launch',HERE/'resident_node_launch.py')
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.NodeLaunch(token,port)


def read_line(stream, seconds):
    if not select.select([stream],[],[],max(0,seconds))[0]:
        return b''
    return stream.readline(256)


def worker(token,port):
    if os.geteuid()==0:
        return 2
    job=launch(token,port)
    # EOF on the private input pipe also works when Codex or Terminal is killed.
    def stop(*_):
        raise KeyboardInterrupt()
    for sig in (signal.SIGHUP,signal.SIGTERM,signal.SIGINT):
        signal.signal(sig,stop)
    finish=time.monotonic()+440
    opened=False
    try:
        print('ARMED',flush=True)
        if read_line(sys.stdin.buffer,120)!=b'STAGE\n':
            return 0
        opened=True
        job.stage()
        seed=job.seed()
        job.start()
        job.wait_for_fresh_proof(seed['generation'])
        job.ready()
        print('ACTIVE',flush=True)
        command=read_line(sys.stdin.buffer,finish-time.monotonic())
        if command!=b'FINISH\n':
            # Give the separate profile watchdog and the privileged VPN rollback
            # time to reinstate the original configuration on controller death.
            time.sleep(35)
    except RuntimeError as exc:
        tag=str(exc)
        print('ERROR '+(tag if re.fullmatch('[a-z0-9-]{1,90}',tag) else 'local-service-error'),flush=True)
        return 2
    finally:
        if opened:
            job.cleanup()
        print('CLEANED',flush=True)
    return 0


def count_delta(before,after):
    if (not before or before.get('instance')!=after.get('instance') or before['pid']!=after.get('pid')
            or not after.get('ready') or after['remaining_s']<=0):
        raise RuntimeError('本机解析服务进程或可用地址发生变化。')
    keys=('udp_a_answer','tcp_a_answer','udp_aaaa_nodata','tcp_aaaa_nodata')
    diff={k:after['counters'].get(k,0)-before['counters'].get(k,0) for k in keys}
    if any(type(n) is not int or n<0 for n in diff.values()):
        raise RuntimeError('本机解析服务计数无法核对。')
    return diff


class TrialService:
    def __init__(self):
        self.token=secrets.token_hex(16)
        self.port=49152+secrets.randbelow(16384)
        self.job=launch(self.token,self.port)
        self.proc=None
        self.before=None

    def __enter__(self):
        self.proc=subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),
                                   '--worker',self.token,str(self.port)],stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0,start_new_session=True)
        if read_line(self.proc.stdout,8)!=b'ARMED\n':
            self.__exit__(None,None,None)
            raise RuntimeError('本机解析服务的独立撤回程序未就绪。')
        return self

    def stage(self):
        self.proc.stdin.write(b'STAGE\n')
        response=read_line(self.proc.stdout,155)
        if response!=b'ACTIVE\n':
            tag=response.decode('ascii',errors='ignore').strip()
            raise RuntimeError('本机节点解析服务准备检查失败 '+(tag if re.fullmatch('ERROR [a-z0-9-]{1,90}',tag) else 'worker-unavailable'))
        self.job.ready()

    def mark_fault(self):
        self.before=self.job.ready()

    def remaining(self):
        return self.job.ready()['remaining_s']

    def snapshot(self):
        if self.before is None:
            return {'counts':{},'fault_started':False}
        after=self.job.ready()
        diff=count_delta(self.before,after)
        return {'counts':{'before':{},'fault':diff},'expired':False,'remaining_s':after['remaining_s'],
                'same_service_instance':True,'fault_started':True}

    def __exit__(self,*_):
        if self.proc is None:
            return
        proc,self.proc=self.proc,None
        with closing(proc.stdout):
            try:
                with closing(proc.stdin):
                    if proc.poll() is None:
                        proc.stdin.write(b'FINISH\n')
            except BrokenPipeError:
                pass
            rc=proc.wait(timeout=100)
            cleaned=b'CLEANED' in proc.stdout.read(512).splitlines()
            if not cleaned or (rc!=0 and not (_ and _[0] is not None)):
                raise RuntimeError('独立程序未确认本轮节点服务清理。')


if __name__=='__main__' and len(sys.argv)==4 and sys.argv[1]=='--worker':
    sys.exit(worker(sys.argv[2],int(sys.argv[3])))
