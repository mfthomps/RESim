#!/usr/bin/env python3
'''
Executable python script to run multiple parallel instances of RESim/AFL on a single computer.
The design uses the AFL master/slave options and synch directories.

The script is intended to be run from a RESim workspace directory within which multiple copies
of the workspace were created using the clonewd.sh script.

Each AFL/RESim pair is given a unique port number over which to communicate.

'''
import os
import stat
import sys
import json
import pickle
import subprocess
import argparse
import shlex
import time
import glob
import threading
import shutil
import select
import aflPath
import resimUtils
''' when remaining system ram gets below this percentage, kill and restart simics '''
MIN_RAM=10
def ioHandler(read_array, stop, lgr):
    log = '/tmp/resim.log'
    with open(log, 'wb') as fh:
        while(True):
            if stop():
                print('ioHandler sees stop, return.')
                lgr.debug('ioHandler sees stop, return.')
                fh.flush()
                return
            try:
                r, w, e = select.select(read_array, [], [], 10) 
            except ValueError:
                print('select error, must be closed.')
                lgr.debug('select error, must be closed.')
                return
            except OSError:
                print('Bad file descriptor, must be closed.')
                lgr.debug('Bad file descriptor, must be closed.')
                return
            for item in r:
                try:
                    data = os.read(item.fileno(), 800)
                except:
                    lgr.debug('read error, must be closed.')
                    return
                if len(data.decode(errors='ignore').strip()) > 0:
                    fh.write(data+b'\n')
                    fh.flush()
                   

def handleClose(resim_procs, read_array, duration, background, fifo_list, lgr):
    stop_threads = False
    io_handler = threading.Thread(target=ioHandler, args=(read_array, lambda: stop_threads, lgr))
    io_handler.start()
    total_time = 0
    sleep_time = 4
    do_restart = False
    if not background:
        if duration is None:
            print('any key to quit')
        else:
            print('any key to quit, or will exit in %d seconds' % duration)
    else:
        print('Running in background.  Use kill-afl.sh to stop it.')
    lgr.debug('runAFL handleClose start while loop')
    while (duration is None or total_time < duration) and not os.path.isfile('/tmp/resimdie.txt'):
        if background:
            time.sleep(sleep_time)
        else:
            i, o, e = select.select( [sys.stdin], [], [], sleep_time )
            if len(i) > 0:
                print('got input key')
                break
        total_time = total_time + sleep_time
        if os.path.isfile('/tmp/resim_restart.txt'):
            do_restart = True
            break
        free = resimUtils.getFree()
        if free < MIN_RAM:
            lgr.debug('found memory only at %d, must be leaking, restart simics' % free)
            do_restart = True
            break
    lgr.debug('out of while loop')
    if not do_restart:
        print('did quit')
        lgr.debug('runAFL handleClose must have gotten quit')
        for fifo in fifo_list:
            try:
                os.write(fifo, bytes('quit\n', 'UTF-8'))
                lgr.debug('handleClose wrote quit to fifo') 
            except:
                lgr.debug('handleClose fifo broken pipe')
    else:
        for fifo in fifo_list:
            try:
                os.write(fifo, bytes('restart\n', 'UTF-8'))
                lgr.debug('handleClose wrote restart to fifo')
            except:
                lgr.debug('handleClose fifo broken pipe')
    for proc in resim_procs:
        proc.wait()
        lgr.debug('proc exited')
    lgr.debug('handleClose set stop_threads')
    stop_threads = True
    for fd in read_array:
        fd.close()
    return do_restart

def doOne(afl_path, afl_seeds, afl_out, size_str,port, afl_name, resim_ini, read_array, resim_path, resim_procs, dict_path, timeout, background, dirty, lgr):

    try:
        os.remove('resim_ctl.fifo')
    except:
        pass
    try:
        os.mkfifo('resim_ctl.fifo')
    except OSError as e:
        lgr.debug('fifo create failed %s' % e)    
        return


    fifo_list = []
    dirty_str = ''
    if dirty:
        dirty_str = '-d'
    afl_cmd = '%s -i %s -o %s %s %s -p %d %s -R %s' % (afl_path, afl_seeds, afl_out, size_str, dirty_str, port, dict_path, afl_name)
    #if dirty:
    #    afl_cmd = afl_cmd+' -d'
    print('afl_cmd %s' % afl_cmd) 
    lgr.debug('afl_cmd %s' % afl_cmd) 
    if not background:
        cmd = 'xterm -geometry 80x25 -e "%s;sleep 10"' % (afl_cmd)
    else:
        cmd = afl_cmd
    afl_ps = subprocess.Popen(shlex.split(cmd), stdin=subprocess.PIPE, stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    print('created afl')
    lgr.debug('created afl')

    cmd = '%s %s -b' % (resim_path, resim_ini)
    os.environ['ONE_DONE_PARAM'] = str(port)
    print('cmd is %s' % cmd)
    resim_ps = subprocess.Popen(shlex.split(cmd), stdin=subprocess.PIPE, stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    resim_procs.append(resim_ps)
    read_array.append(resim_ps.stdout)
    read_array.append(resim_ps.stderr)
    lgr.debug('doOne created resim port %d' % port)
    lgr.debug('doOne open fifo %s' % os.path.abspath('resim_ctl.fifo'))
    fh = os.open('resim_ctl.fifo', os.O_WRONLY)
    lgr.debug('doOne back from open fifo')
    fifo_list.append(fh)
    do_restart = handleClose(resim_procs, read_array, timeout, background, fifo_list, lgr)

    return do_restart
    

def runAFLTilRestart(args, lgr):
    os.environ['AFL_SKIP_CPUFREQ']='True'
    here= os.path.dirname(os.path.realpath(__file__))
    os.environ['ONE_DONE_SCRIPT'] = os.path.join(here, 'onedoneAFL.py')
    resim_dir = os.getenv('RESIM_DIR')
    if resim_dir is None:
        print('missing RESIM_DIR envrionment variable')
        exit(1)
    resim_path = os.path.join(resim_dir, 'simics', 'bin', 'resim')
    hostname = aflPath.getHost()

    do_restart = False 
    here = os.getcwd()
    afl_name = os.path.basename(here)
    try:
        afl_path = os.path.join(os.getenv('AFL_DIR'), 'afl-fuzz')
    except:
        lgr.error('missing AFL_DIR envrionment variable')
        exit(1)
    resim_procs = []
    try:
        afl_data = os.getenv('AFL_DATA')
    except:
        lgr.error('missing AFL_DATA envrionment variable')
        exit(1)

    if not args.ini.endswith('.ini'):
        args.ini = args.ini+'.ini'
    if not os.path.isfile(args.ini):
        lgr.error('Ini file %s not found.' % args.ini)
        exit(1)
    afl_out = os.path.join(afl_data, 'output', afl_name)
    try:
        os.makedirs(afl_out)
    except:
        pass

    meta_content = {}
    prog_path = None
    if args.fname is not None:
        target_cell = None
        if args.target is not None and ':' in args.target:
            target_cell = args.target.split(':')[0]
        if target_cell is not None:
            root_prefix = resimUtils.getIniTargetValue(args.ini, 'RESIM_ROOT_PREFIX', target=target_cell)
        else:
            root_prefix = resimUtils.getIniTargetValue(args.ini, 'RESIM_ROOT_PREFIX')
        full_with_prefix = resimUtils.getFullPath(args.fname, args.ini, lgr=lgr)
        prog_path = full_with_prefix[len(root_prefix)+1:]
        meta_content['fname'] = prog_path
    meta_file = aflPath.getAFLMeta(afl_name)
    args_dict = vars(args)
    meta_content['afl_cmd'] = args_dict
    snap_path = resimUtils.getSnapPathFromIni(args.ini)
    debug_path = os.path.join(snap_path, 'debug_info.pickle')
    if os.path.isfile(debug_path):
        debug_info = pickle.load(open(debug_path, 'rb'))
        if 'comm' in debug_info:
            meta_content['comm'] = debug_info['comm']
        with open(meta_file, 'w') as fh:
            fh.write(json.dumps(meta_content))
    else:
        lgr.debug('runAFL no pickle at %s' % debug_path)
    glist = glob.glob('resim_*/')
    if args.continue_run == True:
        afl_seeds = '-'
        print('aflout is %s' % afl_out)
        doManual(afl_out, glist)    
        #print('remove this')
        #exit(0)
    else:
        afl_seeds = os.path.join(afl_data, 'seeds', afl_name)
        try:
            os.makedirs(afl_seeds)
        except:
            pass
    if args.remote:
        master_slave = '-S'
    else:
        master_slave = '-M'

    #if args.tcp:
    #    os.environ['ONE_DONE_PARAM2']='tcp'
    #else:
    #    os.environ['ONE_DONE_PARAM2']='udp'
    if args.commence_params is not None:
        os.environ['ONE_DONE_PARAM2']=args.commence_params

    if args.dead:
        os.environ['ONE_DONE_PARAM3']='TRUE'

    if args.fname is not None: 
        os.environ['ONE_DONE_PARAM4']=args.fname

    if args.linear:
        os.environ['ONE_DONE_PARAM5']='TRUE'

    if args.target is not None: 
        os.environ['ONE_DONE_PARAM6']=args.target

    if args.targetFD is not None: 
        os.environ['ONE_DONE_PARAM7']=args.targetFD

    if args.count is not None: 
        os.environ['ONE_DONE_PARAM8']=args.count

    if args.max_bytes is not None:
        size_str = '-s %d' % args.max_bytes 
    else:
        size_str = ''

    dict_path = ''
    if args.dictionary is not None:
       dpath = os.path.join(os.path.dirname(afl_path), 'dictionaries', args.dictionary)
       if os.path.isfile(dpath):
           dict_path = '-x %s' % dpath
       else:
           lgr.error('No dictionary at %s' % dpath)
           exit(1)
        
    port = 8700
    read_array = []
    fifo_list = []
    if len(glist) > 0:
        lgr.debug('Parallel, doing %d instances' % len(glist))
        for instance in glist:
            fuzzid = '%s_%s' % (hostname, instance[:-1])
            if not os.path.isdir(instance):
                lgr.debug('No instance at %s, skip' % instance)
                continue
            os.chdir(instance)
            if not args.no_afl:
                dirty_str = ''
                if args.dirty:
                    dirty_str = '-d'
                afl_cmd = '%s -i %s -o %s %s %s %s %s -p %d %s -R %s' % (afl_path, afl_seeds, afl_out, size_str, 
                      master_slave, fuzzid, dirty_str, port, dict_path, afl_name)
                lgr.debug('afl_cmd %s' % afl_cmd) 
                if args.remote or ((args.quiet or args.background) and master_slave == '-S'):
                    afllog = '/tmp/%s.log' % fuzzid 
                    fh = open(afllog, 'w')
                    cmd = '%s &' % (afl_cmd)
                    #afl_ps = subprocess.Popen(shlex.split(cmd), stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,stderr=fh)
                    afl_ps = subprocess.Popen(shlex.split(cmd), stdin=subprocess.PIPE, stdout=fh,stderr=fh)
                elif (args.quiet or args.background) and master_slave == '-M':
                    afllog = '../master-%s.log' % fuzzid 
                    fh = open(afllog, 'w')
                    cmd = '%s &' % (afl_cmd)
                    afl_ps = subprocess.Popen(shlex.split(cmd), stdin=subprocess.PIPE, stdout=fh,stderr=fh)
                else:
                    cmd = 'xterm -geometry 80x25 -e "%s;sleep 10"' % (afl_cmd)
                    afl_ps = subprocess.Popen(shlex.split(cmd), stdin=subprocess.PIPE, stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                lgr.debug('cmd %s' % cmd) 
                lgr.debug('created afl in dir %s' % instance)

            try:
                os.remove('resim_ctl.fifo')
            except:
                pass
            try:
                os.mkfifo('resim_ctl.fifo')
            except OSError as e:
                lgr.debug('fifo create failed %s' % e)    
            resim_ini = args.ini
            cmd = '%s %s -b' % (resim_path, resim_ini)
            os.environ['ONE_DONE_PARAM'] = str(port)
            lgr.debug('cmd is %s' % cmd)
            resim_ps = subprocess.Popen(shlex.split(cmd), stdin=subprocess.PIPE, stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            resim_procs.append(resim_ps)
            read_array.append(resim_ps.stdout)
            read_array.append(resim_ps.stderr)
            if stat.S_ISFIFO(os.stat('resim_ctl.fifo').st_mode):
                lgr.debug('open fifo %s' % os.path.abspath('resim_ctl.fifo'))
                fh = os.open('resim_ctl.fifo', os.O_WRONLY)
                lgr.debug('back from open fifo')
                fifo_list.append(fh)
            else:
                lgr.debug('no fifo found')
            lgr.debug('created resim port %d' % port)
            os.chdir(here)
            master_slave = '-S'
            port = port + 1
        background = args.remote | args.background
        do_restart = handleClose(resim_procs, read_array, args.seconds, background, fifo_list, lgr)
    else:
        lgr.debug('Running single instance')
        background = args.remote | args.background
        do_restart = doOne(afl_path, afl_seeds, afl_out, size_str,port, afl_name, args.ini, read_array, 
                           resim_path, resim_procs, dict_path, args.seconds, background, args.dirty, lgr)
    return do_restart

def doManual(afl_out, glist):
    manual_queue = os.path.join(afl_out, 'manual_queue')
    if os.path.isdir(manual_queue):
        if len(glist) > 0:
            q_mask = os.path.join(afl_out, '*resim_1/queue')
            qlist = glob.glob(q_mask)
            if len(qlist) == 1:
                qdir = qlist[0]
                print('qdir is %s' % qdir)
            else:
                print('Failed to get parallel queue dir for %s ' % qmask)
                exit(1)
        else:
            qdir = os.path.join(aflout, 'queue')
        qlist = os.listdir(qdir)
        # account for . and ..
        next_id = 'id:%06d,sync:manual' % (len(qlist)-1)
        print('next id would be %s' % next_id)
        manual_list = os.listdir(manual_queue)
        for manual_file in manual_list:
            manual_mask = os.path.join(qdir, '*_manual_%s' % manual_file)
            manual_list = glob.glob(manual_mask)
            if len(manual_list) == 0:
                new_queue = '%s_%s' % (next_id, manual_file)
                new_path = os.path.join(qdir, new_queue)
                manual_path = os.path.join(manual_queue, manual_file)
                print('copy from %s to %s' % (manual_path, new_path))
                shutil.copyfile(manual_path, new_path)
            else:
                print('%s already in queue %s' % (manual_file, manual_list[0]))
            

def runAFL(args, lgr):
    while runAFLTilRestart(args, lgr):
        print('restarting resim in 10')
        lgr.debug('restarting resim in 10')
        try:
            os.remove('/tmp/resim_restart.txt')
        except:
            pass
        time.sleep(10)
        args.no_afl = True
    lgr.debug('runAFL out of runAFL loop')

def main():
    lgr = resimUtils.getLogger('runAFL', '/tmp/', level=None)
    parser = argparse.ArgumentParser(prog='runAFL', description='Run AFL.')
    parser.add_argument('ini', action='store', help='The RESim ini file used during the AFL session.')
    parser.add_argument('-c', '--continue_run', action='store_true', help='Do not use seeds, continue previous sessions.')
    #parser.add_argument('-t', '--tcp', action='store_true', help='TCP sessions with potentially multiple packets.')
    parser.add_argument('-l', '--linear', action='store_true', default=False, help='Use LINEAR addressing for coverage breakpoints.')
    parser.add_argument('-d', '--dead', action='store_true', help='Trial run to identify dead blocks, i.e., those being hit by other threads.')
    parser.add_argument('-m', '--max_bytes', action='store', help='Maximum number of bytes for a write, will truncate AFL genereated inputs.')
    parser.add_argument('-x', '--dictionary', action='store', help='path to dictionary relative to AFL_DIR/dictionaries.')
    parser.add_argument('-f', '--fname', action='store', help='Optional name of shared library to fuzz.')
    parser.add_argument('-T', '--target', action='store', help='Optional name of target process, with optional prefix of target cell followed by colon.')
    parser.add_argument('-F', '--targetFD', action='store', help='Optional file descriptor for moving target to selected recv based on count.')
    parser.add_argument('-C', '--count', action='store', help='Used with targetFD to advance to nth read before tracking coverage. Defaults to 1.')
    parser.add_argument('-s', '--seconds', action='store', type=int, help='Run for given number of seconds, then exit.')
    parser.add_argument('-r', '--remote', action='store_true', help='Remote run, will wait for /tmp/resim_die.txt before exiting.')
    parser.add_argument('-n', '--no_afl', action='store_true', default=False, help='Do not start AFL, restarting RESim and reusing existing AFL.')
    parser.add_argument('-q', '--quiet', action='store_true', default=False, help='Redirect afl output to file in workspace directory')
    parser.add_argument('-b', '--background', action='store_true', default=False, help='Run locally in background.')
    parser.add_argument('-k', '--dirty', action='store_true', default=False, help='Run AFL with quick & dirty mode, skipping deterministic step.')
    parser.add_argument('-p', '--commence_params', action='store', help='Name of file created with commence_params option to RESim afl command for use in place of count and targetFD parameters.')
    try:
        os.remove('/tmp/resim_restart.txt')
    except:
        pass
    args = parser.parse_args()
    if args.no_afl:
        print('Starting RESim without starting AFL.')
    if args.dead:
        print('Trial run to find dead zones.')
    do_restart = runAFL(args, lgr)
  
if __name__ == '__main__':
    sys.exit(main())


