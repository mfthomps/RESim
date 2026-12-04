from simics import *
from resimHaps import *
class ExitWatch():
    def __init__(self, top, cell_name, task_utils, cpu, lgr):
        self.top = top
        self.cpu = cpu
        self.cell_name = cell_name
        self.task_utils = task_utils
        self.mem_utils = task_utils.getMemUtils()
        self.context_mgr = None
        self.lgr = lgr
        self.task_rec_hap = {}
        self.task_rec_bp = {}
        self.task_rec_watch = {}
        self.demise_cache = []
        # used by pageFaultGen to supress breaking on apparent kills 
        self.watching_page_faults = False
        self.pageFaultGen = None
        self.exit_callback = None
        self.group_leader = None

    def taskRecHap(self, tid, third, forth, memory):
        self.lgr.debug('taskRecHap tid %s cycle: 0x%x physical: 0x%x' % (tid, self.cpu.cycles, memory.physical_address))
        if tid not in self.task_rec_hap or tid in self.demise_cache:
            return
        cpu, cur_comm, cur_tid = self.task_utils.curThread()
        self.lgr.debug('taskRecHap cur_tid:%s' % cur_tid)
        if self.context_mgr.isCloneWrongComm(tid, cur_tid, cur_comm):
            self.lgr.debug('exitWatch taskRecHap found clone with changed comm, bail')
            pass
        else:
            self.lgr.debug('exitWatch taskRecHap rec point to that of tid:%s altered by cur_tid %s?' % (tid, cur_tid))
            dead_rec = self.task_utils.getRecAddrForTid(tid)
            if self.top.isWindows(target=self.cell_name) and dead_rec is not None and cur_tid == 4:
                #TBD could it be any other tid?
                self.lgr.debug('exitWatch System (tid 4) wrote to task rec that had pointed to %t' % tid)
                list_addr = self.task_utils.getTaskListPtr(dead_rec)
                if list_addr is not None:
                    self.lgr.debug('exitWatch list_addr now 0x%x' % list_addr)
    
            elif dead_rec is not None:
                if tid != cur_tid:
                    self.lgr.debug('exitWatch taskRecHap got record 0x%x for %s, call resetAlone' % (dead_rec, tid))
                    self.demise_cache.append(tid)
                    SIM_run_alone(self.resetAlone, tid)
                else:
                    self.lgr.debug('tid %s messing with its own task rec?  Let it go.' % tid)
    
            else: 
                value = memUtils.memoryValue(self.cpu, memory)
                self.lgr.debug('exitWatch taskRecHap tid:%s wrote 0x%x to phys 0x%x watching for demise of %s' % (cur_tid, value, memory.physical_address, tid))
                exit_syscall = self.top.getSyscall(self.cell_name, 'exit_group')
                if exit_syscall is not None and not self.watching_page_faults:
                    ida_msg = 'tid:%s exit via kill?' % tid
                    self.killGroup(tid, exit_syscall)
                else:
                    self.context_mgr.rmTask(tid)
                if self.exit_callback is not None:
                    self.exit_callback()
                self.tidExit(tid)

    def setExitCallback(self, callback):
        ''' callback to be invoked when/if program exits.  intended for use recording exits that occur during playAFL'''
        #self.lgr.debug('exitWatch setExitCallback to %s' % str(callback))
        self.exit_callback = callback

    def watchGroupExits(self, tid=None):
        if tid is None:
            cur_tid  = self.task_utils.curTID()
        else:
            cur_tid = tid
        leader_tid = self.task_utils.getGroupLeaderTid(cur_tid)
        if leader_tid is None:
            self.lgr.error('exitWatch watchGroupExits no group leader for %s' % cur_tid) 
        tid_dict = self.task_utils.getGroupTids(leader_tid)
        #self.lgr.debug('exitWatch watchGroupExits cur_tid %s, leader %s, got %d items from getGroupTids' % (cur_tid, leader_tid, len(tid_dict)))
        for tid in tid_dict:
            self.watchExit(rec=tid_dict[tid], tid=tid)

    def watchExit(self, rec=None, tid=None, immediate=True):
        retval = True
        ''' set breakpoint on task record that points to this (or the given) tid. return true if a breakpoint is set.  On windows we watch the thread records. '''
        self.lgr.debug('exitWatch watchExit tid:%s' % tid)
        cur_tid  = self.task_utils.curTID()
        if tid is None and cur_tid == '1':
            self.lgr.debug('exitWatch watchExit for tid 1, ignore')
            return False
        if tid is None:
            if cur_tid is None:
                self.lgr.debug('exitWatch watchExit current tid is none?  bail')
                return
            tid = cur_tid
            rec = self.task_utils.getCurThreadRec() 
        elif tid == '0':
            return False
        elif rec is None:
            self.lgr.debug('exitWatch watchExit call getRecAddrForTid %s' % tid)
            rec = self.task_utils.getRecAddrForTid(tid)
        if rec is None:
            self.lgr.debug('exitWatch watchExit failed to get list_addr tid:%s cur_tid %s ' % (tid, cur_tid))
            return False
        # will be thread list ptr for Windows
        list_addr = self.task_utils.getTaskListPtr(rec)
        if list_addr is None:
            ''' suspect the thread is in the kernel, e.g., on a syscall, and has not yet been formally scheduled, and thus
                has no place in the task list? OR all threads share the same next_ts pointer'''
            self.lgr.error('exitWatch watchExit failed to get list_addr tid %s cur_tid %s rec 0x%x' % (tid, cur_tid, rec))
            #self.pending_watch_rec = rec
            return False
        
        if tid not in self.task_rec_bp or self.task_rec_bp[tid] is None:
            watch_tid, watch_comm = self.task_utils.getTidCommFromNext(list_addr)
            if not self.top.isWindows(target=self.cell_name):
                if watch_tid == '0':
                    self.lgr.debug('exitWatch watchExit, try group next')
                    watch_tid, watch_comm = self.task_utils.getTidCommFromGroupNext(list_addr)
            elif watch_tid is None:
                self.lgr.debug('exitWatch watchExit, watch_tid is None, bail')
                return False
            if watch_tid == '0' and not self.top.isWindows():
                # TBD um, windows pid zero points to this process as being next?
                self.lgr.debug('exitWatch watchExit, seems to be pid 0, ignore it')
                return False
            # Use physical so it works with an Only list '
            list_addr_phys = self.mem_utils.v2p(self.cpu, list_addr)
            self.task_rec_bp[tid] = SIM_breakpoint(self.cpu.physical_memory, Sim_Break_Physical, Sim_Access_Write, list_addr_phys, self.mem_utils.WORD_SIZE, 0)
            self.lgr.debug('exitWatch watchExit Watching next record of tid:%s (%s) for death of tid:%s break on 0x%x (phys 0x%x)' % (watch_tid, 
                   watch_comm, tid, list_addr, list_addr_phys))
            if immediate:
                self.watchTaskHapAlone(tid)
            else:
                SIM_run_alone(self.watchTaskHapAlone, tid)
            self.task_rec_watch[tid] = list_addr
        elif tid not in self.task_rec_hap or self.task_rec_hap[tid] is None:
            self.lgr.debug('exitWatch watchExit, tid:%s was in task_rec_bp but not in task_rec_hap, call watchTaskHapAlone' % tid)
            if immediate:
                self.watchTaskHapAlone(tid)
            else:
                SIM_run_alone(self.watchTaskHapAlone, tid)
            self.task_rec_watch[tid] = list_addr
        else:
            self.lgr.debug('exitWatch watchExit, already watching for tid %s with task_rec_hap of %s' % (tid, self.task_rec_hap[tid]))
            pass
        return retval

    def watchTaskHapAlone(self, tid):
        if tid in self.task_rec_bp and tid and self.task_rec_bp[tid] is not None:
            if tid not in self.task_rec_hap or self.task_rec_hap[tid] is None:
                #self.lgr.debug('exitWatch watchTaskHapAlone tid:%s breakpoint 0x%x' % (tid, self.task_rec_bp[tid]))
                self.task_rec_hap[tid] = RES_hap_add_callback_index("Core_Breakpoint_Memop", self.taskRecHap, tid, self.task_rec_bp[tid])
            else:
                self.lgr.debug('exitWatch watchTaskHapAlone tid:%s breakpoint 0x%x ALREADY has hap' % (tid, self.task_rec_bp[tid]))

    def auditExitBreaks(self):
        for tid in self.task_rec_watch:
            rec = self.task_utils.getRecAddrForTid(tid)
            if rec is None:
                self.lgr.debug('exitWatch auditExitBreaks failed to get task record for tid %s' % tid)
            else:     
                list_addr = self.task_utils.getTaskListPtr(rec)
                if list_addr is None:
                    ''' suspect the thread is in the kernel, e.g., on a syscall, and has not yet been formally scheduled, and thus
                        has no place in the task list? '''
                    self.lgr.debug('exitWatch auditExitBreaks failed to get list_addr tid %s rec 0x%x' % (tid, rec))
                elif self.task_rec_watch[tid] is None:
                    watch_tid, watch_comm = self.task_utils.getTidCommFromNext(list_addr) 
                    self.lgr.debug('exitWatch auditExitBreaks rec_watch for %s is None, but taskUtils reports %s' % (tid, watch_tid)) 
                elif list_addr != self.task_rec_watch[tid]:
                    watch_tid, watch_comm = self.task_utils.getTidCommFromNext(list_addr) 
                    prev_tid, prev_comm = self.task_utils.getTidCommFromNext(self.task_rec_watch[tid]) 
                    self.lgr.debug('exitWatch auditExitBreaks changed in record watch for death of %s, was watching %s, now %s' % (tid, watch_tid, prev_tid))
        
    def setExitBreaks(self):
        self.lgr.debug('exitWatch setExitBreaks')
        for tid in self.task_rec_bp:
            rec = self.task_utils.getRecAddrForTid(tid)
            if rec is None:
                self.lgr.debug('exitWatch setExitBreaks got record addr of none for tid %s' % tid)
            else:
                self.watchExit(rec, tid)

    def clearExitBreaks(self, immediate=False):
        self.lgr.debug('exitWatch clearExitBreaks')
        if immediate:
            self.clearExitBreaksAlone(None)
        else:
            SIM_run_alone(self.clearExitBreaksAlone, None)

    def clearExitBreaksAlone(self, dumb):
        self.lgr.debug('exitWatch clearExitBreaksAlone')
        for tid in self.task_rec_bp:
            if self.task_rec_bp[tid] is not None:
                RES_delete_breakpoint(self.task_rec_bp[tid])
                self.task_rec_bp[tid] = None
                #self.lgr.debug('exitWatch clearExitBreaks tid:%s' % tid)
        for tid in self.task_rec_hap:
            if self.task_rec_hap[tid] is not None:
                RES_hap_delete_callback_id("Core_Breakpoint_Memop", self.task_rec_hap[tid])
                self.task_rec_hap[tid] = None

    def killGroup(self, lead_tid, exit_syscall):
        self.top.rmDebugExitHap()
        self.lgr.debug('exitWatch killGroup lead %s' % lead_tid)
        tids = []
        if lead_tid == self.group_leader:
            for comm in self.debugging_comm:
                tids = self.task_utils.getTidsForComm(comm) 
                if lead_tid in tids:
                    break
            add_task = None
            for p in tids:
                if p not in self.tid_cache:
                    self.lgr.debug('killGroup found tid %s not in cache, was it a fork?  IGNORING killgroup' % p)
                    add_task =p
                    break
            if add_task is not None:
                self.lgr.debug('exitWatch killGroup add_task is not None, swap tids')
                self.top.swapSOTid(self.debugging_tid, p)
                self.addTask(add_task)
            else:
                self.lgr.debug('exitWatch killGroup %s is leader, tid_cache is %s' % (lead_tid, str(self.tid_cache)))
                cache_copy = list(self.tid_cache)
                for tid in cache_copy:
                    ida_msg = 'killed %s member of group led by %s' % (tid, lead_tid) 
                    if self.pageFaultGen is not None and self.exit_callback is None:
                        if self.pageFaultGen.handleExit(tid, lead_tid):
                            print('SEGV on tid %s?' % tid)
                            self.lgr.debug('exitWatch SEGV on tid %s -- stop trace of exit_syscall' % tid)
                            exit_syscall.stopTrace() 
                            exit_syscall.handleExit(tid, ida_msg, killed=True, retain_so=True, stop=False)
                            break
                    else:
                        exit_syscall.handleExit(tid, ida_msg, killed=True, retain_so=True)
                self.clearExitBreaks()
        elif self.group_leader != None:
            self.lgr.debug('exitWatch killGroup NOT leader.  got %s, leader was %s' % (lead_tid, self.group_leader))
            if self.pageFaultGen is not None and self.exit_callback is None:
                self.pageFaultGen.handleExit(lead_tid, self.group_leader)
        else:
            self.lgr.debug('exitWatch killGroup NO leader.  got %s' % (lead_tid))
            if self.pageFaultGen is not None and self.exit_callback is None:
                self.pageFaultGen.handleExit(lead_tid, lead_tid)
            self.demise_cache.append(lead_tid)


    def deadParrot(self, tid):
        if self.task_utils.isExitTid(tid):
            self.lgr.debug('exitWatch deadParrot tid %s already reported, remove this task and ignore death' % tid)
            self.context_mgr.rmTask(tid, killed=True)
            return
        ''' who knew? death comes betweeen the breakpoint and the "run alone" scheduling '''
        self.lgr.debug('exitWatch deadParrot tid %s' % tid)
        exit_syscall = self.top.getSyscall(self.cell_name, 'exit_group')
        if exit_syscall is not None and not self.watching_page_faults:
            ida_msg = 'tid:%s exit via kill?' % tid
            self.lgr.debug('exitWatch deadParrot tid:%s rec no longer found call killGroup' % (tid))
            self.killGroup(tid, exit_syscall)
            self.context_mgr.rmTask(tid)
        else:
            self.context_mgr.rmTask(tid)
            if self.pageFaultGen is not None and self.exit_callback is None:
                group_leader = self.task_utils.getGroupLeaderTid(tid)
                self.pageFaultGen.handleExit(tid, group_leader)
            self.clearExitBreaks()
            self.lgr.debug('exitWatch deadParrot tid:%s rec no longer found removed task' % (tid))
        if self.exit_callback is not None:
            group_leader = self.task_utils.getGroupLeaderTid(tid)
            self.pageFaultGen.handleExit(tid, group_leader, report_only=True)
            self.lgr.debug('exitWatch deadParrot do exit_callback')
            self.exit_callback()
        self.task_utils.setExitTid(tid)
        self.tidExit(tid)
        print('Process %s exited.' % tid)

    def resetAlone(self, tid):
        self.lgr.debug('exitWatch resetAlone')
        dead_rec = self.task_utils.getRecAddrForTid(tid)
        if dead_rec is not None:
            list_addr = self.task_utils.getTaskListPtr(dead_rec)
            if list_addr is not None:
                self.lgr.debug('contextMgr resetAlone rec 0x%x of tid %s still found though written by maybe not dead after all? new list_addr is 0x%x' % (dead_rec, 
                    tid, list_addr))

                RES_delete_breakpoint(self.task_rec_bp[tid])
                del self.task_rec_bp[tid] 
                RES_hap_delete_callback_id("Core_Breakpoint_Memop", self.task_rec_hap[tid])
                del self.task_rec_hap[tid] 
                del self.task_rec_watch[tid] 
                self.watchExit(rec=dead_rec, tid = tid, immediate=False)
            else:
                self.lgr.debug('contextMgr resetAlone rec 0x%x of tid %s EXCEPT new list_addr is None call deadParrot' % (dead_rec, tid))
                self.deadParrot(tid)
        else: 
            self.lgr.debug('contextMgr resetAlone tid %s no record for tid, call deadParrot' % (tid))
            self.deadParrot(tid)
        if tid in self.demise_cache:
            self.demise_cache.remove(tid)

    def tidExit(self, tid):
        self.lgr.debug('exitWatch tidExit %s' % tid)
        self.task_utils.setExitTid(tid)

    def setContextMgr(self, context_mgr):
        self.context_mgr = context_mgr

    def watchPageFaults(self, watching):
        self.watching_page_faults = watching

    def setPageFaultGen(self, pageFaultGen):
        self.pageFaultGen = pageFaultGen

    def disableAll(self):
        #self.lgr.debug('exit_watch disableAll cycle: 0x%x' % self.cpu.cycles)
            for tid in self.task_rec_bp:
                if self.task_rec_bp[tid] is not None:
                    SIM_disable_breakpoint(self.task_rec_bp[tid])


    def enableAll(self, dumb=None):
        #self.lgr.debug('exitWatch enableAll cycle 0x%x' % self.cpu.cycles)
        for tid in self.task_rec_bp:
            if self.task_rec_bp[tid] is not None:
                SIM_enable_breakpoint(self.task_rec_bp[tid])

    def saveOriginal(self):
        self.orig_task_rec_haps = list(self.task_rec_hap.keys())
        self.orig_task_rec_bp = list(self.task_rec_bp.keys())
        self.lgr.debug('exitWatch saveOriginal %d recs' % len(self.orig_task_rec_bp))

    def restoreOriginal(self):
        tid_list = list(self.task_rec_hap.keys())
        #self.lgr.debug('exitWatch restoreOriginal starting tid_list len %d len of orig_task_rec_haps is %d' % (len(tid_list), len(self.orig_task_rec_haps)))
        for tid in tid_list:
            if self.task_rec_hap[tid] is not None:
                if tid not in self.orig_task_rec_haps: 
                    RES_hap_delete_callback_id("Core_Breakpoint_Memop", self.task_rec_hap[tid])
                    del self.task_rec_hap[tid]
                    #self.lgr.debug('exitWatch restoreOriginal removed hap for tid:%s' % tid)
        tid_list = list(self.task_rec_bp.keys())
        for tid in tid_list:
            if self.task_rec_bp[tid] is not None: 
                if tid not in self.orig_task_rec_bp:
                    RES_delete_breakpoint(self.task_rec_bp[tid])
                    del self.task_rec_bp[tid]
                    #self.lgr.debug('exitWatch restoreOriginal removed bp for tid:%s' % tid)
        self.demise_cache = []
            
    def getTidList(self):
        retval = list(self.task_rec_bp.keys())
        return retval

    def watchingTid(self, tid):
        if tid in self.demise_cache or self.hasBreak(tid):
            retval = True
        else:
            retval = False
        return retval

    def hasBreak(self, tid):
        retval = False
        if tid in self.task_rec_bp and self.task_rec_bp[tid] is not None:
            retval = True
        return retval

    def stopWatchAll(self):
        tid_list = list(self.task_rec_bp.keys())
        for tid in tid_list:
            self.stopWatchTid(tid)
        self.task_rec_bp = {}
        self.task_rec_hap = {}
        self.task_rec_watch = {}

    def stopWatchTid(self, tid):
        if tid in self.task_rec_bp:
            if self.task_rec_bp[tid] is not None:
                self.lgr.debug('exitWatch stopWatchTid delete bp %d' % self.task_rec_bp[tid])
                RES_delete_breakpoint(self.task_rec_bp[tid])
                if tid in self.task_rec_hap:
                    hap = self.task_rec_hap[tid]
                    SIM_run_alone(RES_delete_mem_hap, hap)
                    del self.task_rec_hap[tid]
            del self.task_rec_bp[tid]

    def setGroupLeader(self, leader):
        self.group_leader = leader
