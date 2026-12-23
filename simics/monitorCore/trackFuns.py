from simics import *
import resimUtils
import json
class TrackFuns():
    def __init__(self, top, fun_mgr, context_manager, mem_utils, task_utils, cpu, cell, dataWatch, lgr, trace_mgr=None, callback=None):
        self.fun_mgr = fun_mgr
        self.cell = cell
        self.cpu = cpu
        self.top = top
        self.context_manager = context_manager
        self.mem_utils = mem_utils
        self.task_utils = task_utils
        self.dataWatch = dataWatch
        self.lgr = lgr
        self.fun_hap = {}
        self.fun_set = []
        dumb, comm, tid = self.task_utils.curThread() 
        self.tid = tid
        self.pid = resimUtils.getPidPart(tid)
        self.comm = comm
        self.trace_mgr = trace_mgr
        self.callback = callback
        # TBD should be able to pass target?
        self.word_size = self.top.getWordSize()

    def stopTrack(self):
        self.lgr.debug('trackFuns stopTrack')
        for fun in self.fun_hap:
            for hap in self.fun_hap[fun]:
                self.context_manager.genDeleteHap(hap)
        self.fun_hap = {}

    def setOneBreak(self, fun, addr, hap):
        mybreak = self.context_manager.genBreakpoint(None, Sim_Break_Linear, Sim_Access_Execute, addr, 1, 0)
        retval = self.context_manager.genHapIndex("Core_Breakpoint_Memop", hap, fun, mybreak, fun)
        return retval

    def trackFun(self, fun):
        if fun in self.fun_hap:
            self.lgr.error('trackFuns setBreaks fun %s already has breaks') 
            return
        self.fun_hap[fun] = []
        if self.fun_mgr is not None:
            addr_list = self.fun_mgr.getFunAddrs(fun, 8)
            for addr in addr_list: 
                self.fun_hap[fun].append(self.setOneBreak(fun, addr, self.funHap))
                self.lgr.debug('trackFuns setBreaks set hap on address 0x%x' % addr)
        else:
            self.lgr.warning('trackFuns no fun_mgr')
            print('trackFuns requested, no fun_mgr')

    def funHap(self, fun, context, break_num, memory):
        if fun in self.fun_hap:
            dumb, comm, tid = self.task_utils.curThread() 
            self.lgr.debug('trackFuns funHap tid:%s eip: 0x%x fun %s' % (tid, memory.logical_address, fun))
            if not self.tidMatch(tid):
                self.lgr.debug('trackfuns funHap tid does not match got %s wanted %s' % (tid, self.tid))            
                return
            msg = ''
            if self.callback:
                self.lgr.debug('trackfuns funHap calling callback')
                msg = self.callback(self.top, self.cpu, self.mem_utils, self.word_size, self.lgr)
            self.dataWatch.recordFun(fun, msg)
    def tidMatch(self, tid):
        pid = resimUtils.getPidPart(tid)
        if pid == self.pid:
            return True
        else:
            return False
